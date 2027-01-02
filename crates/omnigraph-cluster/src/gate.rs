//! The operation chooses the ledger purpose. A second use of the same
//! snapshot checks its captured version again, without another storage read.

use crate::{CLUSTER_STATE_FILE, Diagnostic};
use omnigraph_formats::cluster::{
    deployment_authorization, ledger, prepared_create, prepared_schema_apply,
    prepared_schema_settlement,
};
use omnigraph_formats::engine::schema_identity;
use omnigraph_formats::{Access, Format, FormatVersion, Purpose, Refusal};
use serde::Deserialize;
use serde_json::Value;

pub(crate) const STATUS: Purpose = Purpose("Rust status_config_dir");
pub(crate) const PLAN: Purpose = Purpose("plan comparison");
pub(crate) const PLAN_READ: Purpose = Purpose("plan read authorization");
pub(crate) const OBSERVE: Purpose = Purpose("observe metadata");
pub(crate) const LIVE: Purpose = Purpose("live observation");
pub(crate) const CLI_STATUS: Purpose = Purpose("CLI status");
pub(crate) const INSPECT: Purpose = Purpose("deployment inspection");
pub(crate) const PREFLIGHT: Purpose = Purpose("deployment preflight");
pub(crate) const GRAPH: Purpose = Purpose("graph access");
pub(crate) const SERVE: Purpose = Purpose("serve");
pub(crate) const STAMP: Purpose = Purpose("admission stamp");
pub(crate) const UPDATE: Purpose = Purpose("update");
pub(crate) const BOOTSTRAP: Purpose = Purpose("bootstrap");
pub(crate) const OPERATION: Purpose = Purpose("operation");
pub(crate) const DEPLOY: Purpose = Purpose("deploy");
pub(crate) const AUTHORIZE: Purpose = Purpose("validate ledger");

pub(crate) fn ledger_refusal(error: Refusal) -> Diagnostic {
    Diagnostic::error(
        "unsupported_state_version",
        CLUSTER_STATE_FILE,
        format!("{error}. Use the build that wrote this cluster or initialize a new root."),
    )
}

pub(crate) fn ledger(purpose: Purpose, found: u32) -> Result<FormatVersion, Diagnostic> {
    ledger::FORMAT.admit(purpose, found).map_err(ledger_refusal)
}

// A derived struct rejects missing and duplicate locator fields. Require
// object syntax explicitly since Serde also accepts positional sequences.
pub(crate) fn header<'de, T: Deserialize<'de>>(text: &'de str) -> Result<T, String> {
    if !text.trim_start().starts_with('{') {
        return Err("expected a JSON object".into());
    }
    serde_json::from_str(text).map_err(|error| error.to_string())
}

#[derive(Deserialize)]
struct LedgerHeader {
    version: u32,
}

#[derive(Deserialize)]
pub(crate) struct OperationHeader {
    pub(crate) version: u32,
}

#[derive(Deserialize)]
pub(crate) struct BundleHeader {
    pub(crate) version: u32,
}

pub(crate) fn number(value: &Value, key: &str) -> Result<u32, String> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("missing or invalid {key}"))
}

fn invalid(message: String) -> Diagnostic {
    Diagnostic::error("invalid_state_json", CLUSTER_STATE_FILE, message)
}

fn check_child(value: &Value, format: &'static Format, purpose: Purpose) -> Result<(), Diagnostic> {
    let found = number(value, "version").map_err(invalid)?;
    format.admit(purpose, found).map_err(|error| {
        Diagnostic::error(
            "unsupported_state_version",
            CLUSTER_STATE_FILE,
            format!("{error}. Use a compatible build to settle the outstanding deployment."),
        )
    })?;
    Ok(())
}

// Every parent on a locator path must be an object. Serde also accepts
// positional structs, which would otherwise hide the child from the probe.
fn object(value: &Value) -> Result<&serde_json::Map<String, Value>, Diagnostic> {
    value
        .as_object()
        .ok_or_else(|| invalid("expected a ledger object".into()))
}

pub(crate) fn identity(access: Access, version: u32) -> Result<(), Diagnostic> {
    match access {
        Access::Read => schema_identity::FORMAT
            .admit(Purpose("validate"), version)
            .map(|_| ()),
        Access::Write => schema_identity::FORMAT
            .select(Purpose("accept"), version)
            .map(|_| ()),
    }
    .map_err(ledger_refusal)
}

fn probe_identity(contract: &Value) -> Result<(), Diagnostic> {
    identity(
        Access::Read,
        number(contract, "schema_identity_version").map_err(invalid)?,
    )
}

fn probe_revision(revision: &Value) -> Result<(), Diagnostic> {
    if let Some(contracts) = object(revision)?
        .get("schema_contracts")
        .filter(|v| !v.is_null())
    {
        for contract in object(contracts)?.values() {
            probe_identity(contract)?;
        }
    }
    Ok(())
}

/// Both retained receipts and settled entries in a pending deployment hold
/// graph results. A schema result wraps a settlement and sometimes a proof,
/// each an externally tagged enum. Unit variants carry no digest.
fn probe_result(result: &Value) -> Result<(), Diagnostic> {
    let result = object(result)?;
    if let Some(contract) = result.get("contract") {
        probe_identity(contract)?;
    }
    for field in ["result", "proof"] {
        if let Some(tagged) = result.get(field).filter(|v| !v.is_string()) {
            for variant in object(tagged)?.values() {
                probe_result(variant)?;
            }
        }
    }
    Ok(())
}

/// The caller supplies the bounded bytes from the same GET as the CAS
/// token. Check the outer locator before examining any child. The duplicate
/// check also covers map keys such as graph IDs that Serde would overwrite.
pub(crate) fn probe_ledger(text: &str, purpose: Purpose) -> Result<FormatVersion, Diagnostic> {
    let header: LedgerHeader = header(text).map_err(invalid)?;
    let admitted = ledger(purpose, header.version)?;
    let value =
        omnigraph::loader::parse_unique_json(text).map_err(|error| invalid(error.to_string()))?;
    if let Some(pending) = value.get("outstanding").filter(|v| !v.is_null()) {
        let pending = object(pending)?;
        if let Some(auth) = pending.get("authorization") {
            check_child(auth, &deployment_authorization::FORMAT, AUTHORIZE)?;
            if let Some(base) = auth.get("base") {
                probe_revision(base)?;
            }
        }
        if let Some(graphs) = pending.get("graphs") {
            for entry in object(graphs)?.values() {
                let entry = object(entry)?;
                for (field, format, purpose) in [
                    ("create", &prepared_create::FORMAT, Purpose("validate")),
                    (
                        "intent",
                        &prepared_schema_apply::FORMAT,
                        Purpose("validate"),
                    ),
                    (
                        "settlement",
                        &prepared_schema_settlement::FORMAT,
                        Purpose("inspect"),
                    ),
                ] {
                    if let Some(child) = entry.get(field).filter(|item| !item.is_null()) {
                        check_child(child, format, purpose)?;
                    }
                }
                for (parent, field) in [
                    ("create", "contract"),
                    ("delete", "contract"),
                    ("intent", "base_contract"),
                    ("intent", "desired_contract"),
                ] {
                    if let Some(owner) = entry.get(parent).filter(|v| !v.is_null())
                        && let Some(contract) = object(owner)?.get(field)
                    {
                        probe_identity(contract)?;
                    }
                }
                if let Some(state) = entry.get("state")
                    && let Some(result) = object(state)?.get("result")
                {
                    probe_result(result)?;
                }
            }
        }
    }
    if let Some(applied) = value.get("applied_revision") {
        probe_revision(applied)?;
    }
    if let Some(results) = value.get("deployment_results").and_then(Value::as_array) {
        for receipt in results {
            let receipt = object(receipt)?;
            if let Some(base) = receipt.get("base") {
                probe_revision(base)?;
            }
            if let Some(graphs) = receipt.get("graphs") {
                for result in object(graphs)?.values() {
                    probe_result(result)?;
                }
            }
        }
    }
    Ok(admitted)
}

/// The public artifacts are also read directly by Serde callers outside the
/// cluster crate. Use Serde's remote derive on Self to keep the strict codec
/// and the order of the serialized fields in the original declaration.
macro_rules! issued_json {
    ($ty:ty, $format:expr, $read:literal, $write:literal) => {
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                use serde::de::Error;
                let value = omnigraph::loader::deserialize_unique_json(d)?;
                let found = $crate::gate::number(&value, "version").map_err(D::Error::custom)?;
                $format
                    .admit(omnigraph_formats::Purpose($read), found)
                    .map_err(|error| {
                        D::Error::custom(format!("{error}. Use a compatible build."))
                    })?;
                Self::deserialize(value).map_err(D::Error::custom)
            }
        }

        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                $format
                    .select(omnigraph_formats::Purpose($write), self.version.into())
                    .map_err(serde::ser::Error::custom)?;
                Self::serialize(self, s)
            }
        }
    };
}
pub(crate) use issued_json;
