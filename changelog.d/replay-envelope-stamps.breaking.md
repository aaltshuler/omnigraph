- Rust callers must use `ReplayEnvelope::new` and the [version getters][replay-stamp-getters] in place of public version fields. JSON decoding now checks the envelope and nested plan versions before accepting a saved plan.

[replay-stamp-getters]: ../docs/dev/versioning.md#internal-formats
