# Generated protocol schemas

**Generated. Do not edit by hand.**

```console
$ just schema        # regenerate
$ just schema-check  # fail if stale
```

These are produced from the Rust types in `crates/protocol` by
`oath schema emit`, and CI fails if a checked-in file differs from what the
current source generates.

Generation is deterministic: regenerating without a source change produces
byte-identical files, which is what makes the drift check mean something.

Client SDKs in `sdk/` derive from these rather than from hand-written types.
