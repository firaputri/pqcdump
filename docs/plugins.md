# Plugin protocol

Custom dissectors live in `crates/pqc-dump-core/src/plugin.rs`.

## Contract

1. Match by port and/or cleartext banner / TShark layer hints
2. Return `PluginMatch` with:
   - `service_name`
   - `class` (UNENCRYPTED | CLASSICAL | HYBRID | PQC | UNKNOWN)
   - `algorithms`
   - `evidence` + `confidence`
3. **Never** require or accept session keys to decrypt payloads in the default plugin path

## Shipping a plugin (MVP)

Built-in plugins are compiled into the server. Dynamic loading (cdylib / WASM) is reserved for a later release; keep classifiers pure and side-effect free so they can move to a sandbox later.
