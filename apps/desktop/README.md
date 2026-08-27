# Tauri desktop shell (future)

The web dashboard in `apps/web` is structured to be wrapped by Tauri later.

**Important:** the Rust capture core (`pqc-dump-server`) must remain a **separate background service**.
Do not embed privileged packet capture inside the Tauri UI process.

Suggested layout when enabling desktop:

```
apps/desktop/          # Tauri app shell
  src-tauri/           # window chrome, auto-start helper for local API
apps/web/              # same React dashboard
crates/pqc-dump-server # capture + API on 127.0.0.1
```

Startup sequence:

1. Launch `pqc-dump-server` (elevated / with capture capabilities as needed)
2. Open Tauri window pointed at local Vite build or embedded assets
3. Pass API token via secure IPC — never hardcode in shipped assets for production
