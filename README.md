# awlert — Verifiable, Sealed, Encrypted Fleet Lifecycle Alerts

Part of the `aw` family. Composes five existing bricks instead of hand-rolling any of them:

- **`awdit`** — every alert is appended to a hash-chained, tamper-evident audit log.
- **`awseal`** — every alert envelope is signed with the node's Ed25519 key (provenance).
- **`awshare`** — failures, image updates, and atomic OS transitions package a content-addressed, Ed25519-sealed incident bundle (integrity + diagnostics).
- **`awtunnel`** — exposes/validates encrypted remote alert ingress over TLS (`awlert listen --tunnel`).
- **`awrelay`** + **Discord `#ops`** — delivers alerts to both agents (`awrelay`) and humans (Discord `#ops`, with direct REST fallback that survives `awdiscord` restarts). `awlert watch` coalesces events into one bulk digest message per window (`AWLERT_BATCH_WINDOW_S`, default `300`s) and mutes repeatedly failing timers until recovery.

## Quick start
```bash
awlert --self-test
awlert emit updated awdiscord "rolled new image" --bundle
awlert verify
awlert tail -n 10
awlert watch --batch-window 300
```
