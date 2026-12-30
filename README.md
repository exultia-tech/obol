# Obol (`obold`)

> *Built for high-durability `.torrent`-backed archival replication, scientific dataset mirroring, and federated preservation.*

**Obol** is a clean-sheet Rust, PostgreSQL 18, and SvelteKit platform for operating resilient `.torrent` archival networks (large research datasets, reproducible software/OS artifacts, public-domain documents, institutional mirrors, and federated community vaults). It provides a unified, privacy-minimized, single-binary architecture for high-integrity swarm coordination and catalog indexing.

## Core Design Principles

- **Single authoritative database (`PostgreSQL 18`):** Native `tsvector` + GIN + `pg_trgm` full-text catalog search and `FOR UPDATE SKIP LOCKED` job queues inside one relational engine without separate search daemons or split-brain replication.
- **Embedded high-concurrency swarm coordinator:** `crates/obol-tracker` runs a sharded in-memory peer announce/scrape engine (`DashMap`) inside `obold` with batched PostgreSQL transfer statistics persistence.
- **`O(1)` canonical `.torrent` streaming:** `crates/obol-bencode` validates and indexes the canonical raw `info` dictionary slice once on submission; downloads splice announcement parameters cleanly without re-bencoding multi-megabyte piece tables.
- **Institutional Data Minimization & PII Vault:**
  - RAM-only `DB_KEY` envelope encryption (`AES-256-GCM`) across contact emails, access IP history, sessions, and direct messages, paired with blind keyed HMAC-SHA256 indexes for constant-time lookup.
  - Argon2id + server pepper password hashing verified prior to TOTP/recovery checks; rate-limited authentication; unrecognized-ASN verification; capability-based RBAC.
  - Scoped SHA-256 API tokens, CSRF protection, strict Content Security Policy headers, self-service data visibility & erasure requests, and automatic TTL purging.
- **Isolated Verification Sandbox (`sandbox/`):** Attached verification logs/manifests and optional remote thumbnail/cover fetching execute inside an unprivileged Python worker (`obol-sandbox`) with strict private-CIDR SSRF blocking, SVG rejection, and zero access to `DB_KEY` or PostgreSQL credentials.
- **Modern Design-Token UI (`web/`):** SvelteKit + TypeScript + Vite with semantic CSS themes (`Obol Dark`, `Paper Light`, `Cobalt`, `Haze`, `High Contrast`) and WCAG 2.2 AA accessible navigation.

## Workspace Layout

- `crates/obol-core` — Configuration validation, zeroizing `DB_KEY` keyring, `AES-256-GCM` + blind HMAC, `Argon2id`, RBAC, share ratio & bandwidth credit math.
- `crates/obol-bencode` — Strict bencode decoder/encoder, canonical `info` slicing, `infohash` (SHA-1), `BEP 12` `announce-list`, `private=1` + `source` enforcement.
- `crates/obol-tracker` — Concurrent sharded BitTorrent `/announce` + `/scrape` engine, passkey verification, sponsored transfer grants, compact IPv4/IPv6 peer lists, delta batching.
- `crates/obold` — Axum HTTP/API server (`/api/v1/*`, `/announce`, `/scrape`, `/admin/db-key`, `/healthz`, `/metrics`), background worker loop (`pg_jobs`, TTL retention purge, stats flush), PostgreSQL 18 & in-memory stores.
- `crates/obolctl` — Operator CLI for RAM-only key unlocking (`unlock`), `.torrent` inspection (`inspect-torrent`), and daemon health checks (`status`).
- `migrations/` — PostgreSQL 18 SQL schema (`0001`..`0004`).
- `sandbox/` — Isolated Python service (`obol-sandbox`) for manifest verification and SSRF-hardened image fetching.
- `web/` — SvelteKit + TypeScript archival frontend.
- `deploy/` — Dockerfiles and CSP-hardened `Caddyfile`.

## Running Locally

### Rust Core & Backend Tests
```bash
cargo test --workspace
```

### Python Verification Sandbox Tests
```bash
cd sandbox
python -m unittest discover -s tests -v
```

### Frontend Type-Check, Build & Tests
```bash
cd web
npm install
npm run check
npm test
npm run build
```

### Full Stack via Docker Compose
```bash
docker compose up --build -d
# Unlock DB_KEY in memory (never persisted on disk):
cargo run -p obolctl -- unlock --url http://127.0.0.1:8080 --admin-token "$OBOL_ADMIN_TOKEN" --db-key "<passphrase>"
```

## License & Tooling Scope

Obol is released as open-source tooling under the **Apache License, Version 2.0** (`LICENSE` and `NOTICE`). It is developed and distributed strictly as general-purpose software infrastructure for verifiable `.torrent`-based digital preservation, scientific dataset mirroring, and institutional archiving; the maintainers license only the tooling and assume no responsibility for how third-party operators deploy it or what content they choose to index.
