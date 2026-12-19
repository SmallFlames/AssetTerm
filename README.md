<div align="center">

# AssetTerm

**Connect Assets. Focus on the Moment.**

An efficiency-focused SSH workspace for the browser.

[简体中文](README.zh-CN.md) · [Docker Hub](https://hub.docker.com/r/alrexone/assetterm) · [Report an issue](https://github.com/SmallFlames/AssetTerm/issues)

</div>

AssetTerm brings assets, terminal sessions and file transfers together in a single workspace. It is designed for the way people actually work across systems: keep context visible, move quickly with shortcuts, and stay focused on the task at hand.

AssetTerm is more than a traditional SSH client. It is a workspace built around efficiency, from managing connections to working with multiple sessions and transferring files.

> **Repository scope:** This public repository contains the Rust backend and database migrations. The frontend source is maintained separately. The Docker images provide the complete application.

## Highlights

- **Assets within reach** — organize SSH assets into groups and connect from a central workspace.
- **Multi-session workflow** — work with tabs, split panes, session switching and broadcast input across selected sessions.
- **File transfers in context** — upload and download from a session, with transfer progress in the workspace status bar.
- **Keyboard-first interaction** — use shortcuts for common navigation, session and transfer actions.
- **Account and connection security** — encrypted saved SSH credentials, host identity checks, account sessions and optional TOTP two-factor authentication.
- **Operational visibility** — JSON Lines backend logs, request correlation, database migrations and an interactive API reference.
- **Flexible deployment** — run the complete image with its built-in MySQL, or use the slim image with an external MySQL database.

## Quick start with Docker

The full image includes the frontend, backend and MySQL. This example exposes AssetTerm on the local machine at `http://127.0.0.1:8888`:

```bash
docker run -d \
  --name assetterm \
  --restart unless-stopped \
  -p 8888:8080 \
  -v assetterm-data:/data \
  -e ASSETTERM_ORIGIN=http://127.0.0.1:8888 \
  alrexone/assetterm:1.1.0
```

Wait for initialization, then sign in as `admin`. Retrieve the generated initial password with:

```bash
docker exec assetterm cat /data/secrets/admin-password
```

View logs with `docker logs -f assetterm`. Keep and back up the `assetterm-data` volume: it contains the database, credential encryption key and instance information.

For remote access, replace `ASSETTERM_ORIGIN` with the **exact browser-facing origin**, including scheme and port, without a trailing slash. Configure HTTPS and WebSocket forwarding when using a reverse proxy. Plain HTTP does not encrypt credentials or terminal traffic.

### Image variants

| Image tag | Contents | Database |
| --- | --- | --- |
| `1.1.0` | Complete application | Built-in MySQL 8.4 |
| `latest` | Complete application; currently points to `1.1.0` | Built-in MySQL 8.4 |
| `1.1.0-slim` | Application without bundled MySQL | External MySQL required |

The images currently target Linux amd64. For the slim image's external database setup, administrator initialization and persistent credential key, see the [Docker Hub deployment instructions](https://hub.docker.com/r/alrexone/assetterm).

## Technology

| Layer | Stack |
| --- | --- |
| Backend | Rust, Axum, Tokio, SQLx, russh |
| Frontend | React, TypeScript, Vite, xterm.js |
| Data | MySQL; SQLx migrations |
| Interface | HTTP API, WebSocket terminal and transfers, OpenAPI / Swagger UI |
| Deployment | Docker; full and slim images |

The application starts by checking and applying database migrations. The API reference is available at `/docs.html`; `/health` and `/ready` provide process and database readiness checks. The Transfer Station currently uses browser storage; its storage and lifecycle design are planned for further development.

## Backend development

Requirements: Rust 1.100.1 and an accessible MySQL 8 database with migration and data access permissions. The example below starts the **backend only**; the frontend is not included in this repository.

```bash
export ASSETTERM_DB_HOST=127.0.0.1
export ASSETTERM_DB_PORT=3306
export ASSETTERM_DB_NAME=assetterm
export ASSETTERM_DB_USER=assetterm
export ASSETTERM_DB_PASSWORD='replace-with-database-password'
export ASSETTERM_DB_TLS=required
export ASSETTERM_ORIGIN=http://localhost:8080
export ASSETTERM_BIND=127.0.0.1:8080
export ASSETTERM_ADMIN_USERNAME=admin
export ASSETTERM_ADMIN_PASSWORD='replace-with-a-password-of-at-least-12-bytes'
export ASSETTERM_CREDENTIAL_ACTIVE_KEY=default
export ASSETTERM_CREDENTIAL_KEYS='{"default":"replace-with-64-hexadecimal-characters"}'

cargo run --locked --manifest-path server/Cargo.toml -- serve
```

Generate a key with `openssl rand -hex 32` and keep it safe. Reuse the same key when restoring the database or redeploying, or saved SSH credentials cannot be decrypted. On a new database the specified administrator is created; existing users are not reset. For a trusted local test database without TLS, explicitly set `ASSETTERM_DB_TLS=disabled`.

## Roadmap

These items are planned and are not promises of a release date:

- [ ] Complete the Transfer Station storage and lifecycle design.
- [ ] Improve user management.
- [ ] Add multi-tenancy and permission management.
- [ ] Build a Windows client branch.

## Feedback

Bug reports and feature suggestions are welcome through [GitHub Issues](https://github.com/SmallFlames/AssetTerm/issues). Please remove credentials, tokens, private keys and sensitive infrastructure details from reports and logs before sharing them.
