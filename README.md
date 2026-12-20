<div align="center">

# AssetTerm

**Connect Assets. Focus on the Moment.**

An efficiency-focused SSH workspace for the browser.

[简体中文](README.zh-CN.md) · [Docker Hub](https://hub.docker.com/r/alrexone/assetterm) · [Issues](https://github.com/SmallFlames/AssetTerm/issues)

</div>

AssetTerm is more than a traditional SSH client. It brings assets, terminal sessions and file transfers together in a workspace designed to reduce context switching and keep you focused.

![AssetTerm login](assets/login.jpg)

## A workspace built for flow

| Find and act with Ctrl + K | Four panes, one broadcast |
| --- | --- |
| ![Quick search](assets/quick-search.jpg) | ![Four-pane broadcast](assets/grid-before-demo.jpg) |
| Search assets and jump straight into a session. | Work across sessions and drag a tab into a pane to replace it. [See the result →](assets/grid-after-demo.jpg) |
| **Transfer Station** | **Keyboard shortcuts** |
| ![Transfer Station](assets/transfer-station.jpg) | ![Keyboard shortcuts](assets/shortcuts.jpg) |
| Organize files alongside your transfer workflow. | Discover shortcuts and check for conflicts in Settings. |

*Screenshots include example data. The split-screen layout and drag replacement were captured in the app; some terminal output is simulated for illustration.*

AssetTerm also supports grouped assets, encrypted SSH credentials, host identity checks, optional TOTP authentication, JSON Lines logs and database migrations. Transfer Station files currently use browser storage; its storage and lifecycle design are on the roadmap.

## Quick start

Run the complete image with its built-in MySQL and visit `http://127.0.0.1:8888`:

```bash
docker run -d \
  --name assetterm \
  --restart unless-stopped \
  -p 8888:8080 \
  -v assetterm-data:/data \
  -e ASSETTERM_ORIGIN=http://127.0.0.1:8888 \
  alrexone/assetterm:1.1.0
```

Sign in as `admin` after initialization. Retrieve the generated password and view logs:

```bash
docker exec assetterm cat /data/secrets/admin-password
docker logs -f assetterm
```

Preserve and back up `assetterm-data`: it contains the database and credential encryption key. For remote access, set `ASSETTERM_ORIGIN` to the browser's exact scheme, host and port; configure HTTPS and WebSocket forwarding at the reverse proxy.

`1.1.0` and `latest` contain MySQL 8.4; `1.1.0-slim` uses an external MySQL database. Images currently support Linux amd64. See [Docker Hub](https://hub.docker.com/r/alrexone/assetterm) for the slim startup command and configuration.

## Technology

Rust · Axum · Tokio · SQLx · russh · MySQL · React · TypeScript · Vite · xterm.js · Docker

The HTTP API and WebSocket channels support the workspace; the interactive OpenAPI reference is available at `/docs.html`.

## Roadmap

- [ ] Complete Transfer Station storage and lifecycle design.
- [ ] Improve file transfer capabilities. 
- [ ] Add multi-tenancy and permission management.
- [ ] Build a Windows client branch.

These are planned directions, without a committed release date. For feedback or bugs, please use [GitHub Issues](https://github.com/SmallFlames/AssetTerm/issues) and remove sensitive information from logs before sharing.
