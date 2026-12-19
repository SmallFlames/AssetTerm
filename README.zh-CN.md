<div align="center">

# AssetTerm

**连接资产，专注当下。**

面向效率的浏览器 SSH 工作空间。

[English](README.md) · [Docker Hub](https://hub.docker.com/r/alrexone/assetterm) · [提交问题](https://github.com/SmallFlames/AssetTerm/issues)

</div>

![AssetTerm 登录页面](assets/login.jpg)

AssetTerm 将资产、终端会话和文件传输整合在一个工作空间中，让你在管理多个系统时保留上下文，通过快捷操作专注于当前任务。

AssetTerm 不只是传统的 SSH 工具，而是围绕效率设计的工作空间：从连接资产、切换会话，到传输文件，都尽量减少打断和重复操作。

![AssetTerm 资产管理页面，使用演示数据](assets/assets-demo.jpg)

*资产管理页面使用演示数据和文档示例地址。*

## 产品亮点

- **集中管理资产**：通过分组整理 SSH 资产，在工作空间中快速连接。
- **多会话协作**：使用标签页、分屏和会话切换，并可向选中的会话广播输入。
- **上下文内传输文件**：在会话中上传和下载，状态栏展示传输进度。
- **快捷键优先**：通过快捷键完成常用导航、会话与传输操作。
- **账号与连接安全**：支持加密保存 SSH 凭据、主机身份检查、登录会话和可选 TOTP 双因素认证。
- **便于运维**：提供 JSON Lines 后端日志、请求关联、数据库迁移及交互式 API 文档。
- **灵活部署**：可运行内置 MySQL 的完整镜像，也可用轻量镜像连接外部 MySQL。

## Docker 快速启动

完整镜像包含前端、后端及 MySQL。下面的命令将服务启动在本机 `http://127.0.0.1:8888`：

```bash
docker run -d \
  --name assetterm \
  --restart unless-stopped \
  -p 8888:8080 \
  -v assetterm-data:/data \
  -e ASSETTERM_ORIGIN=http://127.0.0.1:8888 \
  alrexone/assetterm:1.1.0
```

等待初始化完成后，使用管理员 `admin` 登录。初始密码由系统生成，可通过以下命令查看：

```bash
docker exec assetterm cat /data/secrets/admin-password
```

使用 `docker logs -f assetterm` 查看日志。请保留并备份 `assetterm-data` 数据卷，其中包含数据库、凭据加密密钥和实例信息。

远程访问时，将 `ASSETTERM_ORIGIN` 改为**浏览器实际访问的完整来源**，包含协议和端口，末尾不加斜杠。使用反向代理时请配置 HTTPS 和 WebSocket 转发；HTTP 不会加密登录信息和终端流量。

### 镜像版本

| 标签 | 内容 | 数据库 |
| --- | --- | --- |
| `1.1.0` | 完整应用 | 内置 MySQL 8.4 |
| `latest` | 完整应用，当前指向 `1.1.0` | 内置 MySQL 8.4 |
| `1.1.0-slim` | 不内置 MySQL 的应用镜像 | 需要外部 MySQL |

当前镜像支持 Linux amd64。轻量版的外部数据库配置、管理员初始化和持久化密钥说明见 [Docker Hub 部署文档](https://hub.docker.com/r/alrexone/assetterm)。

## 技术栈

| 层次 | 技术 |
| --- | --- |
| 后端 | Rust、Axum、Tokio、SQLx、russh |
| 前端 | React、TypeScript、Vite、xterm.js |
| 数据 | MySQL、SQLx 数据库迁移 |
| 接口 | HTTP API、WebSocket 终端与传输、OpenAPI / Swagger UI |
| 部署 | Docker 完整版与轻量版镜像 |

服务启动时会检查并执行数据库迁移。`/docs.html` 是 API 文档，`/health` 和 `/ready` 分别用于进程及数据库就绪检查。目前中转站文件使用浏览器存储，其存储与生命周期设计仍在后续计划中。

## 后端开发

需要 Rust 1.100.1，以及可访问的 MySQL 8 数据库和具备迁移、读写权限的账号。以下示例用于启动后端服务。

```bash
export ASSETTERM_DB_HOST=127.0.0.1
export ASSETTERM_DB_PORT=3306
export ASSETTERM_DB_NAME=assetterm
export ASSETTERM_DB_USER=assetterm
export ASSETTERM_DB_PASSWORD='替换为数据库密码'
export ASSETTERM_DB_TLS=required
export ASSETTERM_ORIGIN=http://localhost:8080
export ASSETTERM_BIND=127.0.0.1:8080
export ASSETTERM_ADMIN_USERNAME=admin
export ASSETTERM_ADMIN_PASSWORD='替换为至少12字节的初始管理员密码'
export ASSETTERM_CREDENTIAL_ACTIVE_KEY=default
export ASSETTERM_CREDENTIAL_KEYS='{"default":"替换为64位十六进制随机密钥"}'

cargo run --locked --manifest-path server/Cargo.toml -- serve
```

可用 `openssl rand -hex 32` 生成密钥，请妥善保存。重新部署或恢复数据库时须使用原密钥，否则无法解密已保存的 SSH 凭据。空数据库会创建指定的管理员；已有用户不会被重置。可信本地测试数据库未启用 TLS 时，可显式设置 `ASSETTERM_DB_TLS=disabled`。

## 下一步计划

以下为开发方向，暂不代表具体发布时间：

- [ ] 完善 Transfer Station（中转站）的存储和生命周期设计。
- [ ] 优化用户管理。
- [ ] 增加多租户使用和权限管理。
- [ ] 构建 Windows 客户端分支。

## 反馈

欢迎通过 [GitHub Issues](https://github.com/SmallFlames/AssetTerm/issues) 反馈问题或建议。提交前请移除密码、令牌、私钥和敏感基础设施信息。
