# AssetTerm Backend

AssetTerm 的 Rust 后端，提供资产管理、SSH 会话、文件传输和账号等 API。此仓库仅包含后端源码及数据库迁移，不包含 Web 前端。

## 环境要求

- Rust 1.100.1（与项目镜像的构建版本一致）
- MySQL 8，预先创建数据库和用户，并授予数据库迁移及读写权限

## 启动

以下为 Linux shell 示例。数据库地址须从运行后端的机器可访问；将占位值替换为实际配置：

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

可通过 `openssl rand -hex 32` 生成凭据加密密钥。请安全保存密钥；重新部署或恢复数据库时须使用原密钥，否则无法解密保存的 SSH 凭据。`ASSETTERM_DB_TLS` 默认要求 TLS；本机可信测试环境如未启用 TLS，可显式设为 `disabled`。

后端启动时自动检查并执行 `migrations/` 中的数据库迁移。新数据库使用指定的管理员账号和密码初始化；已有用户不会被重置。`/health` 和 `/ready` 分别检查进程及数据库状态，OpenAPI 文档位于 `/docs.html`。静态前端文件未包含在本仓库中，因此仅启动后端不会提供完整 Web 页面。

后端日志使用 JSON Lines。请勿将真实密码、数据库配置或加密密钥提交到仓库。
