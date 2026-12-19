<div align="center">

# AssetTerm

**连接资产，专注当下。**

面向效率的浏览器 SSH 工作空间。

[English](README.md) · [Docker Hub](https://hub.docker.com/r/alrexone/assetterm) · [问题反馈](https://github.com/SmallFlames/AssetTerm/issues)

</div>

AssetTerm 不只是传统的 SSH 工具，而是一个专注效率的工作空间。它将资产、终端会话和文件传输整合在一起，减少上下文切换，让你专注当前任务。

![AssetTerm 登录页面](assets/login.jpg)

## 为高效工作而设计

| Ctrl + K 快速查找与操作 | 四宫格与广播会话 |
| --- | --- |
| ![全局快捷搜索](assets/quick-search.jpg) | ![四宫格广播会话](assets/grid-before-demo.jpg) |
| 搜索资产并直接进入会话。 | 多会话协作，将标签拖入窗格即可替换。[查看替换结果 →](assets/grid-after-demo.jpg) |
| **文件中转站** | **快捷键设置** |
| ![文件中转站](assets/transfer-station.jpg) | ![快捷键设置](assets/shortcuts.jpg) |
| 在传输工作流中集中整理文件。 | 在设置中查看快捷键并检测冲突。 |

*截图使用隔离环境中的演示数据。分屏布局和拖拽替换状态来自实际操作；终端输出为模拟展示。*

AssetTerm 还支持资产分组、SSH 凭据加密保存、主机身份检查、可选 TOTP 双因素认证、JSON Lines 日志和数据库迁移。目前中转站文件使用浏览器存储，其存储和生命周期设计仍在后续计划中。

## 快速启动

使用内置 MySQL 的完整镜像，启动后访问 `http://127.0.0.1:8888`：

```bash
docker run -d \
  --name assetterm \
  --restart unless-stopped \
  -p 8888:8080 \
  -v assetterm-data:/data \
  -e ASSETTERM_ORIGIN=http://127.0.0.1:8888 \
  alrexone/assetterm:1.1.0
```

初始化后使用 `admin` 登录。查看自动生成的密码及服务日志：

```bash
docker exec assetterm cat /data/secrets/admin-password
docker logs -f assetterm
```

请保留并备份 `assetterm-data` 数据卷，其中包含数据库和凭据加密密钥。远程访问时，将 `ASSETTERM_ORIGIN` 设置为浏览器实际使用的协议、主机和端口，并在反向代理中配置 HTTPS 和 WebSocket 转发。

`1.1.0` 和 `latest` 内置 MySQL 8.4；`1.1.0-slim` 使用外部 MySQL。当前镜像支持 Linux amd64。轻量版启动命令和配置见 [Docker Hub](https://hub.docker.com/r/alrexone/assetterm)。

## 技术栈

Rust · Axum · Tokio · SQLx · russh · MySQL · React · TypeScript · Vite · xterm.js · Docker

工作空间使用 HTTP API 和 WebSocket 通信，交互式 OpenAPI 文档位于 `/docs.html`。

## 下一步计划

- [ ] 完善 Transfer Station（中转站）的存储和生命周期设计。
- [ ] 优化文件传输能力。
- [ ] 增加多租户使用和权限管理。
- [ ] 构建 Windows 客户端分支。

以上为计划方向，暂不代表具体发布时间。欢迎通过 [GitHub Issues](https://github.com/SmallFlames/AssetTerm/issues) 反馈；分享日志前请移除敏感信息。
