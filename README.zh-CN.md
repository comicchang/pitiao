<p align="center">
  <img src="docs/assets/pitiao-banner.png" alt="PiTiao Hero Banner" width="100%" />
</p>

<h1 align="center">PiTiao · 批条</h1>

<p align="center">
  <strong>给 AI Agent 与远程开发机开单次 SSH / GPG 签名批条 · 零私钥暴露 · Telegram Mini App 直连 HTTPS 审批</strong>
</p>

<p align="center">
  <a href="https://github.com/comicchang/pitiao/actions/workflows/ci.yml"><img src="https://github.com/comicchang/pitiao/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-34d399.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Go-1.23%20零第三方依赖-38bdf8.svg" alt="Go 1.23 零依赖" />
  <img src="https://img.shields.io/badge/客户端-Python%203%20标准库-38bdf8.svg" alt="Python 3 标准库" />
  <img src="https://img.shields.io/badge/SSH-受控%20SSH__AUTH__SOCK-ef4444.svg" alt="受控 SSH_AUTH_SOCK" />
  <img src="https://img.shields.io/badge/签后缓存-0s%20立即清零-10b981.svg" alt="签后缓存清零" />
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="#架构全景与安全画像">架构全景</a> ·
  <a href="#核心工程与安全特性">核心特性</a> ·
  <a href="#仓库目录结构">目录结构</a> ·
  <a href="#3-分钟离线验收">3 分钟验收</a> ·
  <a href="#生产部署与跨机使用">生产部署</a> ·
  <a href="#文档导航">文档导航</a>
</p>

---

**PiTiao（批条）**让 AI Coding Agent、隔离容器或远程开发机在不接触任何私钥、且不让宿主机 `gpg-agent` 长期解锁的前提下，按需向你申请单次签名“批条”，完成 `ssh`、`git push`、`git commit -S`、`git tag -s` 与通用 GPG 产物签名——**无需在任何目标服务器上部署 SSH CA 或维护主机白名单**。

> **安全与证据纪律**：GPG 密码只在 Telegram Mini App WebView 中经**直连 HTTPS** 提交给你的网关宿主机，**绝不经过 Telegram 聊天消息或服务器**。本仓库所有架构图、测试样本与示例配置均为 100% 合成脱敏数据，零私有遥测与零真实凭据。

---

## 架构全景与安全画像

<p align="center">
  <img src="docs/assets/architecture-overview.svg" alt="PiTiao 架构全景" width="100%" />
</p>

<p align="center">
  <img src="docs/assets/security-and-profile.svg" alt="PiTiao 安全加固对比与审批状态机" width="100%" />
</p>

---

## 核心工程与安全特性

| 维度 | 可验证工程能力 | 权威源码 |
|---|---|---|
| **Agent 零私钥** | 容器与远端电脑不存放 `.gnupg` 或 `.ssh` 私钥，仅访问受控签名出口 | [`docker-compose.yaml.example`](docker-compose.yaml.example)、[`scripts/remote-ssh-agent`](scripts/remote-ssh-agent) |
| **直连 HTTPS 批条** | Telegram Mini App 校验 `initData` HMAC-SHA256 + 5 分钟防重放 + 精确 `user.id` + 256-bit 一次性令牌 + 3 次错误锁定 | [`auth.go`](auth.go)、[`approval.go`](approval.go)、[`web/app.html`](web/app.html) |
| **受控 `SSH_AUTH_SOCK`** | 解析 RFC 4252 §7 与 `SSHSIG`，拦截所有写操作（`FAILURE 5`），复用 GPG `[A]` SSH 子密钥，目标服务器零改动 | [`ssh_agent.go`](ssh_agent.go)、[`scripts/remote-ssh-agent`](scripts/remote-ssh-agent) |
| **签后缓存 0s 清零** | 每次单签后立即执行 `CLEAR_PASSPHRASE --mode=normal <keygrip>`（已在 GPG 2.4+ 实测清零） | [`gpg_sign.go`](gpg_sign.go)、[`ssh_agent.go`](ssh_agent.go) |
| **原生 `git commit -S`** | `remote-gpg-sign` 可直接设为 `git config gpg.program`，自动提取 commit/tag 摘要并输出 `[GNUPG:] SIG_CREATED`，只读命令自动透传本机 `gpg` | [`scripts/remote-gpg-sign`](scripts/remote-gpg-sign)、[`scripts/test_clients.py`](scripts/test_clients.py) |
| **TOCTOU 防篡改** | 签名执行前二次核对载荷与可选 Arch `.pkg.tar.zst` 包集合的 SHA-256 摘要 | [`gpg_sign.go`](gpg_sign.go)、[`main_test.go`](main_test.go) |
| **零第三方依赖** | 纯 Go 1.23 标准库静态二进制（`CGO_ENABLED=0`）+ 纯 Python 3 标准库客户端 | [`go.mod`](go.mod)、[`Makefile`](Makefile) |
| **离线卫生门禁** | 自动化脱敏正则扫描、追踪二进制白名单、SVG XML 校验与 Markdown 相对链接检查 | [`scripts/test_repo_guardrails.py`](scripts/test_repo_guardrails.py) |

---

## 仓库目录结构

```text
.
├── main.go                     # HTTP/TLS 1.3 RPC、Mini App 服务端、证书热重载与 Bot 轮询
├── auth.go                     # Telegram Mini App initData HMAC-SHA256 与防重放校验
├── approval.go                 # 一次性令牌批条状态机与 3 次错误熔断
├── ssh_agent.go                # RFC 4252 §7 解析、本地受控 SSH_AUTH_SOCK、PRESET/CLEAR 流程
├── gpg_sign.go                 # Loopback GPG 签名器与可选 Arch Repo TOCTOU 流水线
├── telegram.go                 # HTML 转义批条审批卡片与管理员指令
├── main_test.go                # Go 单元与竞态（-race）审批流测试
├── web/app.html                # 内嵌 Telegram Mini App（严格 CSP、零 innerHTML XSS）
├── scripts/
│   ├── remote-ssh-agent        # 跨平台受控 SSH_AUTH_SOCK 客户端（TLS SNI + 绕过系统代理）
│   ├── remote-gpg-sign         # 通用 GPG 签名客户端 + 原生 git gpg.program 适配
│   ├── approve-repo            # 可选 Arch Repo 签名发布触发器
│   ├── test_clients.py         # Unix Socket OpenSSH Agent 与 Git --status-fd 真实协议测试
│   └── test_repo_guardrails.py # 脱敏、二进制白名单、SVG XML 与文档链接守卫
├── systemd/pitiao.service      # 加固 systemd --user 服务单元模板
├── docs/assets/                # Hero Banner、Social Preview 与矢量架构/安全画像 SVG
├── .github/                    # CI 工作流、PR 模板、Issue 表单与 CODEOWNERS
├── Dockerfile                  # 多阶段静态 Go 构建与精简运行镜像
├── docker-compose.yaml.example # 仅挂载受控 socket 的非信任 Agent 容器示例
├── Makefile                    # 统一离线验证与安装入口
└── .env.example                # 脱敏配置模板
```

---

## 3 分钟离线验收

无需 Telegram Bot、TLS 证书或真实 GPG 钥匙串，克隆后一条命令跑完全量离线门禁：

```bash
git clone https://github.com/comicchang/pitiao.git
cd pitiao

# 依次运行：go vet、go test -race、Python 语法与协议测试、仓库脱敏/二进制/链接门禁、静态编译
make check
```

初始化本机运行配置（仓库外存放，权限 `0600`）：

```bash
install -d -m 700 ~/.config/pitiao
cp .env.example ~/.config/pitiao/env
chmod 600 ~/.config/pitiao/env
```

---

## 生产部署与跨机使用

### 1. 钥匙串宿主机准备

在 `~/.gnupg/gpg-agent.conf` 中启用 SSH 支持、loopback pinentry 与单次预设口令：

```conf
enable-ssh-support
allow-loopback-pinentry
allow-preset-passphrase
```

重载 `gpg-agent` 并查看 `[S]` 签名子密钥与 `[A]` SSH 子密钥的 Keygrip：

```bash
gpgconf --reload gpg-agent
gpg --list-secret-keys --with-keygrip
```

### 2. 安装并启动 `systemd --user` 服务

```bash
make install
install -d ~/.config/systemd/user
cp systemd/pitiao.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now pitiao.service

# 本地 Unix RPC 健康检查
curl --unix-socket "$XDG_RUNTIME_DIR/pitiao/rpc.sock" http://localhost/healthz
```

### 3. 本机容器 / Agent 接入

仅挂载受控 socket 目录（严禁挂载 `~/.gnupg` 或真实 `S.gpg-agent.ssh`，参考 [`docker-compose.yaml.example`](docker-compose.yaml.example)）：

```bash
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/pitiao/ssh-agent.sock"
ssh-add -L          # 立即返回 GPG [A] 公钥，无需审批
ssh user@server     # 触发 Telegram Mini App 单次签名批条
```

### 4. 跨机远程客户端（局域网 / Tailscale TLS 1.3）

在网关宿主机上仅监听私网接口（严禁将 `10444` 暴露至公网）：

```env
RPC_TCP_LISTEN_ADDR=192.168.1.10:10444,100.64.0.10:10444
RPC_SHARED_TOKEN=<`openssl rand -hex 32` 生成的随机令牌>
```

在远程开发机（macOS / Linux）写入 `~/.config/pitiao/client.env`（`chmod 600`）：

```env
GATEWAY_URL=https://sign.example.com:10444
GATEWAY_HOST=192.168.1.10
GATEWAY_TOKEN=<同上 RPC_SHARED_TOKEN>
```

无本地私钥直接使用：

```bash
# 查看 PiTiao 托管的 SSH 公钥
remote-ssh-agent --list

# 一次性受控 SSH 登录或 git push
remote-ssh-agent -- ssh user@server hostname
remote-ssh-agent -- git push origin main

# 无本地 GPG 私钥执行 git commit -S / git tag -s
git config --global gpg.program /path/to/remote-gpg-sign
git commit -S -m "通过 PiTiao 远程批条签名"
git tag -s v2.0.0 -m "Release v2.0.0"

# 通用文件 GPG 分离签名（单次载荷上限 256 KiB；大包建议签署 SHA256SUMS 清单）
remote-gpg-sign --mode detach-armor --label SHA256SUMS --reason "Release v2.0" \
  --in SHA256SUMS --out SHA256SUMS.asc
```

### 5. Telegram Bot 管理员指令

| 指令 | 说明 |
|---|---|
| `/status` | 查看当前待审批批条数（若开启 Arch Repo 流水线则一并显示待签包数） |
| `/publish` | 手动触发 Arch Linux 软件源打包签名发布（可选流水线） |
| `/lock` | 紧急熔断：立即作废全部待审批批条并重载锁定 `gpg-agent` |

---

## 文档导航

- [`docs/repo-signing-ops.md`](docs/repo-signing-ops.md) — Arch Repo 签名发布设计方案、`/repo` 一键直开入口、同步验密+异步发布状态机与运维排障手册。


- **English README**：[`README.md`](README.md)
- **安全策略与信任边界**：[`SECURITY.md`](SECURITY.md)
- **贡献指南与离线开发**：[`CONTRIBUTING.md`](CONTRIBUTING.md)
- **更新日志**：[`CHANGELOG.md`](CHANGELOG.md)
- **演进路线图**：[`ROADMAP.md`](ROADMAP.md)
- **行为准则**：[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **配置项模板**：[`.env.example`](.env.example)

---

## 开源协议与免责声明

本项目基于 [MIT License](LICENSE) 开源。

本软件按“原样”提供，不附带任何明示或暗示的担保。部署者须自行保障钥匙串宿主机、TLS 证书、私网 RPC 隔离边界与 Telegram 管理员凭据的安全；请勿将 `RPC_TCP_LISTEN_ADDR` 暴露至非受信公网，也勿将宿主 `~/.gnupg` 目录挂载至非信任 Agent 容器中。

<!-- 给 AI 配私钥就像把家门钥匙交给刚学会开门的二哈——PiTiao（批条）存在的唯一意义，就是让它在门口乖乖按门铃。 -->
