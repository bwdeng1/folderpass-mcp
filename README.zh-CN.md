# FolderPass MCP

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(仅标准库)-emerald.svg)](#为什么需要-folderpass-mcp)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP%20%2B%20OAuth%202.1-8b5cf6.svg)](#支持的网页端-ai)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[English](README.md) | 简体中文

**给 Gemini 网页版、Claude.ai、ChatGPT 发一张安全可控的本地目录通行证 —— 纯 Python 3.9+ 标准库，零第三方依赖。**

本地 AI CLI 额度用完了，网页端订阅额度却只能干瞪眼、来回复制粘贴？**FolderPass MCP** 在本机回环地址启动一个支持 Streamable HTTP 与 OAuth 2.1 (PKCE) 的轻量 MCP 服务，通过 Tailscale Funnel、Cloudflare Tunnel 或 ngrok 暴露唯一 `/mcp` 端点，让网页版 AI 安全读写你指定的白名单目录。

---

## 为什么需要 FolderPass MCP？

市面上的同类小脚本要么直接踩协议坑（Gemini 后端发 `Transfer-Encoding: chunked` 请求，只读 `Content-Length` 会直接握手报 400），要么默认把删文件和终端命令全开给网页端 AI。FolderPass MCP 专为**一次跑通**与**默认安全**设计：

| 能力项 | 常见轻量脚本 | FolderPass MCP |
|---|---|---|
| **运行时依赖** | 需要 Node.js / FastMCP / pip | **零依赖（仅 Python 3.9+ 标准库）** |
| **Chunked 请求兼容** | 只读 `Content-Length`，Gemini 易报 400 | **原生完整解码 RFC 9112 `chunked`** |
| **目录权限隔离** | 一刀切全读写 | **按目录配置 `ro`（只读）与 `rw`（读写）** |
| **防 AI 误改** | 直接覆盖原文件 | **写前自动快照 + `folderpass undo` 一键还原** |
| **代码/文档夹带密钥** | 原文发给云端模型 | **出站 Secret Shield 自动打码脱敏** |
| **高危工具（删/下/Shell）** | 默认全部开放 | **默认关闭并隐藏（需显式 `--allow-unsafe`）** |
| **服务重启后授权** | 令牌丢光，多账号全掉线 | **PIN 绑定持久化（改 PIN 即全员失效）** |

---

## 4 个核心特色

1. **按目录分级授权（`ro` 只读 / `rw` 读写）**  
   代码仓挂 `ro`，让网页 AI 安心看代码写方案但物理改不坏；笔记或草稿目录挂 `rw` 允许直接落盘。
2. **写前自动快照 + 一键回滚（`undo`）**  
   即使挂载的不是 Git 仓库，每次写入、替换、移动或删除前都会在本地留存只读权限快照，随时 `folderpass undo --latest` 秒级还原。
3. **出站密钥脱敏盾 + 原生 `chunked` 兼容**  
   返回 `read_file` / `search_text` 内容给云端 AI 前自动扫描 OpenAI/Anthropic Key、GitHub Token、AWS/Google Key、JWT、PEM 私钥等敏感凭据并打码为 `[REDACTED:<类型>]`；同时原生支持 `Transfer-Encoding: chunked`，解决 Gemini 自定义应用握手 400 坑。
4. **开箱体检与审计（`doctor` / `audit`）**  
   默认生成 16 位强随机 PIN、授权页默认隐藏宿主机绝对路径、拦截 `javascript:` 重定向与内网 SSRF、落盘零密钥 JSONL 审计日志，并提供 `folderpass doctor` 一键全链路体检。

![出站脱敏盾、只读目录拦截、JSONL 审计与 undo 回滚演示](docs/images/05-safeguards-undo.png)

---

## 支持的网页端 AI

任何支持 **Streamable HTTP MCP + OAuth 2.1（动态注册 + PKCE S256）** 的网页端 AI：

- **Gemini 网页版**（`gemini.google.com` → 设置 → 已关联的应用 → 自定义应用）
- **Claude 网页版**（`claude.ai` → Settings → Connectors → Add custom connector）
- **ChatGPT 网页版**（Developer Mode → Connectors）

---

## 3 分钟快速上手

### 1. 获取源码（无需 `pip install`）

```bash
git clone https://github.com/bwdeng1/folderpass-mcp.git
cd folderpass-mcp
```

（也支持可选安装：`pip install --no-deps -e .`）

### 2. 配置目录白名单

创建 `workspaces.json`（或先运行 `./bin/folderpass init` 生成模板）：

```json
{
  "notes": {
    "path": "/Users/yourname/Documents/notes",
    "mode": "rw"
  },
  "code": {
    "path": "/Users/yourname/Documents/projects",
    "mode": "ro",
    "ignore": ["dist/**", "node_modules/**", "*.local"]
  }
}
```

同样兼容极简写法（`{"notes": "/path/to/notes"}`，默认 `rw`），修改保存后热更新生效，无需重启服务。

### 3. 启动本地服务

```bash
./bin/folderpass serve --config workspaces.json --port 8787
```

终端会输出自动生成的 **16 位授权 PIN**（也可用 `--pin` 或环境变量 `FOLDERPASS_PIN` 指定）。

![FolderPass 启动与 doctor 全链路体检](docs/images/01-serve-doctor.png)

### 4. 开启公网 HTTPS 隧道

另开一个终端，三选一：

- **Tailscale Funnel（推荐，永久固定域名）：**
  ```bash
  sudo tailscale funnel --bg 8787
  # 建议同时在 serve 启动参数加上 --public-url https://<机器名>.<尾网名>.ts.net
  ```
- **Cloudflare 免费隧道（免注册，重启域名会变）：**
  ```bash
  cloudflared tunnel --url http://127.0.0.1:8787
  ```
- **ngrok：**
  ```bash
  ngrok http 8787
  ```

### 5. 在 Gemini 网页版绑定

1. 取公网域名末尾拼上 **`/mcp`**（例如 `https://your-host.ts.net/mcp`）。
2. 打开 `gemini.google.com` → 设置 → 已关联的应用 → 自定义应用 → 添加 → 粘贴地址 → 下一步。
3. 在弹出的 FolderPass 授权页确认挂载目录（`RO`/`RW` 标签），输入终端里的 PIN 确认授权。

![FolderPass 授权页（隐藏宿主机路径，展示 RO/RW 目录标签）](docs/images/02-authorize-pin.png)

![Gemini 网页版自动同步并列出 10 项安全模式工具](docs/images/03-gemini-bind.png)

4. 新开对话输入 `@` 呼出应用，发送实测指令：
   > 列出你当前能访问的工作区，并读取 `code` 里的 README 总结要点。

![Gemini 网页版 @ 呼出 FolderPass MCP 列出工作区并读档总结](docs/images/04-gemini-chat.png)

### 6. 随时体检排查

```bash
./bin/folderpass doctor --config workspaces.json --port 8787 --public-url https://your-host.ts.net
```

---

## 内置 MCP 工具清单

| 类别 | 工具名 | 需要 `rw` | 默认启用 |
|---|---|---|---|
| **只读与检索** | `list_workspaces`, `list_files`, `read_file`, `search_text`, `list_snapshots` | 否（`ro`/`rw` 均可） | 是 |
| **编辑** | `create_directory`, `write_file`, `replace_in_file`, `move_or_rename`, `write_binary_file` | 是 | 是 |
| **高危（需 `--allow-unsafe`）** | `delete_path`, `download_url_to_file`, `run_command` | 是 | **否**（安全模式下隐藏且拒绝调用） |

---

## 许可协议

[MIT](LICENSE)
