<p align="center">
  <img src="assets/logo.png" width="96" height="96" alt="Qoder OAuth logo">
</p>

<h1 align="center">Qoder OAuth for CLIProxyAPI</h1>

<p align="center">
  把 <b>Qoder 中国版（qoder.com.cn）/ 国际版（qoder.com）</b> 个人额度与多账号池原生接入 <a href="https://github.com/router-for-me/CLIProxyAPI">CLIProxyAPI</a>（免装桌面端，原生支持云端 Linux 部署、多账号轮询与每日定时签到领积分）
</p>

## 核心特性

| 能力 | 说明 |
| --- | --- |
| **云端免回调扫码/网页登录** | 基于 Qoder 官方 PKCE 设备码流（`/device/selectAccounts` → `/api/v1/deviceToken/poll`）：云端生成授权链接，你在任意本地电脑/手机浏览器（多账号开无痕窗口）扫码或登录确认，**云端自动轮询取票落盘**，无需开放回调端口，也无需粘贴 `127.0.0.1` 回调链接 |
| **多账号独立设备身份 & 自动轮询** | 每个账号独立生成并持久化专属 `machine_id`（`oauth/qoder-<hash>.json`），**绝不挤掉你本地 Windows 电脑已登录的 Qoder CN 客户端**；接入 CPA 原生多账号调度器自动轮询负载均衡 |
| **纯 Go 标准库 COSY 网关协议** | 纯 Go 标准库实现 Qoder 网关 `COSY`（RSA-PKCS1 + AES-128-CBC + MD5）签名与自定义 Base64 三段置换编解码，零第三方依赖，支持流式 SSE、工具调用（`tools`）、图片多模态与深度思考（`reasoning_content`） |
| **智能容灾与节点/账号自动切换** | 自动发现账号专属 `remote_agent` 节点；遇 `105` 自动单飞续期重试，遇 `110`（单节点日限）自动切换候选节点，全部耗尽或遇 `112`（额度耗尽）时携带 `Retry-After` 返回 `429` 触发 CPA 自动冷却并切到下一账号 |
| **每日定时自动签到领积分** | 内置后台定时签到器（默认 `09:00` 北京时间预检 + `10:05` 官方新积分开窗自动补签，带额度前后回读核验），并可在管理面板一键手动触发签到 |
| **可视化管理面板** | `/v0/resource/plugins/qoder/panel` 一站式查看账号池总 Credits、套餐余额与签到加油包余额、发起网页登录、导入 PAT（`pt-...`）或 `dt-...|drt-...`、一键签到 |

> [!WARNING]
> 本项目仅供个人学习与技术交流。请仅使用你自己合法拥有的账号，遵守 Qoder 服务条款，切勿伪造设备指纹或用于违规商业用途。

---

## 配置示例（`config.yaml`）

```yaml
plugins:
  enabled: true
  configs:
    qoder:
      enabled: true
      region: "cn"                    # 默认 cn（中国版 qoder.com.cn），可选 global（国际版 qoder.com）
      model_prefix: "qoder"           # 默认前缀 qoder/（如 qoder/Qwen3.7-Plus）
      checkin_enabled: true           # 开启每日定时自动签到
      checkin_time: "09:00"           # 每日定时检查时间（早于 10:00 时会自动在 10:05 补签当日新开窗积分）
      checkin_timezone: "Asia/Shanghai"
      umid_auto_download: true        # Linux 云端自动从官方 qoderclicn 包提取 runtime-info（SHA-512 校验）
```

---

## 云端多账号登录与轮询说明

### 1. 添加多个 Qoder 账号
- **方式 A（面板一键添加，支持切换 CN / Global）**：打开插件面板 `/v0/resource/plugins/qoder/panel` → 选择「中国版」→ 点击 **「+ 生成网页登录链接」** → 在你电脑浏览器的**无痕窗口**打开链接扫码/登录账号 1 → 云端自动检测并落盘；关掉无痕窗口再开一个新无痕窗口重复即可添加账号 2、账号 3。
- **方式 B（CPA 原生账号授权弹窗）**：在 CPA 后台「账号授权 → 添加账号 → Qoder」同样直接打开生成的网页链接完成登录，CPA 会自动轮询落盘。
- **方式 C（导入 PAT 或 Token）**：支持在 `https://qoder.com.cn/account/integrations` 生成 Personal Access Token（`pt-...`）直接粘贴导入，或导入 `备注|dt-...|drt-...`。

### 2. 关于每日签到领积分的两个重要官方规则
1. **开窗时间（10:00 UTC+8）**：Qoder 官方每日 100 Credits 活动在每天 **北京时间 10:00** 刷新（10:00～次日 10:00）。因此当你保持 `checkin_time: "09:00"` 时，插件会在 **09:00 先做一次早间漏签预检**（防止前一日 10:00 后的窗口忘领），并在 **10:05 自动执行当日新窗口签到**（若上游延迟下发，10:00～10:50 内最多自动补试 2 次）。
2. **账号资格与同设备限领**：
   - 官方自 2026 年 11 月起仅向 **Pro 试用期及 Lite / Pro / Pro+ / Ultra 订阅账号**下发每日 100 Credits 活动（纯免费版账号上游不下发该活动行）。
   - **同服务器 UMID 每日限领 1 号**：Qoder 签到接口按物理机/实例的官方 UMID（`runtime-info`）限制**同一台机器每天最多 1 个账号领取**，同机第 2 个号会返回 `SAME_PERSON_ALREADY_CLAIMED`（**注意：这只影响每日签到领 100 积分，完全不影响云端 CPA 同时挂载 N 个账号轮询调用模型额度！**）。多账号签到建议：云端 CPA 自动签主力号 1，你本地电脑/手机客户端顺手签号 2，或其余账号跑在独立轻量容器/GitHub Actions Runner。

---

## 上传 GitHub 与上架 CPA 插件商店

完整步骤见 **[docs/STORE_REGISTRATION.md](docs/STORE_REGISTRATION.md)**。
