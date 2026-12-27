# cpa-qoder

Native **CLIProxyAPI v8** plugin (`c-shared`) for **Qoder International (`qoder-intl`)** and **Qoder CN (`qoder`)**, sharing the exact architecture of `cpa-qwenwork` and absorbing production hardening from `shuishuipingan/qoder2api-hub` and `cxy2730/CLIProxyAPI-freetier2api-plugin`.

## Highlights
- **International-first dual region**: `qoder-intl` (`api3.qoder.sh` → `api2.qoder.sh` failover) & `qoder` (`gateway.qoder.com.cn`).
- **3-protocol native support**: OpenAI Chat Completions (`openai`), Anthropic Messages (`claude`), and OpenAI Responses (`openai-response`) with cache-adjusted token accounting.
- **Anti-risk & stability**:
  - UUIDv4-shaped stable per-account device fingerprint (aligned with official client; pure random per-request IDs).
  - `Identity Guard` (neutralizes third-party agent attribution sentences such as `"You are Claude Code,"` / `"powered by DeepSeek Harness."` to avoid HTTP 200 + `403/10605` fake-queue rejections while exempting `Qoder`).
  - DeepSeek multi-turn `reasoning_content` LRU backfill (`dmodel`, `dfmodel`, `deepseek*`).
  - 29MB preflight body-size guard (prevents Alibaba SLB 30MB RST account-pool loops).
  - Pre-commit SSE buffering, envelope `statusCodeValue` unwrapping, `event: finish` synthesis, nested `isQueued` retry waits, `<think>` tag filter, same-index `tool_call.id` slot split, reactive `$ref` schema mend, and per-`(account × model)` cooldowns.
- **Auth & Ops**: PKCE OAuth device flow, `pt-` PAT headless login, `qoder2api-hub` `secret` JSON import/export, strict ownership (never steals WorkBuddy `dt-` credentials), `/sash/api/v2/me/usage` 3-bucket quota, UTC+8 10:00 daily check-in, Pro upgrade claim, and embedded CPAMP console at `/v0/resource/plugins/cpa-qoder/panel`.
