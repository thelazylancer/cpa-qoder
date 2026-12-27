# Third-Party Notices

This plugin implements a native CLIProxyAPI v8 provider for **Qoder** (International `qoder.com` / `qoder.sh` and China `qoder.com.cn`), matching the architecture of `cpa-qwenwork`.

Protocol knowledge and production hardening techniques were informed by the following open-source projects:

- **`shuishuipingan/qoder2api-hub`** (MIT): UUIDv4-shaped stable fingerprint derivation, `identity_guard` neutralization of third-party client attribution sentences, DeepSeek `reasoning_content` multi-turn backfill, Alibaba SLB 29MB preflight body guard, `api3.qoder.sh` → `api2.qoder.sh` endpoint failover, `pt-` PAT / `jrt-` jobToken flows, and Pro-upgrade claim endpoints.
- **`cxy2730/CLIProxyAPI-freetier2api-plugin`** (MIT): Cosy RSA+AES session framing, custom base64 encoding, `parseModels` multi-category discovery, `ParseQueueSignal` nested queue handling, `/sash/api/v2/me/usage` three-bucket quota ordering, UTC+8 10:00 daily check-in window logic, and strict ownership separation from WorkBuddy `dt-` credentials.
- **`wearetheone777/dumate2api`** (MIT): DeepSeek reasoning backfill design and error taxonomy references.
- **`wicm84266964/Buddy2api`** (MIT): Qoder campaign header conventions and SSE chunk normalization references.
- **`router-for-me/CLIProxyAPI`** (MIT): Native plugin ABI/API SDK (`sdk/pluginabi`, `sdk/pluginapi`).
