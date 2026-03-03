# auth-gateway-stress-kit

用于验证 Auth Gateway 稳定性的最小压测工具集，同时包含去敏后的 `auth-gateway` 本体源码。

## 提供内容

- `scripts/stress-auth.js`
  - 覆盖登录、CSRF、settings get/save、并发保存、超大包体、logout、未授权 WS 升级拦截
- `auth-gateway/`
  - 去敏发布版网关源码（`server.js`、`Dockerfile`、`public/`、`.env.example`、修复说明）
- `docs/INTERVIEW_CASE_AUTH_GATEWAY.md`
  - 这次修复的完整复盘（可用于面试叙述）

## 环境要求

- Node.js >= 18（内置 `fetch`）
- 目标网关默认地址：`http://127.0.0.1:28100`

## 快速开始

```bash
npm run stress
```

## 常用参数

```bash
GATEWAY_BASE=http://127.0.0.1:28100 \
AUTH_USERNAME=portal \
AUTH_PASSWORD=change_this_password_now \
STRESS_CONCURRENCY=50 \
STRESS_REQUESTS=400 \
STRESS_JITTER_MS=80 \
npm run stress
```

参数说明：

- `GATEWAY_BASE`：网关入口
- `AUTH_USERNAME` / `AUTH_PASSWORD`：登录凭据
- `STRESS_CONCURRENCY`：并发数（默认 20）
- `STRESS_REQUESTS`：总请求数（默认 120）
- `STRESS_TIMEOUT_MS`：单请求超时（默认 30000）
- `STRESS_JITTER_MS`：每次请求随机抖动上限（默认 120）
- `STRESS_OVERSIZE_BYTES`：超大包体验证大小（默认 22MB）

## 输出判定

脚本最后会输出：

- 每项检查 `PASS/FAIL`
- 并发保存的 `p50/p95/max` 与成功率
- 汇总 `failed=X/Y`

建议将 `failed=0` 作为回归通过标准。

## License

MIT
