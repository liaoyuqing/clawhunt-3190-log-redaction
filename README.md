# 会员空间平台 · 结构化日志与落盘前脱敏

一条访问日志一行 JSON 写到 stdout，脱敏发生在序列化之前；uvicorn 自带的默认访问日志
（`INFO: <addr> - "GET /path" 200`）被关闭，改由请求日志中间件输出同一套脱敏后的 JSON。

技术栈：Python 3.11+ / FastAPI / uvicorn；脱敏只用标准库（`re`、`logging`），无第三方依赖。

## 目录

```
app/
  core/context.py         请求上下文（request_id / org_id / site_id / user_id）
  core/redaction_rules.py 脱敏规则配置：敏感键名、值模式、掩码样式、请求体白名单
  core/redaction.py       递归脱敏器（dict / list 嵌套、深度与环保护）
  core/logging.py         JSON Formatter + 脱敏 Filter + uvicorn.access 关闭
  middleware/request_logging.py  纯 ASGI 请求日志中间件
  api/routes.py           演示接口（健康检查 / 会员查询 / 登录），数据全部虚构
config/uvicorn-log-config.json  uvicorn dictConfig，访问日志重定向到本项目的 JSON handler
benchmarks/               记录样本、批量计时器、独立基准脚本
scripts/uvicorn_probe.py  启动真实 uvicorn 并断言 stdout 中没有默认访问日志行
tests/                    pytest 用例（值、嵌套、字段、中间件、基准、真实 uvicorn）
docs/checks/              每条验收标准的实跑记录（命令 + 输出）
```

## 快速开始

```
python -m venv .venv
python -m pip install -r requirements-dev.txt

# 运行服务 (监听地址与端口由 APP_HOST / APP_PORT 决定)
python -m app

# 全量测试
python -m pytest -q
```

容器镜像：`docker build -t member-space-logging .` 后 `docker run` 启动；镜像内同样用
`config/uvicorn-log-config.json` 装配日志，因此不会出现默认访问日志格式。

## 日志字段

字段集合固定，缺失值写 `null`。时间戳统一 UTC，毫秒精度，ISO 8601 带 `Z`。

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `ts` | string | 记录时间，ISO 8601 UTC，例如 `2026-12-14T02:00:00.000Z` |
| `level` | string | 日志级别 |
| `logger` | string | logger 名称，例如 `app.access` / `app.main` |
| `msg` | string | 事件名，例如 `http.request` |
| `request_id` | string | 由中间件生成或沿用请求头 `X-Request-ID`，并回写响应头 |
| `org_id` | string/null | 内部组织 UUID，只接受合法 UUID |
| `site_id` | string/null | 内部站点 UUID，只接受合法 UUID |
| `user_id` | string/null | 内部用户 UUID；传入姓名等非 UUID 值时直接丢弃 |
| `route` | string/null | 只记录路径，不含 query string |
| `status` | number/null | HTTP 状态码 |
| `duration_ms` | number/null | 请求耗时，毫秒，保留 3 位小数 |
| `env` | string | 运行环境，来自 `APP_ENV`，默认 `local` |

访问日志额外包含 `method`；白名单命中的请求还会带 `request_body` / `request_bytes` /
`response_body` / `response_bytes` / `body_truncated`。

## 脱敏规则

### 键名规则（整个值替换为 `[REDACTED]`）

键名大小写不敏感，`-` 归一化为 `_`；命中精确名、`term_` 前缀或 `_term` 后缀都算命中，
因此 `user_password`、`password_hash`、`X-Auth-Token` 同样会被替换。

| 键名关键词 |
| --- |
| `password` / `passwd` / `secret` |
| `token` / `access_token` / `refresh_token` / `authorization` / `cookie` |
| `totp` / `otp_code` |
| `id_card` / `bank_card` |

`dict` 与 `list` 递归处理；深度上限 6 层，超过上限或检测到对象环时返回 `[REDACTED]`。

### 值规则（在普通文本中按形态识别）

| 类型 | 形态 | 输出 |
| --- | --- | --- |
| 手机号 | 11 位、`1[3-9]` 开头、两侧不紧邻字母数字 | 保留前 3 后 4：`139****5678` |
| 身份证号 | 18 位，末位可为 `X` | 只留首尾各 1 位：`1****************X` |
| 邮箱 | 常规邮箱 | 保留首字符与域名：`l***@example.com` |
| JWT | 三段以点分隔的 base64url 串 | 整体替换为 `[JWT]` |
| 银行卡号 | 16~19 位数字且通过 Luhn 校验 | 只留后 4 位：`************1111` |
| 自由文本口令 | `password=...` / `token: ...` 等敏感键值对 | 值替换为 `[REDACTED]` |

优先级：键名规则先于值规则；值规则内 JWT → 邮箱 → 身份证 → 手机号 → 银行卡。
长度不足、Luhn 校验失败的纯数字串（订单号、日期）保持原样。

### 请求体与响应体

默认完全不读取、不记录。只有 `LOG_BODY_ALLOWLIST` 声明的方法 + 路径才会缓存请求/响应体，
读取上限 4096 字节，超出标记 `body_truncated`，记录时同样走上述全部脱敏规则。

```
# 只有这两个请求会记录 body；尾部 * 表示路径前缀
LOG_BODY_ALLOWLIST="POST /api/v1/members/lookup,POST /api/v1/members/login/*"
```

### 为什么用 logging.Filter 而不是 structlog processor

1. 标准库即可覆盖所有 logger —— 包括 uvicorn 自己的 logger，无需给第三方库注入 processor；
2. Filter 在 Formatter 之前执行，天然满足「序列化之前脱敏」；
3. Formatter 在 `json.dumps` 之前会对最终字段字典再做一次递归脱敏，形成双保险；
4. 零额外依赖，镜像更小，行为更容易被 pytest 覆盖。

## 关闭 uvicorn 默认访问日志

`config/uvicorn-log-config.json` 中 `uvicorn.access` 的 `handlers` 为空、`propagate=false`、
`level=CRITICAL`；`app.core.logging.configure_logging()` 还会在运行期把该 logger 设为
`disabled=True`。因此 stdout 里不会出现默认格式的访问日志，访问记录只由中间件输出。

`scripts/uvicorn_probe.py` 会启动真实 uvicorn 进程，请求两个接口后检查：

* 默认格式访问日志行数为 0；
* 非 JSON 行数为 0；
* `logger=app.access` 的 JSON 行数量与请求数一致；
* 手机号、邮箱、JWT 明文不出现；
* `X-Request-ID` 原样回写。

## 性能

脱敏器针对每条日志做了三件事：键名匹配结果缓存、按触发字符决定跑哪条值正则、
数字串用一条带边界的正则一次替换。基准记录为 19 字段（含嵌套 dict/list 与中文自由文本）。

测量方法：把 200 次调用放进一个批次，用批次总耗时除以次数得到单次毫秒数，重复 100 个
批次后取均值与分位数，同时输出 CPU 时间口径，避免宿主调度抖动干扰。阈值 0.2 ms。

```
python -m benchmarks.bench_redaction
```

实测均值约 0.1 ms（详见 `docs/checks/ac3-benchmark.log`）。

## 配置项

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `APP_ENV` | `local` | 写入 `env` 字段 |
| `LOG_LEVEL` | `INFO` | root logger 级别 |
| `LOG_BODY_ALLOWLIST` | 空 | 记录请求/响应体的白名单，逗号分隔 |
| `LOG_TRACEBACK` | 空 | 设为 `1` 时错误日志附带完整堆栈 |
| `APP_HOST` / `APP_PORT` | 空 / `8000` | `python -m app` 的监听地址与端口 |

## 测试与验收证据

| 验收标准 | 用例 | 证据 |
| --- | --- | --- |
| 手机号/身份证/邮箱/JWT/口令被脱敏 | `tests/test_redaction_values.py` | `docs/checks/ac1-values.log` |
| 嵌套 dict/list 中的敏感键被替换 | `tests/test_redaction_nested.py` | `docs/checks/ac2-nested.log` |
| 单条日志脱敏 < 0.2 ms | `tests/test_benchmark.py`、`benchmarks/bench_redaction.py` | `docs/checks/ac3-benchmark.log` |
| 无 uvicorn 默认访问日志 | `tests/test_access_log.py`、`scripts/uvicorn_probe.py` | `docs/checks/ac4-uvicorn-access.log` |

全量测试：`python -m pytest -q`，记录见 `docs/checks/full-suite.log`。