"""请求日志中间件：统一访问日志 + X-Request-ID + 白名单请求/响应体记录。

行为：
  * 生成或沿用 X-Request-ID（格式不合法则重新生成），并回写到响应头；
  * 每个请求输出一行 JSON（logger=app.access）：method / route / status / duration_ms，
    request_id / org_id / site_id / user_id 由请求上下文提供；
  * route 只记录路径，不记录 query string，避免查询串把手机号、邮箱带进日志；
  * 请求体与响应体默认完全不读、不记；只有 LOG_BODY_ALLOWLIST 声明的「方法 + 路径」
    才读取，读取上限 4096 字节，随后与其它字段一起在序列化前脱敏；
  * 只接受合法 UUID 的 X-Org-Id / X-Site-Id / X-User-Id，非法值（例如姓名）直接丢弃。
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Sequence
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.context import LogContext, safe_request_id, uuid_or_none
from app.core.redaction_rules import (
    MAX_LOG_BODY_BYTES,
    BodyLogRule,
    body_allowed,
    parse_body_allowlist,
)

_ACCESS_LOGGER = logging.getLogger("app.access")


def _decode_body(raw: bytes) -> Any:
    if not raw:
        return None
    text = raw.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except ValueError:
        return text[:512]


def _append_limited(buffer: bytearray, chunk: bytes) -> None:
    room = MAX_LOG_BODY_BYTES - len(buffer)
    if room > 0 and chunk:
        buffer += chunk[:room]


class RequestLogMiddleware:
    """纯 ASGI 中间件，避免 BaseHTTPMiddleware 的额外封装开销。"""

    def __init__(self, app: ASGIApp, body_rules: Sequence[BodyLogRule] | None = None) -> None:
        self.app = app
        self._body_rules = (
            tuple(body_rules)
            if body_rules is not None
            else parse_body_allowlist(os.getenv("LOG_BODY_ALLOWLIST"))
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        request_id = safe_request_id(headers.get("x-request-id"))
        context = LogContext(
            request_id=request_id,
            org_id=uuid_or_none(headers.get("x-org-id")),
            site_id=uuid_or_none(headers.get("x-site-id")),
            user_id=uuid_or_none(headers.get("x-user-id")),
        )
        method = (scope.get("method") or "GET").upper()
        route = scope.get("path") or "/"
        capture_body = body_allowed(self._body_rules, method, route)
        request_buffer = bytearray()
        request_bytes = 0
        state: dict[str, Any] = {"status": 500, "body": bytearray(), "bytes": 0}
        started = time.perf_counter()
        error: Exception | None = None

        async def receive_wrapper() -> Message:
            nonlocal request_bytes
            message = await receive()
            if capture_body and message["type"] == "http.request":
                chunk = message.get("body") or b""
                request_bytes += len(chunk)
                _append_limited(request_buffer, chunk)
            return message

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                state["status"] = int(message.get("status", 500))
                MutableHeaders(scope=message)["x-request-id"] = request_id
            elif message["type"] == "http.response.body" and capture_body:
                chunk = message.get("body") or b""
                state["bytes"] += len(chunk)
                _append_limited(state["body"], chunk)
            await send(message)

        tokens = context.attach()
        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except Exception as exc:  # noqa: BLE001 - 记录后原样抛给上层
            error = exc
            raise
        finally:
            duration_ms = (time.perf_counter() - started) * 1000.0
            extra: dict[str, Any] = {
                "method": method,
                "route": route,
                "status": state["status"],
                "duration_ms": round(duration_ms, 3),
            }
            if capture_body:
                extra["request_body"] = _decode_body(bytes(request_buffer))
                extra["request_bytes"] = request_bytes
                extra["response_body"] = _decode_body(bytes(state["body"]))
                extra["response_bytes"] = state["bytes"]
                if request_bytes > MAX_LOG_BODY_BYTES or state["bytes"] > MAX_LOG_BODY_BYTES:
                    extra["body_truncated"] = True
            if error is not None:
                extra["error"] = f"{type(error).__name__}: {error}"
            _ACCESS_LOGGER.info("http.request", extra=extra)
            context.detach(tokens)
