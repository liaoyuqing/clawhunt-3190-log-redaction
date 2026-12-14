"""测试辅助：JSON 日志捕获与 ASGI 直接调用（不起网络端口）。"""

from __future__ import annotations

import asyncio
import io
import json
from typing import Any

from app.core.logging import configure_logging


class LogCapture:
    """把根 logger 的输出重定向到内存流，便于断言 stdout 里的 JSON 行。"""

    def __init__(self, level: str = "INFO") -> None:
        self.stream = io.StringIO()
        self.level = level

    def __enter__(self) -> "LogCapture":
        configure_logging(level=self.level, stream=self.stream)
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def text(self) -> str:
        return self.stream.getvalue()

    def lines(self) -> list[str]:
        return [line for line in self.text().splitlines() if line.strip()]

    def records(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.lines()]


async def _call(
    app: Any,
    method: str,
    path: str,
    headers: dict[str, str | bytes] | None,
    body: bytes,
    query: bytes,
) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [
        (
            name.lower().encode("latin-1"),
            value if isinstance(value, bytes) else value.encode("latin-1"),
        )
        for name, value in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": query,
        "root_path": "",
        "headers": raw_headers,
        "client": ("asgi-test", 0),
        "server": ("asgi-test", 0),
        "state": {},
    }
    sent: list[dict[str, Any]] = []
    delivered = {"request": False}

    async def receive() -> dict[str, Any]:
        if not delivered["request"]:
            delivered["request"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)

    status = 0
    response_headers: dict[str, str] = {}
    payload = b""
    for message in sent:
        if message["type"] == "http.response.start":
            status = int(message["status"])
            response_headers = {
                key.decode("latin-1").lower(): value.decode("latin-1")
                for key, value in message.get("headers", [])
            }
        elif message["type"] == "http.response.body":
            payload += message.get("body", b"")
    return status, response_headers, payload


def asgi_call(
    app: Any,
    method: str,
    path: str,
    headers: dict[str, str | bytes] | None = None,
    body: bytes = b"",
    query: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    """同步驱动一次 ASGI 请求，返回 (status, headers, body)。"""
    return asyncio.run(_call(app, method, path, headers, body, query))
