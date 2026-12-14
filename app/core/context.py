"""请求级日志上下文（contextvars）。

只保存 request_id 与内部 UUID（org/site/user），不接受姓名、手机号等个人信息；
中间件从请求头读取时全部经过白名单式校验，非法值一律丢弃。
"""

from __future__ import annotations

import re
import uuid
from contextvars import ContextVar, Token
from dataclasses import dataclass

_REQUEST_ID = ContextVar("log_request_id", default=None)
_ORG_ID = ContextVar("log_org_id", default=None)
_SITE_ID = ContextVar("log_site_id", default=None)
_USER_ID = ContextVar("log_user_id", default=None)

_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def safe_request_id(value: str | None) -> str:
    """沿用调用方的 X-Request-ID；格式不合法（空、过短、含空白与控制符）时重新生成。"""
    if value:
        candidate = value.strip()
        if _REQUEST_ID_RE.match(candidate):
            return candidate
    return uuid.uuid4().hex


def uuid_or_none(value: str | None) -> str | None:
    """只接受合法 UUID 文本；其他内容（例如姓名）一律丢弃，不写入日志。"""
    if not value:
        return None
    try:
        return str(uuid.UUID(value.strip()))
    except (ValueError, AttributeError, TypeError):
        return None


@dataclass(frozen=True)
class LogContext:
    """一次请求内可见的日志字段。"""

    request_id: str | None = None
    org_id: str | None = None
    site_id: str | None = None
    user_id: str | None = None

    def attach(self) -> tuple[Token, ...]:
        return (
            _REQUEST_ID.set(self.request_id),
            _ORG_ID.set(self.org_id),
            _SITE_ID.set(self.site_id),
            _USER_ID.set(self.user_id),
        )

    @staticmethod
    def detach(tokens: tuple[Token, ...]) -> None:
        for var, token in zip((_REQUEST_ID, _ORG_ID, _SITE_ID, _USER_ID), tokens):
            var.reset(token)


def current_context() -> LogContext:
    return LogContext(
        request_id=_REQUEST_ID.get(),
        org_id=_ORG_ID.get(),
        site_id=_SITE_ID.get(),
        user_id=_USER_ID.get(),
    )
