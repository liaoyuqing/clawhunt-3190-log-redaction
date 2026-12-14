"""统一 JSON 日志装配：单行 JSON 输出到 stdout，脱敏在序列化之前完成。

为什么选 logging.Filter 而不是 structlog processor：
  1. 本单依赖为「无」，logging 是标准库，Filter 对所有 logging 调用都生效，
     包括 uvicorn 自己的 logger，不需要给每个库注入 processor；
  2. Filter 在 Formatter 之前运行，天然满足「序列化之前脱敏」；
  3. Formatter 在 json.dumps 之前还会对最终字段字典再做一次递归脱敏（双保险），
     因此即使某个调用方绕过了 Filter 的字段改写，也不会把明文写进 stdout。

字段：ts / level / logger / msg / request_id / org_id / site_id / user_id /
      route / status / duration_ms / env（缺失时写 null，字段集合固定）。
"""

from __future__ import annotations

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from app.core.context import current_context
from app.core.redaction import Redactor
from app.core.redaction_rules import REDACTED

BASE_FIELDS: tuple[str, ...] = (
    "ts",
    "level",
    "logger",
    "msg",
    "request_id",
    "org_id",
    "site_id",
    "user_id",
    "route",
    "status",
    "duration_ms",
    "env",
)

_STD_ATTRS = frozenset(
    vars(logging.LogRecord(name="app", level=logging.INFO, pathname="", lineno=0, msg="", args=(), exc_info=None))
)
_HANDLER_TAG = "_memberspace_json_handler"
_DEFAULT_REDACTOR = Redactor()


def _iso_utc(created: float) -> str:
    return (
        datetime.fromtimestamp(created, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _json_default(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _first(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


class RedactionFilter(logging.Filter):
    """在 Formatter 序列化之前改写 LogRecord（msg / args / extra 字段）。"""

    def __init__(self, redactor: Redactor | None = None) -> None:
        super().__init__()
        self.redactor = redactor or _DEFAULT_REDACTOR

    def filter(self, record: logging.LogRecord) -> bool:
        redactor = self.redactor
        if isinstance(record.msg, str):
            record.msg = redactor.redact_text(record.msg)
        elif isinstance(record.msg, (dict, list, tuple)):
            record.msg = redactor.redact(record.msg)
        elif record.msg is not None:
            record.msg = redactor.redact_text(str(record.msg))
        if record.args:
            record.args = redactor.redact(record.args)
        for key, value in tuple(record.__dict__.items()):
            if key in _STD_ATTRS:
                continue
            record.__dict__[key] = redactor.redact(value)
        return True


class JsonLogFormatter(logging.Formatter):
    """把 LogRecord 渲染成字段固定的单行 JSON。"""

    def __init__(self, env: str | None = None, redactor: Redactor | None = None) -> None:
        super().__init__()
        self.env = env or os.getenv("APP_ENV", "local")
        self.redactor = redactor or _DEFAULT_REDACTOR

    def format(self, record: logging.LogRecord) -> str:
        ctx = current_context()
        payload: dict[str, Any] = {
            "ts": _iso_utc(record.created),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": _first(getattr(record, "request_id", None), ctx.request_id),
            "org_id": _first(getattr(record, "org_id", None), ctx.org_id),
            "site_id": _first(getattr(record, "site_id", None), ctx.site_id),
            "user_id": _first(getattr(record, "user_id", None), ctx.user_id),
            "route": _first(getattr(record, "route", None), None),
            "status": _first(getattr(record, "status", None), None),
            "duration_ms": _first(getattr(record, "duration_ms", None), None),
            "env": self.env,
        }
        for key, value in record.__dict__.items():
            if key in _STD_ATTRS or key in payload or key in ("message", "asctime", "color_message"):
                continue
            payload[key] = value
        if record.exc_info:
            payload.setdefault("error", self._error_text(record))
        safe = self.redactor.redact(payload)
        return json.dumps(safe, ensure_ascii=False, separators=(",", ":"), default=_json_default)

    @staticmethod
    def _error_text(record: logging.LogRecord) -> str:
        exc = record.exc_info[1] if record.exc_info else None
        text = f"{type(exc).__name__}: {exc}" if exc is not None else "exception"
        if os.getenv("LOG_TRACEBACK", "") in ("1", "true", "yes"):
            formatter = logging.Formatter()
            text = text + "\n" + formatter.formatException(record.exc_info)
        return text


def disable_uvicorn_access_log() -> None:
    """关闭 uvicorn 默认访问日志（INFO: <addr> - "GET /path HTTP/1.1" 200 OK）。

    访问日志统一由 RequestLogMiddleware 输出为脱敏后的 JSON 行，避免重复且未脱敏。
    """
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False
    access.disabled = True


def configure_logging(
    level: str | int | None = None,
    env: str | None = None,
    stream: TextIO | None = None,
) -> logging.Logger:
    """装配 stdout JSON 日志；重复调用是幂等的，不会叠加 handler。"""
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_TAG, False):
            root.removeHandler(handler)
    # 已经由 uvicorn --log-config 装好 JSON handler 时不再重复添加；
    # 第三方 handler（例如 pytest 的捕获 handler）不会阻止我们安装自己的输出。
    has_json = any(
        isinstance(getattr(handler, "formatter", None), JsonLogFormatter)
        for handler in root.handlers
    )
    if not has_json:
        handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
        handler.setFormatter(JsonLogFormatter(env=env))
        handler.addFilter(RedactionFilter())
        setattr(handler, _HANDLER_TAG, True)
        root.addHandler(handler)
    root.setLevel(level if level is not None else os.getenv("LOG_LEVEL", "INFO"))
    disable_uvicorn_access_log()
    return logging.getLogger("app")


def get_logger(name: str = "app") -> logging.Logger:
    return logging.getLogger(name)


def uvicorn_log_config_path() -> Path:
    """config/uvicorn-log-config.json 的绝对路径（仓库内相对路径解析）。"""
    return Path(__file__).resolve().parents[2] / "config" / "uvicorn-log-config.json"


def redact(value: Any) -> Any:
    """对外暴露的脱敏入口（与日志装配共用同一套规则）。"""
    return _DEFAULT_REDACTOR.redact(value)


__all__ = [
    "BASE_FIELDS",
    "JsonLogFormatter",
    "RedactionFilter",
    "configure_logging",
    "disable_uvicorn_access_log",
    "get_logger",
    "redact",
    "uvicorn_log_config_path",
]
