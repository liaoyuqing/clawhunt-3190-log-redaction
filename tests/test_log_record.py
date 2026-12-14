"""字段集合、X-Request-ID 回写、请求体白名单、uvicorn 访问日志开关。"""

from __future__ import annotations

import json
import logging
import re

from fastapi import FastAPI

from app.api.routes import router
from app.core.logging import BASE_FIELDS, configure_logging, get_logger
from app.core.redaction_rules import REDACTED, parse_body_allowlist
from app.middleware.request_logging import RequestLogMiddleware
from tests.samples import EMAIL, JWT, ORG_ID, PASSWORD, PHONE, PHONE_MASKED, SITE_ID, USER_ID
from tests.support import LogCapture, asgi_call

ISO_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
GENERATED_ID = re.compile(r"^[0-9a-f]{32}$")


def build_app(allowlist: str | None = None) -> FastAPI:
    app = FastAPI()
    if allowlist is None:
        app.add_middleware(RequestLogMiddleware)
    else:
        app.add_middleware(RequestLogMiddleware, body_rules=parse_body_allowlist(allowlist))
    app.include_router(router)
    return app


def test_log_record_has_fixed_json_fields() -> None:
    with LogCapture() as capture:
        get_logger("app.test.fields").info("hello")
    record = capture.records()[0]
    for field in BASE_FIELDS:
        assert field in record, field
    assert record["level"] == "INFO"
    assert record["logger"] == "app.test.fields"
    assert record["msg"] == "hello"
    assert ISO_TS.match(record["ts"]), record["ts"]
    assert isinstance(record["env"], str) and record["env"]
    for field in ("request_id", "org_id", "site_id", "user_id", "route", "status", "duration_ms"):
        assert record[field] is None, field


def test_request_id_is_reused_and_written_back() -> None:
    app = build_app()
    with LogCapture() as capture:
        status, headers, _ = asgi_call(
            app, "GET", "/health", headers={"X-Request-Id": "req-7f3a9c21"}
        )
    assert status == 200
    assert headers["x-request-id"] == "req-7f3a9c21"
    record = capture.records()[-1]
    assert record["request_id"] == "req-7f3a9c21"
    assert record["route"] == "/health"
    assert record["status"] == 200
    assert isinstance(record["duration_ms"], float)
    assert record["logger"] == "app.access"


def test_request_id_is_generated_when_header_is_invalid() -> None:
    app = build_app()
    with LogCapture() as capture:
        _, headers, _ = asgi_call(
            app, "GET", "/health", headers={"X-Request-Id": "bad id\nwith-space"}
        )
    assert GENERATED_ID.match(headers["x-request-id"]), headers
    assert len(capture.lines()) == 1
    assert GENERATED_ID.match(capture.records()[-1]["request_id"])


def test_context_ids_are_read_from_uuid_headers_only() -> None:
    app = build_app()
    with LogCapture() as capture:
        asgi_call(
            app,
            "GET",
            "/health",
            headers={"X-Org-Id": ORG_ID, "X-Site-Id": SITE_ID, "X-User-Id": USER_ID},
        )
    record = capture.records()[-1]
    assert record["org_id"] == ORG_ID
    assert record["site_id"] == SITE_ID
    assert record["user_id"] == USER_ID

    with LogCapture() as capture:
        asgi_call(
            app,
            "GET",
            "/health",
            headers={"X-Org-Id": "not-a-uuid", "X-User-Id": "张伟".encode("utf-8")},
        )
    record = capture.records()[-1]
    assert record["org_id"] is None
    assert record["user_id"] is None
    assert "张伟" not in "\n".join(capture.lines())


def test_request_body_is_not_logged_by_default() -> None:
    app = build_app()
    body = json.dumps({"phone": PHONE, "email": EMAIL}).encode("utf-8")
    with LogCapture() as capture:
        status, _, _ = asgi_call(
            app,
            "POST",
            "/api/v1/members/lookup",
            headers={"Content-Type": "application/json"},
            body=body,
        )
    assert status == 200
    line = capture.lines()[-1]
    assert "request_body" not in json.loads(line)
    assert PHONE not in line
    assert EMAIL not in line


def test_allowlisted_request_and_response_body_are_logged_and_redacted() -> None:
    app = build_app("POST /api/v1/members/lookup")
    body = json.dumps({"phone": PHONE, "email": EMAIL, "password": PASSWORD}).encode("utf-8")
    with LogCapture() as capture:
        status, _, _ = asgi_call(
            app,
            "POST",
            "/api/v1/members/lookup",
            headers={"Content-Type": "application/json"},
            body=body,
        )
    assert status == 200
    line = capture.lines()[-1]
    record = json.loads(line)
    assert record["request_body"]["phone"] == PHONE_MASKED
    assert record["request_body"]["email"] != EMAIL
    assert record["request_body"]["password"] == REDACTED
    assert record["response_body"] == {"matched": True, "result_count": 1}
    assert record["request_bytes"] == len(body)
    for secret in (PHONE, EMAIL, PASSWORD):
        assert secret not in line


def test_allowlisted_response_jwt_is_masked() -> None:
    app = build_app("POST /api/v1/members/login")
    body = json.dumps(
        {"username": "member-001", "password": PASSWORD, "client_assertion": JWT}
    ).encode("utf-8")
    with LogCapture() as capture:
        asgi_call(
            app,
            "POST",
            "/api/v1/members/login",
            headers={"Content-Type": "application/json"},
            body=body,
        )
    record = json.loads(capture.lines()[-1])
    # 键名命中规则①：整个值替换为 [REDACTED]
    assert record["request_body"]["password"] == REDACTED
    assert record["response_body"]["access_token"] == REDACTED
    # 键名未命中、但值本身是 JWT：按规则②替换为 [JWT]
    assert record["request_body"]["client_assertion"] == "[JWT]"
    assert "eyJ" not in capture.text()


def test_query_string_is_not_logged() -> None:
    app = build_app()
    with LogCapture() as capture:
        asgi_call(app, "GET", "/health", query=f"phone={PHONE}&email={EMAIL}".encode("utf-8"))
    line = capture.lines()[-1]
    assert json.loads(line)["route"] == "/health"
    assert PHONE not in line
    assert EMAIL not in line


def test_access_log_line_is_single_line_json() -> None:
    app = build_app()
    with LogCapture() as capture:
        asgi_call(app, "GET", "/health", headers={"X-Request-Id": "req-single-line-01"})
    text = capture.text()
    assert text.count("\n") == 1
    assert text.startswith("{") and text.rstrip().endswith("}")


def test_uvicorn_access_logger_is_disabled() -> None:
    configure_logging()
    access = logging.getLogger("uvicorn.access")
    assert access.disabled is True
    assert access.propagate is False
    assert access.handlers == []


def test_uvicorn_dict_config_disables_access_log() -> None:
    import json as jsonlib
    from pathlib import Path

    config_path = Path(__file__).resolve().parents[1] / "config" / "uvicorn-log-config.json"
    config = jsonlib.loads(config_path.read_text(encoding="utf-8"))
    access = config["loggers"]["uvicorn.access"]
    assert access["handlers"] == []
    assert access["propagate"] is False
    assert access["level"] == "CRITICAL"
