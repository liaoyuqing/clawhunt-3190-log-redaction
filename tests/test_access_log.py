"""AC4：真实运行 uvicorn，stdout 中不存在 uvicorn 默认格式的访问日志行。"""

from __future__ import annotations

import json

from scripts.uvicorn_probe import DEFAULT_ACCESS_RE, SECRETS, probe


def test_uvicorn_default_access_log_is_gone() -> None:
    result = probe()
    lines = result["lines"]
    defaults = [line for line in lines if DEFAULT_ACCESS_RE.search(line)]
    assert defaults == [], f"仍存在 uvicorn 默认访问日志: {defaults}"

    records = [json.loads(line) for line in lines if line.startswith("{")]
    access = [record for record in records if record.get("logger") == "app.access"]
    assert len(access) >= 2, "应至少有两条 JSON 访问日志"
    assert {record["route"] for record in access} == {
        "/health",
        "/api/v1/members/lookup",
    }
    for record in access:
        assert record["status"] == 200
        assert isinstance(record["duration_ms"], (int, float))
        assert record["request_id"]
        assert record["env"] == "check"
        assert "request_body" not in record

    health = [record for record in access if record["route"] == "/health"][0]
    assert health["request_id"] == "req-check-0001"
    assert result["headers"].get("x-request-id") == "req-check-0001"

    text = "\n".join(lines)
    for secret in SECRETS:
        assert secret not in text, f"明文泄漏: {secret}"

    non_json = [line for line in lines if line.strip() and not line.startswith("{")]
    assert non_json == [], f"出现非 JSON 行: {non_json}"
