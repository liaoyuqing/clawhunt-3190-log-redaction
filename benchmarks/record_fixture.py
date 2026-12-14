"""基准与测试共用的「一条真实形状访问日志」样本（全部虚构）。"""

from __future__ import annotations

from tests.samples import EMAIL, PHONE


def build_record() -> dict:
    """字段数量与线上访问日志接近，且包含嵌套结构与需要掩码的值。"""
    return {
        "ts": "2026-12-14T09:00:00.000Z",
        "level": "INFO",
        "logger": "app.access",
        "msg": "http.request",
        "request_id": "9f2c4d1e8a7b6c5d4e3f2a1b0c9d8e7f",
        "org_id": "3f6b1c2d-4e5f-4a6b-8c9d-0e1f2a3b4c5d",
        "site_id": "8a1b2c3d-9e8f-4a5b-8c7d-6e5f4a3b2c1d",
        "user_id": "5c4d3e2f-1a0b-4c9d-8e7f-6a5b4c3d2e1f",
        "route": "/api/v1/members/lookup",
        "status": 200,
        "duration_ms": 12.345,
        "env": "prod",
        "method": "POST",
        "client_region": "cn-east-1",
        "app_version": "1.0.0",
        "query": {"page": 1, "size": 20},
        "tags": ["member", "lookup", "v1"],
        "user_agent": "demo-client/1.0 (fictional)",
        "payload_preview": {
            "phone": PHONE,
            "email": EMAIL,
            "member_no": "M-2026-0001",
            "note": f"客户来电 {PHONE}，邮箱 {EMAIL}",
        },
    }
