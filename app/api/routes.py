"""演示接口：健康检查、会员查询、登录接口桩。

这些接口只用于验证日志字段与脱敏链路，数据全部虚构，不连接数据库。
真实接入时在 app/api 下挂业务路由，middleware 与 logging 无需改动。
"""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class MemberLookup(BaseModel):
    phone: str | None = None
    email: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str
    # 允许客户端附带上游签发的断言（JWT），仅用于演示日志对「值形态」的脱敏。
    client_assertion: str | None = None


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.post("/api/v1/members/lookup")
async def lookup_member(payload: MemberLookup) -> dict[str, object]:
    matched = bool(payload.phone or payload.email)
    return {"matched": matched, "result_count": 1 if matched else 0}


@router.post("/api/v1/members/login")
async def login(payload: LoginRequest) -> dict[str, str]:
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiJtZW1iZXItZGVtbyIsIm9yZyI6Im9yZy1kZW1vIn0"
        ".ZGVtby1zaWduYXR1cmUtbm90LWEtcmVhbC1rZXk"
    )
    return {"status": "authenticated", "access_token": token}
