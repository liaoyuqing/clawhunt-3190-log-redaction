"""FastAPI 应用入口：装配 JSON 日志与请求日志中间件。"""

from __future__ import annotations

from fastapi import FastAPI

from app.api.routes import router
from app.core.logging import configure_logging, get_logger
from app.middleware.request_logging import RequestLogMiddleware

configure_logging()
logger = get_logger("app.main")

app = FastAPI(title="Member Space Platform Logging Service", version="1.0.0")
app.add_middleware(RequestLogMiddleware)
app.include_router(router)
