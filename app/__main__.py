"""python -m app：容器入口，等价于 uvicorn + 仓库内的日志配置。"""

from __future__ import annotations

import os

import uvicorn

from app.core.logging import uvicorn_log_config_path


def main() -> None:
    uvicorn.run(
        "app.main:app",
        host=os.getenv("APP_HOST", ""),
        port=int(os.getenv("APP_PORT", "8000")),
        log_config=str(uvicorn_log_config_path()),
    )


if __name__ == "__main__":
    main()
