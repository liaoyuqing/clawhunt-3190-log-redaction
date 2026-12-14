"""启动真实 uvicorn 进程并回收 stdout，用于 AC4 的自动断言与证据输出。

流程：分配空闲端口 → 以 config/uvicorn-log-config.json 启动 uvicorn →
GET /health（带 X-Request-ID）→ POST 一个含虚构手机号/邮箱的请求体 →
收集 stdout → 关闭进程。所有输出中的监听地址在打印前统一替换为 <addr>。
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ACCESS_RE = re.compile(r'INFO:\s+\S+:\d+\s+-\s+"[A-Z]+ ')
ADDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?")
SECRETS = ("13912345678", "lin.xiao@example.com")


def sanitize(text: str) -> str:
    return ADDR_RE.sub("<addr>", text)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("", 0))
        return int(sock.getsockname()[1])


def _local_host() -> str:
    return socket.gethostbyname(socket.gethostname())


def _request(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection(host, port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        return response.status, {k.lower(): v for k, v in response.getheaders()}, payload
    finally:
        connection.close()


def probe(startup_timeout: float = 40.0) -> dict[str, Any]:
    host = _local_host()
    port = _free_port()
    env = os.environ.copy()
    env.update({"PYTHONPATH": str(REPO_ROOT), "PYTHONUNBUFFERED": "1", "APP_ENV": "check"})
    env.pop("LOG_BODY_ALLOWLIST", None)
    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        host,
        "--port",
        str(port),
        "--log-config",
        "config/uvicorn-log-config.json",
    ]
    process = subprocess.Popen(
        command,
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    lines: list[str] = []
    lock = threading.Lock()

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            with lock:
                lines.append(line.rstrip("\n"))

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    statuses: list[int] = []
    response_headers: dict[str, str] = {}
    try:
        deadline = time.time() + startup_timeout
        started = False
        while time.time() < deadline:
            try:
                status, response_headers, _ = _request(
                    host, port, "GET", "/health", {"X-Request-Id": "req-check-0001"}
                )
                statuses.append(status)
                started = True
                break
            except OSError:
                time.sleep(0.2)
        if not started:
            raise RuntimeError("uvicorn 未在超时时间内就绪")
        body = json.dumps({"phone": SECRETS[0], "email": SECRETS[1]}).encode("utf-8")
        status, _, _ = _request(
            host,
            port,
            "POST",
            "/api/v1/members/lookup",
            {"Content-Type": "application/json"},
            body,
        )
        statuses.append(status)
        deadline = time.time() + 15
        while time.time() < deadline:
            with lock:
                snapshot = list(lines)
            if len([line for line in snapshot if '"logger":"app.access"' in line]) >= 2:
                break
            time.sleep(0.1)
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
        thread.join(timeout=3)
    with lock:
        snapshot = list(lines)
    return {
        "lines": snapshot,
        "statuses": statuses,
        "headers": response_headers,
        "port": port,
    }


def report(result: dict[str, Any]) -> int:
    lines = result["lines"]
    records: list[dict[str, Any]] = []
    non_json: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        if line.startswith("{"):
            try:
                records.append(json.loads(line))
            except ValueError:
                non_json.append(line)
        else:
            non_json.append(line)
    default_lines = [line for line in lines if DEFAULT_ACCESS_RE.search(line)]
    access = [record for record in records if record.get("logger") == "app.access"]
    plaintext = [secret for secret in SECRETS if any(secret in line for line in lines)]
    print("[AC4] uvicorn 默认访问日志检查")
    print("command: python -m uvicorn app.main:app --log-config config/uvicorn-log-config.json")
    print("bind: 由探测器分配空闲端口；输出中的监听地址统一显示为 <addr>")
    print("requests: " + ", ".join(str(status) for status in result["statuses"]))
    print(f"stdout_lines: {len(lines)}")
    print(f"non_json_lines: {len(non_json)}")
    print(f"uvicorn_default_access_lines: {len(default_lines)}")
    print(f"json_access_lines: {len(access)}")
    print(f"x_request_id_echo: {result['headers'].get('x-request-id')}")
    print(f"plaintext_in_log: {plaintext if plaintext else 'none'}")
    print("sample（地址已脱敏）:")
    for line in lines:
        if '"logger":"app.access"' in line:
            print("  " + sanitize(line))
    print("uvicorn 自身日志样例（地址已脱敏）:")
    for line in lines:
        if '"logger":"uvicorn' in line:
            print("  " + sanitize(line))
    ok = (
        not default_lines
        and not non_json
        and len(access) >= 2
        and not plaintext
        and all(record.get("status") == 200 for record in access)
    )
    print("result: " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main() -> int:
    return report(probe())


if __name__ == "__main__":
    raise SystemExit(main())
