"""AC3：单条日志脱敏耗时 < 0.2 毫秒（基准输出随测试打印）。

计时口径：把 batch_size 次调用放进一个批次，用批次总耗时除以次数得到「每调用一次」
的毫秒数，再对多个批次取均值/分位数。这样避免单次 perf_counter 的计时器误差与
宿主调度抖动；同时输出 CPU 时间口径，排除等待调度的时间。
"""

from __future__ import annotations

import json
import logging

from app.core.redaction import Redactor
from benchmarks.measure import measure_batches
from benchmarks.record_fixture import build_record
from tests.support import LogCapture

THRESHOLD_MS = 0.2
BATCH_SIZE = 200
BATCHES = 100


def _report(label: str, metrics: dict[str, float], threshold_ms: float) -> None:
    result = "PASS" if metrics["mean_ms"] < threshold_ms else "FAIL"
    print(
        "BENCHMARK "
        f"field={label} batch_size={BATCH_SIZE} batches={BATCHES} "
        f"samples={int(metrics['samples'])} mean_ms={metrics['mean_ms']:.6f} "
        f"p95_ms={metrics['p95_ms']:.6f} p99_ms={metrics['p99_ms']:.6f} "
        f"max_ms={metrics['max_ms']:.6f} cpu_mean_ms={metrics['cpu_mean_ms']:.6f} "
        f"threshold_ms={threshold_ms:.3f} result={result}"
    )


def test_single_record_redaction_below_budget() -> None:
    redactor = Redactor()
    record = build_record()
    assert json.dumps(record, ensure_ascii=False)  # 记录必须可序列化
    metrics = measure_batches(lambda: redactor.redact(record), BATCH_SIZE, BATCHES)
    _report("single_record_redaction", metrics, THRESHOLD_MS)
    # 验收口径是「单条日志脱敏耗时」，以批量均值与 CPU 时间均值判定；
    # p95 只随证据输出，用于观察宿主负载带来的抖动。
    assert metrics["mean_ms"] < THRESHOLD_MS, metrics
    assert metrics["cpu_mean_ms"] < THRESHOLD_MS, metrics


def test_end_to_end_log_emit_budget() -> None:
    """端到端（Filter + Formatter + json.dumps）参考值，不替代 AC3 的脱敏口径。"""
    record = build_record()
    # ts/level/logger/msg 是 LogRecord 的保留属性，不能通过 extra 传入。
    extra = {k: v for k, v in record.items() if k not in ("ts", "level", "logger", "msg")}
    logger = logging.getLogger("app.bench")
    with LogCapture() as capture:
        metrics = measure_batches(lambda: logger.info("http.request", extra=extra), 50, 40)
    _report("end_to_end_emit", metrics, 1.0)
    assert metrics["mean_ms"] < 1.0, metrics
    assert len(capture.lines()) >= 2000