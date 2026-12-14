"""批量计时工具：把 N 次调用放进一个批次统计，减少单次计时器误差与调度抖动。"""

from __future__ import annotations

import statistics
import time
from collections.abc import Callable
from typing import Any


def measure_batches(
    callable_: Callable[[], Any],
    batch_size: int = 200,
    batches: int = 100,
    warmup_batches: int = 5,
) -> dict[str, float]:
    """返回每调用一次的墙钟/CPU 毫秒数（按批次均值再统计）。"""
    for _ in range(warmup_batches):
        for _ in range(batch_size):
            callable_()
    wall: list[float] = []
    cpu: list[float] = []
    for _ in range(batches):
        cpu_started = time.process_time()
        started = time.perf_counter()
        for _ in range(batch_size):
            callable_()
        wall.append((time.perf_counter() - started) * 1000.0 / batch_size)
        cpu.append((time.process_time() - cpu_started) * 1000.0 / batch_size)
    ordered = sorted(wall)
    return {
        "samples": float(batches * batch_size),
        "mean_ms": statistics.fmean(wall),
        "p95_ms": ordered[int(len(ordered) * 0.95) - 1],
        "p99_ms": ordered[int(len(ordered) * 0.99) - 1],
        "max_ms": max(wall),
        "cpu_mean_ms": statistics.fmean(cpu),
    }