"""独立基准脚本：python -m benchmarks.bench_redaction。

输出机器可读的单行指标，便于写进 docs/checks 与 README。
"""

from __future__ import annotations

import argparse
import platform

from app.core.redaction import Redactor
from benchmarks.measure import measure_batches
from benchmarks.record_fixture import build_record

THRESHOLD_MS = 0.2


def run(batch_size: int, batches: int) -> int:
    redactor = Redactor()
    record = build_record()
    metrics = measure_batches(lambda: redactor.redact(record), batch_size, batches)
    passed = metrics["mean_ms"] < THRESHOLD_MS and metrics["cpu_mean_ms"] < THRESHOLD_MS
    print(f"python={platform.python_version()}")
    print("record_fields=" + str(len(record)))
    print(
        "BENCHMARK field=single_record_redaction "
        f"batch_size={batch_size} batches={batches} samples={int(metrics['samples'])} "
        f"mean_ms={metrics['mean_ms']:.6f} p95_ms={metrics['p95_ms']:.6f} "
        f"p99_ms={metrics['p99_ms']:.6f} max_ms={metrics['max_ms']:.6f} "
        f"cpu_mean_ms={metrics['cpu_mean_ms']:.6f} threshold_ms={THRESHOLD_MS:.3f} "
        f"result={'PASS' if passed else 'FAIL'}"
    )
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="单条日志脱敏耗时基准")
    parser.add_argument("--batch-size", type=int, default=200)
    parser.add_argument("--batches", type=int, default=100)
    args = parser.parse_args()
    return run(args.batch_size, args.batches)


if __name__ == "__main__":
    raise SystemExit(main())