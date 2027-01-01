#!/usr/bin/env python3
"""Cross-library Python HL7 v2 & FHIR benchmark harness."""

from __future__ import annotations

import json
import os
import resource
import sys
import tempfile
import time
from pathlib import Path
from typing import Callable

import hl7hippo

DATA_DIR = Path(__file__).parent.parent / "data"
RESULTS_DIR = Path(__file__).parent.parent / "results"


def load_messages(filename: str) -> tuple[bytes, list[bytes], list[str]]:
    raw = (DATA_DIR / filename).read_bytes()
    msgs_b = hl7hippo.split_messages(raw)
    msgs_s = [m.decode("ascii") for m in msgs_b]
    return raw, msgs_b, msgs_s


def time_fn(fn: Callable[[], int], warmup: int = 1, iters: int = 3) -> tuple[float, int]:
    for _ in range(warmup):
        fn()
    best = float("inf")
    checksum = 0
    for _ in range(iters):
        t0 = time.perf_counter()
        checksum = fn()
        dt = time.perf_counter() - t0
        if dt < best:
            best = dt
    return best, checksum


def record(results: list[dict], workload: str, library: str, lang: str, msgs: int, total_bytes: int, secs: float, note: str = "") -> None:
    mb_s = (total_bytes / (1024 * 1024)) / secs if secs > 0 else 0.0
    msgs_s = msgs / secs if secs > 0 else 0.0
    us_msg = (secs * 1e6) / msgs if msgs > 0 else 0.0
    results.append({
        "workload": workload,
        "library": library,
        "language": lang,
        "messages": msgs,
        "bytes": total_bytes,
        "seconds": round(secs, 6),
        "mb_per_sec": round(mb_s, 2),
        "msgs_per_sec": round(msgs_s, 1),
        "us_per_msg": round(us_msg, 3),
        "note": note,
    })
    print(f"  [{workload:24s}] {library:30s} {mb_s:9.2f} MiB/s | {msgs_s:11.1f} msg/s | {us_msg:8.2f} us/msg {note}")


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []

    import hl7 as python_hl7
    from hl7apy.parser import parse_message as hl7apy_parse
    from hl7parser import HL7Message as hl7parser_msg
    import hl7conv2

    print(f"Python {sys.version.split()[0]} | hl7hippo {hl7hippo.__version__} ({hl7hippo.simd_backend()})")

    # 1. Parse-only benchmarks on small_adt, medium_oru, large_oru
    for wk_name, fname, hl7apy_limit in [
        ("small_adt_parse", "small_adt.hl7", 500),
        ("medium_oru_parse", "medium_oru.hl7", 250),
        ("large_oru_parse", "large_oru.hl7", 20),
    ]:
        raw, msgs_b, msgs_s = load_messages(fname)
        total_bytes = sum(len(m) for m in msgs_b)
        n = len(msgs_b)

        # hl7hippo batch parallel (Rust SIMD + Rayon, GIL released)
        secs, _ = time_fn(lambda: hl7hippo.parse_batch_count(raw)[1], warmup=2, iters=5)
        record(results, wk_name, "hl7hippo (batch parallel)", "Python/Rust", n, total_bytes, secs, "16-core SIMD")

        # hl7hippo single-message loop in Python
        secs, _ = time_fn(lambda: sum(hl7hippo.parse(m).segment_count for m in msgs_b), warmup=1, iters=3)
        record(results, wk_name, "hl7hippo (single-msg)", "Python/Rust", n, total_bytes, secs, "1-core lazy")

        # hl7conv2 (Rust-backed Python converter)
        try:
            def run_hl7conv2() -> int:
                c = 0
                for s in msgs_s:
                    obj = hl7conv2.Hl7Json(s)
                    c += len(obj.hl7_json)
                return c
            secs, _ = time_fn(run_hl7conv2, warmup=1, iters=2)
            record(results, wk_name, "hl7conv2", "Python/Rust", n, total_bytes, secs)
        except Exception as e:
            print(f"  [skip hl7conv2 on {wk_name}: {e}]")

        # python-hl7
        secs, _ = time_fn(lambda: sum(len(python_hl7.parse(s)) for s in msgs_s), warmup=1, iters=2)
        record(results, wk_name, "python-hl7", "Python", n, total_bytes, secs)

        # hl7parser
        sub_n = min(n, 2000) if wk_name != "large_oru_parse" else min(n, 50)
        sub_s = msgs_s[:sub_n]
        sub_bytes = sum(len(m) for m in msgs_b[:sub_n])
        secs, _ = time_fn(lambda: sum(len(hl7parser_msg(s).segments) for s in sub_s), warmup=0, iters=1)
        record(results, wk_name, "hl7parser", "Python", sub_n, sub_bytes, secs, f"sample={sub_n}")

        # hl7apy (slow on large corpora; measure on representative slice and report exact rate)
        sub_s2 = msgs_s[:hl7apy_limit]
        sub_bytes2 = sum(len(m) for m in msgs_b[:hl7apy_limit])
        secs, _ = time_fn(
            lambda: sum(len(hl7apy_parse(s, find_groups=False).children) for s in sub_s2),
            warmup=0,
            iters=1,
        )
        record(results, wk_name, "hl7apy", "Python", hl7apy_limit, sub_bytes2, secs, f"sample={hl7apy_limit}")

    # 2. Real-world field extraction (medium_oru: 5,000 messages, 6 clinical fields)
    raw_med, med_b, med_s = load_messages("medium_oru.hl7")
    med_bytes = sum(len(m) for m in med_b)
    med_n = len(med_b)
    paths = ["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "PV1.19", "OBX[0].5"]

    secs, _ = time_fn(lambda: hl7hippo.extract_arrow(raw_med, paths).num_rows, warmup=2, iters=5)
    record(results, "medium_oru_extract", "hl7hippo (Arrow batch)", "Python/Rust", med_n, med_bytes, secs, "16-core zero-copy")

    def hippo_single_extract() -> int:
        c = 0
        for m in med_b:
            msg = hl7hippo.parse(m)
            c += len(msg.get("MSH.9.1") or "") + len(msg.get("MSH.10") or "")
            c += len(msg.get("PID.3.1") or "") + len(msg.get("PID.5.1") or "")
            c += len(msg.get("PV1.19") or "") + len(msg.get("OBX[0].5") or "")
        return c

    secs, _ = time_fn(hippo_single_extract, warmup=1, iters=3)
    record(results, "medium_oru_extract", "hl7hippo (single-msg)", "Python/Rust", med_n, med_bytes, secs, "1-core")

    def pyhl7_extract() -> int:
        c = 0
        for s in med_s:
            msg = python_hl7.parse(s)
            c += len(str(msg.segment("MSH")[9][0][0])) + len(str(msg.segment("MSH")[10]))
            c += len(str(msg.segment("PID")[3][0][0])) + len(str(msg.segment("PID")[5][0][0]))
            c += len(str(msg.segment("PV1")[19])) + len(str(msg.segment("OBX")[5]))
        return c

    secs, _ = time_fn(pyhl7_extract, warmup=1, iters=2)
    record(results, "medium_oru_extract", "python-hl7", "Python", med_n, med_bytes, secs)

    # 3. 100k mixed messages -> Arrow / Polars / Parquet & Bulk FHIR NDJSON
    batch_path = DATA_DIR / "batch_100k.hl7"
    batch_raw = batch_path.read_bytes()
    batch_bytes = len(batch_raw)
    import polars as pl

    secs, _ = time_fn(lambda: pl.DataFrame(hl7hippo.extract_arrow(batch_raw, paths)).height, warmup=1, iters=3)
    record(results, "batch_100k_polars", "hl7hippo -> Polars (Arrow)", "Python/Rust", 100_000, batch_bytes, secs, "16-core zero-copy")

    with tempfile.TemporaryDirectory() as td:
        pq_out = str(Path(td) / "batch_100k.parquet")
        secs, _ = time_fn(lambda: hl7hippo.file_to_parquet(str(batch_path), pq_out, paths), warmup=1, iters=3)
        record(results, "batch_100k_parquet", "hl7hippo (mmap -> Parquet)", "Python/Rust", 100_000, batch_bytes, secs, "Zstd Parquet")

    secs, _ = time_fn(lambda: len(hl7hippo.batch_to_fhir_ndjson(batch_raw, "R4")), warmup=1, iters=3)
    record(results, "batch_100k_fhir_ndjson", "hl7hippo (v2 -> FHIR R4 NDJSON)", "Python/Rust", 100_000, batch_bytes, secs, "16-core")

    # 4. FHIR R4 Bundle Parse + Validate vs fhir.resources (Pydantic)
    fhir_lines = (DATA_DIR / "fhir_r4_bundles.ndjson").read_bytes().splitlines()
    fhir_n = len(fhir_lines)
    fhir_bytes = sum(len(l) for l in fhir_lines)

    secs, _ = time_fn(lambda: sum(1 for l in fhir_lines if hl7hippo.validate_fhir(l, "R4")["valid"]), warmup=1, iters=3)
    record(results, "fhir_r4_validate", "hl7hippo (validate_fhir)", "Python/Rust", fhir_n, fhir_bytes, secs)

    try:
        from fhir.resources.R4B.bundle import Bundle as FhirBundle
    except Exception:
        try:
            from fhir.resources.bundle import Bundle as FhirBundle
        except Exception:
            FhirBundle = None

    if FhirBundle is not None:
        sub_fhir = fhir_lines[:500]
        sub_fhir_bytes = sum(len(l) for l in sub_fhir)
        secs, _ = time_fn(lambda: sum(1 for l in sub_fhir if FhirBundle.model_validate_json(l) is not None), warmup=0, iters=1)
        record(results, "fhir_r4_validate", "fhir.resources (Pydantic)", "Python", len(sub_fhir), sub_fhir_bytes, secs, f"sample={len(sub_fhir)}")

    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024)
    out = {"python_version": sys.version.split()[0], "simd_backend": hl7hippo.simd_backend(), "peak_rss_mb": round(rss_mb, 2), "results": results}
    (RESULTS_DIR / "python.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Saved {RESULTS_DIR / 'python.json'} (peak RSS: {rss_mb:.1f} MiB)")


if __name__ == "__main__":
    main()
