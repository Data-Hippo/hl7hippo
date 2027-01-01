#!/usr/bin/env python3
"""Master cross-language benchmark runner for hl7hippo.

Runs deterministic corpus generation followed by Rust, Python, Go, Java (HAPI), and Node.js
benchmarks, then consolidates all results into `benchmarks/results/summary.json`.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = Path(__file__).resolve().parent
RESULTS = BENCH / "results"
PYTHON = str(ROOT / ".venv" / "bin" / "python")

HAPI_JARS = [
    ("hapi-base-2.3.jar", "https://repo1.maven.org/maven2/ca/uhn/hapi/hapi-base/2.3/hapi-base-2.3.jar"),
    ("hapi-structures-v251-2.3.jar", "https://repo1.maven.org/maven2/ca/uhn/hapi/hapi-structures-v251/2.3/hapi-structures-v251-2.3.jar"),
    ("slf4j-api-1.7.36.jar", "https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar"),
    ("slf4j-nop-1.7.36.jar", "https://repo1.maven.org/maven2/org/slf4j/slf4j-nop/1.7.36/slf4j-nop-1.7.36.jar"),
]


def run(cmd: list[str], cwd: Path, label: str) -> bool:
    print(f"\n=== {label} ===")
    print("  $", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(cwd))
    if proc.returncode != 0:
        print(f"  [WARN] {label} exited with code {proc.returncode}")
        return False
    return True


def ensure_hapi_jars() -> Path:
    lib_dir = BENCH / "java" / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)
    for name, url in HAPI_JARS:
        dst = lib_dir / name
        if not dst.exists():
            print(f"  Downloading {name}...")
            urllib.request.urlretrieve(url, dst)
    return lib_dir


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)

    # 1. Corpus
    run([PYTHON, str(BENCH / "generate_corpus.py")], BENCH, "Generate Deterministic Corpus")

    # 2. Rust (release, LTO fat) — hl7hippo + HL7 crates, and isolated fhirbolt crate
    # (fhirbolt enables serde_json/arbitrary_precision + preserve_order; isolating prevents feature pollution)
    run(["cargo", "run", "--release"], BENCH / "rust", "Rust Benchmark Suite")
    run(["cargo", "run", "--release"], BENCH / "rust-fhirbolt", "Rust fhirbolt Benchmark")

    # 3. Python
    run([PYTHON, str(BENCH / "python" / "bench_python.py")], BENCH / "python", "Python Benchmark Suite")

    # 4. Go
    run(["go", "mod", "tidy"], BENCH / "go", "Go Dependencies")
    run(["go", "run", "."], BENCH / "go", "Go Benchmark Suite")

    # 5. Java (HAPI HL7v2)
    try:
        lib_dir = ensure_hapi_jars()
        cp = ":".join(str(lib_dir / name) for name, _ in HAPI_JARS)
        build_dir = BENCH / "java" / "build"
        build_dir.mkdir(parents=True, exist_ok=True)
        if run(["javac", "-cp", cp, "-d", str(build_dir), "BenchHapi.java"], BENCH / "java", "Compile Java HAPI Benchmark"):
            run(["java", "-Xmx4g", "-cp", f"{build_dir}:{cp}", "BenchHapi"], BENCH / "java", "Java HAPI HL7v2 Benchmark")
    except Exception as e:
        print(f"  [WARN] Java benchmark skipped: {e}")

    # 6. Node.js
    if run(["npm", "install", "--silent"], BENCH / "node", "Node Dependencies"):
        run(["node", "bench.mjs"], BENCH / "node", "Node.js Benchmark Suite")

    # Merge all results
    merged: list[dict] = []
    cpu_brand = platform.processor()
    memory_gb = None
    rustc_version = None
    try:
        if sys.platform == "darwin":
            cpu_brand = subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
            mem_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip())
            memory_gb = round(mem_bytes / (1024 ** 3), 1)
    except Exception:
        pass
    try:
        rustc_version = subprocess.check_output(["rustc", "--version"], text=True).strip()
    except Exception:
        pass
    data_dir = BENCH / "data"
    corpus_files = {
        f.name: f.stat().st_size
        for f in sorted(data_dir.iterdir())
        if f.is_file()
    } if data_dir.exists() else {}
    meta: dict[str, object] = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_brand": cpu_brand,
        "cpu_count": os.cpu_count(),
        "memory_gb": memory_gb,
        "rustc_version": rustc_version,
        "corpus_files": corpus_files,
    }
    for lang in ("rust", "rust_fhirbolt", "python", "go", "java", "node"):
        p = RESULTS / f"{lang}.json"
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            if lang != "rust_fhirbolt":
                meta[lang] = {k: v for k, v in data.items() if k != "results"}
            merged.extend(data.get("results", []))

    summary = {"meta": meta, "results": merged}
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nConsolidated {len(merged)} benchmark rows into {RESULTS / 'summary.json'}")


if __name__ == "__main__":
    main()
