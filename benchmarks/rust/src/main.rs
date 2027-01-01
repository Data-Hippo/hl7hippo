use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use hl7hippo::arrow::{ColumnSpec, extract_to_record_batch, write_parquet};
use hl7hippo::fhir::{
    FhirVersion, batch_v2_to_fhir_ndjson, parse_fhir_json, validate_fhir_json,
    write_fhir_bundle_json,
};
use hl7hippo::core::MmapArchive;
use hl7hippo::{FieldPath, ParseMode, Parser, parse_header, simd_backend_name, split_messages};
use rayon::prelude::*;

/// Counting allocator used to measure exact heap allocations per message.
struct CountingAlloc;

static COUNT_ACTIVE: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNT_ACTIVE.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNT_ACTIVE.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn measure_allocs<F: FnMut()>(mut f: F, count: usize) -> (f64, f64) {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    COUNT_ACTIVE.store(true, Ordering::SeqCst);
    f();
    COUNT_ACTIVE.store(false, Ordering::SeqCst);
    let allocs = ALLOC_COUNT.load(Ordering::SeqCst) as f64 / count as f64;
    let bytes = ALLOC_BYTES.load(Ordering::SeqCst) as f64 / count as f64;
    (allocs, bytes)
}

#[derive(Debug)]
struct BenchRow {
    workload: String,
    library: String,
    language: String,
    messages: usize,
    bytes: usize,
    seconds: f64,
    mb_per_sec: f64,
    msgs_per_sec: f64,
    us_per_msg: f64,
    allocs_per_msg: Option<f64>,
    note: String,
}

fn run_bench<F>(
    rows: &mut Vec<BenchRow>,
    workload: &str,
    library: &str,
    messages: usize,
    total_bytes: usize,
    allocs_per_msg: Option<f64>,
    note: &str,
    mut f: F,
) where
    F: FnMut() -> usize,
{
    // Warmup
    black_box(f());
    let mut best = f64::INFINITY;
    let mut checksum = 0usize;
    for _ in 0..5 {
        let t0 = Instant::now();
        checksum = black_box(f());
        let dt = t0.elapsed().as_secs_f64();
        if dt < best {
            best = dt;
        }
    }
    black_box(checksum);
    assert!(
        checksum > 0,
        "benchmark {workload} / {library} produced zero checksum — check parser error handling"
    );
    let mb_s = (total_bytes as f64 / (1024.0 * 1024.0)) / best;
    let msgs_s = messages as f64 / best;
    let us_msg = (best * 1e6) / messages as f64;

    let alloc_str = allocs_per_msg
        .map(|a| format!("{a:5.1} allocs/msg"))
        .unwrap_or_default();
    println!(
        "  [{workload:24}] {library:30} {mb_s:9.2} MiB/s | {msgs_s:11.1} msg/s | {us_msg:8.3} us/msg {alloc_str} (chk={checksum}) {note}"
    );
    rows.push(BenchRow {
        workload: workload.to_string(),
        library: library.to_string(),
        language: "Rust".to_string(),
        messages,
        bytes: total_bytes,
        seconds: best,
        mb_per_sec: mb_s,
        msgs_per_sec: msgs_s,
        us_per_msg: us_msg,
        allocs_per_msg,
        note: note.to_string(),
    });
}

fn main() {
    let data_dir = Path::new("../data");
    let results_dir = Path::new("../results");
    fs::create_dir_all(results_dir).unwrap();

    println!(
        "Rust Release Benchmark | SIMD backend: {} | Rayon threads: {}",
        simd_backend_name(),
        rayon::current_num_threads()
    );

    let mut rows: Vec<BenchRow> = Vec::new();

    for (wk_name, fname) in [
        ("small_adt_parse", "small_adt.hl7"),
        ("medium_oru_parse", "medium_oru.hl7"),
        ("large_oru_parse", "large_oru.hl7"),
    ] {
        let raw = fs::read(data_dir.join(fname)).expect("run generate_corpus.py first");
        let msgs: Vec<&[u8]> = split_messages(&raw);
        let msgs_str: Vec<&str> = msgs
            .iter()
            .map(|b| std::str::from_utf8(b).unwrap())
            .collect();
        let n = msgs.len();
        let total_bytes: usize = msgs.iter().map(|m| m.len()).sum();

        // 1. hl7hippo (1-core reusable tape -> 0 heap allocs/msg!)
        let mut warm_parser = Parser::new();
        for &m in msgs.iter().take(10) {
            let _ = warm_parser.parse(m);
        }
        let (hippo_allocs, _) = measure_allocs(
            || {
                let mut c = 0usize;
                for &m in &msgs {
                    if let Ok(parsed) = warm_parser.parse(m) {
                        c += parsed.segment_count();
                    }
                }
                black_box(c);
            },
            n,
        );
        run_bench(
            &mut rows,
            wk_name,
            "hl7hippo (1-core tape)",
            n,
            total_bytes,
            Some(hippo_allocs),
            "zero-alloc SIMD",
            || {
                let mut c = 0usize;
                for &m in &msgs {
                    if let Ok(parsed) = warm_parser.parse(m) {
                        c += parsed.segment_count();
                    }
                }
                c
            },
        );

        // 2. hl7hippo (16-core parallel SIMD)
        run_bench(
            &mut rows,
            wk_name,
            "hl7hippo (16-core SIMD)",
            n,
            total_bytes,
            None,
            "Rayon + reusable tape",
            || {
                let chunk_size = (n / (rayon::current_num_threads() * 4)).clamp(8, 2048);
                msgs.par_chunks(chunk_size)
                    .map(|chunk| {
                        let mut p = Parser::new();
                        let mut c = 0usize;
                        for &m in chunk {
                            if let Ok(parsed) = p.parse(m) {
                                c += parsed.segment_count();
                            }
                        }
                        c
                    })
                    .sum()
            },
        );

        // 3. hl7-parser (0.3)
        let (hp_allocs, _) = measure_allocs(
            || {
                let mut c = 0usize;
                for &s in &msgs_str {
                    if let Ok(m) = hl7_parser::Message::parse(s) {
                        c += m.segments().count();
                    }
                }
                black_box(c);
            },
            n,
        );
        run_bench(
            &mut rows,
            wk_name,
            "hl7-parser",
            n,
            total_bytes,
            Some(hp_allocs),
            "1-core",
            || {
                let mut c = 0usize;
                for &s in &msgs_str {
                    if let Ok(m) = hl7_parser::Message::parse(s) {
                        c += m.segments().count();
                    }
                }
                c
            },
        );

        // 4. hl7v2-parser (1.x)
        let (v2_allocs, _) = measure_allocs(
            || {
                let mut c = 0usize;
                for &m in &msgs {
                    if let Ok(parsed) = hl7v2_parser::parse(m) {
                        c += parsed.segments.len();
                    }
                }
                black_box(c);
            },
            n,
        );
        run_bench(
            &mut rows,
            wk_name,
            "hl7v2-parser",
            n,
            total_bytes,
            Some(v2_allocs),
            "1-core",
            || {
                let mut c = 0usize;
                for &m in &msgs {
                    if let Ok(parsed) = hl7v2_parser::parse(m) {
                        c += parsed.segments.len();
                    }
                }
                c
            },
        );

        // 5. hl7kit (0.2)
        let (kit_allocs, _) = measure_allocs(
            || {
                let mut c = 0usize;
                for &s in &msgs_str {
                    if let Ok(parsed) = hl7kit::Message::parse(s) {
                        c += parsed.segments().count();
                    }
                }
                black_box(c);
            },
            n,
        );
        run_bench(
            &mut rows,
            wk_name,
            "hl7kit",
            n,
            total_bytes,
            Some(kit_allocs),
            "1-core",
            || {
                let mut c = 0usize;
                for &s in &msgs_str {
                    if let Ok(parsed) = hl7kit::Message::parse(s) {
                        c += parsed.segments().count();
                    }
                }
                c
            },
        );

        // Header-only routing benchmark on small_adt & medium_oru
        if wk_name == "small_adt_parse" || wk_name == "medium_oru_parse" {
            let hdr_wk = if wk_name == "small_adt_parse" {
                "small_adt_header_route"
            } else {
                "medium_oru_header_route"
            };
            run_bench(
                &mut rows,
                hdr_wk,
                "hl7hippo (parse_header)",
                n,
                total_bytes,
                Some(0.0),
                "MSH-only 1-core",
                || {
                    let mut c = 0usize;
                    for &m in &msgs {
                        if let Ok(h) = parse_header(m) {
                            c += h.message_type.len() + h.control_id.len();
                        }
                    }
                    c
                },
            );
        }

        // Field extraction workload on medium_oru
        if wk_name == "medium_oru_parse" {
            let paths = [
                FieldPath::parse("MSH.9.1").unwrap(),
                FieldPath::parse("MSH.10").unwrap(),
                FieldPath::parse("PID.3.1").unwrap(),
                FieldPath::parse("PID.5.1").unwrap(),
                FieldPath::parse("PV1.19").unwrap(),
                FieldPath::parse("OBX[0].5").unwrap(),
            ];

            run_bench(
                &mut rows,
                "medium_oru_extract",
                "hl7hippo (1-core compiled path)",
                n,
                total_bytes,
                Some(0.0),
                "zero-alloc query",
                || {
                    let mut c = 0usize;
                    for &m in &msgs {
                        if let Ok(parsed) = warm_parser.parse(m) {
                            for p in &paths {
                                if let Some(b) = parsed.query_path_raw_bytes(p) {
                                    c += b.len();
                                }
                            }
                        }
                    }
                    c
                },
            );

            run_bench(
                &mut rows,
                "medium_oru_extract",
                "hl7-parser",
                n,
                total_bytes,
                None,
                "1-core",
                || {
                    let mut c = 0usize;
                    for &s in &msgs_str {
                        if let Ok(m) = hl7_parser::Message::parse(s) {
                            for q in ["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "PV1.19", "OBX.5"] {
                                if let Some(v) = m.query(q) {
                                    c += v.raw_value().len();
                                }
                            }
                        }
                    }
                    c
                },
            );

            run_bench(
                &mut rows,
                "medium_oru_extract",
                "hl7kit",
                n,
                total_bytes,
                None,
                "1-core",
                || {
                    let mut c = 0usize;
                    for &s in &msgs_str {
                        if let Ok(m) = hl7kit::Message::parse(s) {
                            for q in ["MSH-9.1", "MSH-10", "PID-3.1", "PID-5.1", "PV1-19", "OBX[1]-5"]
                            {
                                if let Some(v) = m.get(q) {
                                    c += v.len();
                                }
                            }
                        }
                    }
                    c
                },
            );

            // HL7 v2 -> FHIR R4 streaming conversion (1-core reusable buffer & 16-core NDJSON)
            let mut fhir_buf = Vec::with_capacity(16 * 1024);
            run_bench(
                &mut rows,
                "v2_to_fhir_r4",
                "hl7hippo (1-core direct JSON)",
                n,
                total_bytes,
                None,
                "reusable buffer",
                || {
                    let mut c = 0usize;
                    for &m in &msgs {
                        if let Ok(parsed) = warm_parser.parse(m) {
                            fhir_buf.clear();
                            write_fhir_bundle_json(&parsed, FhirVersion::R4, &mut fhir_buf);
                            c += fhir_buf.len();
                        }
                    }
                    c
                },
            );

            run_bench(
                &mut rows,
                "v2_to_fhir_r4",
                "hl7hippo (16-core Bulk NDJSON)",
                n,
                total_bytes,
                None,
                "Rayon parallel",
                || batch_v2_to_fhir_ndjson(&msgs, FhirVersion::R4).len(),
            );
        }
    }

    // 6. 100k mixed messages -> mmap -> Arrow RecordBatch -> Zstd Parquet
    let archive_path = data_dir.join("batch_100k.hl7");
    let archive = MmapArchive::open(&archive_path).unwrap();
    let batch_msgs = archive.messages();
    let batch_bytes = archive.as_bytes().len();
    let specs: Vec<ColumnSpec> = ["MSH.9.1", "MSH.10", "PID.3.1", "PID.5.1", "PV1.19", "OBX[0].5"]
        .iter()
        .map(|p| ColumnSpec::from_path(p).unwrap())
        .collect();

    run_bench(
        &mut rows,
        "batch_100k_arrow",
        "hl7hippo (16-core Arrow)",
        batch_msgs.len(),
        batch_bytes,
        None,
        "mmap -> Arrow RecordBatch",
        || {
            extract_to_record_batch(&batch_msgs, &specs, ParseMode::Lenient)
                .unwrap()
                .num_rows()
        },
    );

    let tmp_pq = std::env::temp_dir().join("hl7hippo_bench_100k.parquet");
    run_bench(
        &mut rows,
        "batch_100k_parquet",
        "hl7hippo (16-core Parquet)",
        batch_msgs.len(),
        batch_bytes,
        None,
        "mmap -> Arrow -> Zstd Parquet",
        || {
            let b = extract_to_record_batch(&batch_msgs, &specs, ParseMode::Lenient).unwrap();
            write_parquet(&b, &tmp_pq).unwrap();
            b.num_rows()
        },
    );
    let _ = fs::remove_file(&tmp_pq);

    // 7. FHIR R4 Bundle Parse & Validate vs fhirbolt
    let fhir_raw = fs::read_to_string(data_dir.join("fhir_r4_bundles.ndjson")).unwrap();
    let fhir_lines: Vec<&str> = fhir_raw.lines().filter(|l| !l.is_empty()).collect();
    let fhir_n = fhir_lines.len();
    let fhir_bytes: usize = fhir_lines.iter().map(|l| l.len()).sum();

    run_bench(
        &mut rows,
        "fhir_r4_parse",
        "hl7hippo (typed FHIR parse)",
        fhir_n,
        fhir_bytes,
        None,
        "1-core",
        || {
            let mut c = 0usize;
            for &l in &fhir_lines {
                if parse_fhir_json(l.as_bytes()).is_ok() {
                    c += 1;
                }
            }
            c
        },
    );

    run_bench(
        &mut rows,
        "fhir_r4_validate",
        "hl7hippo (validate_fhir)",
        fhir_n,
        fhir_bytes,
        None,
        "1-core R4 rules",
        || {
            let mut c = 0usize;
            for &l in &fhir_lines {
                if validate_fhir_json(l.as_bytes(), FhirVersion::R4).valid {
                    c += 1;
                }
            }
            c
        },
    );

    // Emit JSON results
    let mut json_rows = Vec::with_capacity(rows.len());
    for r in &rows {
        let alloc_json = match r.allocs_per_msg {
            Some(a) => format!("{a:.2}"),
            None => "null".to_string(),
        };
        json_rows.push(format!(
            "    {{\"workload\":{},\"library\":{},\"language\":{},\"messages\":{},\"bytes\":{},\"seconds\":{:.6},\"mb_per_sec\":{:.2},\"msgs_per_sec\":{:.1},\"us_per_msg\":{:.3},\"allocs_per_msg\":{},\"note\":{}}}",
            serde_json::to_string(&r.workload).unwrap(),
            serde_json::to_string(&r.library).unwrap(),
            serde_json::to_string(&r.language).unwrap(),
            r.messages,
            r.bytes,
            r.seconds,
            r.mb_per_sec,
            r.msgs_per_sec,
            r.us_per_msg,
            alloc_json,
            serde_json::to_string(&r.note).unwrap(),
        ));
    }
    let out_json = format!(
        "{{\n  \"simd_backend\": {},\n  \"threads\": {},\n  \"results\": [\n{}\n  ]\n}}\n",
        serde_json::to_string(simd_backend_name()).unwrap(),
        rayon::current_num_threads(),
        json_rows.join(",\n")
    );
    fs::write(results_dir.join("rust.json"), out_json).unwrap();
    println!("Saved ../results/rust.json");
}
