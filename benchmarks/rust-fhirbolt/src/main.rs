use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

fn main() {
    let data_dir = Path::new("../data");
    let results_dir = Path::new("../results");
    fs::create_dir_all(results_dir).unwrap();

    let fhir_raw = fs::read_to_string(data_dir.join("fhir_r4_bundles.ndjson")).unwrap();
    let fhir_lines: Vec<&str> = fhir_raw.lines().filter(|l| !l.is_empty()).collect();
    let fhir_n = fhir_lines.len();
    let fhir_bytes: usize = fhir_lines.iter().map(|l| l.len()).sum();

    let run = || {
        let mut c = 0usize;
        for &l in &fhir_lines {
            let r: Result<fhirbolt::model::r4::Resource, _> = fhirbolt::json::from_str(l, None);
            if r.is_ok() {
                c += 1;
            }
        }
        c
    };

    // Warmup
    black_box(run());
    let mut best = f64::INFINITY;
    let mut checksum = 0usize;
    for _ in 0..5 {
        let t0 = Instant::now();
        checksum = black_box(run());
        let dt = t0.elapsed().as_secs_f64();
        if dt < best {
            best = dt;
        }
    }
    assert_eq!(
        checksum, fhir_n,
        "fhirbolt failed to parse all FHIR R4 bundles: {checksum}/{fhir_n}"
    );

    let mb_s = (fhir_bytes as f64 / (1024.0 * 1024.0)) / best;
    let msgs_s = fhir_n as f64 / best;
    let us_msg = (best * 1e6) / fhir_n as f64;
    println!(
        "  [{:24}] {:30} {:9.2} MiB/s | {:11.1} msg/s | {:8.3} us/msg (chk={checksum}) 1-core",
        "fhir_r4_parse", "fhirbolt (r4)", mb_s, msgs_s, us_msg
    );

    let out_json = format!(
        "{{\n  \"results\": [\n    {{\"workload\":\"fhir_r4_parse\",\"library\":\"fhirbolt (r4)\",\"language\":\"Rust\",\"messages\":{fhir_n},\"bytes\":{fhir_bytes},\"seconds\":{best:.6},\"mb_per_sec\":{mb_s:.2},\"msgs_per_sec\":{msgs_s:.1},\"us_per_msg\":{us_msg:.3},\"allocs_per_msg\":null,\"note\":\"1-core (isolated crate)\"}}\n  ]\n}}\n"
    );
    fs::write(results_dir.join("rust_fhirbolt.json"), out_json).unwrap();
    println!("Saved ../results/rust_fhirbolt.json");
}
