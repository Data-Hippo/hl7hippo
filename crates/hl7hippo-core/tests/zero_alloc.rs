//! Zero-allocation steady-state verification for `hl7hippo-core`.
//!
//! Uses a custom `#[global_allocator]` wrapper around `System` to guarantee
//! that `Parser::parse`, `Message::query_path`, `Message::query_path_raw_bytes`,
//! and `parse_header` perform **strictly 0 heap allocations** in steady state.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hl7hippo_core::{
    FieldPath, Parser, SafeHarborConfig, parse_header, redact_safe_harbor_into,
};

struct CountingAlloc;

static TRACKING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn count_allocs<F: FnOnce()>(f: F) -> usize {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    TRACKING.store(true, Ordering::SeqCst);
    f();
    TRACKING.store(false, Ordering::SeqCst);
    ALLOC_COUNT.load(Ordering::SeqCst)
}

#[test]
fn zero_alloc_steady_state_parse_query_and_header() {
    let adt: &[u8] = concat!(
        "MSH|^~\\&|HIS_APP|METRO_HOSP|RIS_APP|RAD_DEPT|20260115143022||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r",
        "EVN|A01|20260115143022\r",
        "PID|1||MRN12345^^^METRO^MR~SSN999^^^SSA^SS||DOE^JANE^M^JR||19840719|F|||123 MAIN ST^APT 4B^BOSTON^MA^02115^USA||(617)555-0100\r",
        "PV1|1|I|ICU^201^A^METRO||||123456^SMITH^ROBERT^A^^^MD||||||||||||V987654\r",
        "OBX|1|NM|8302-2^Body height^LN||168|cm|150-190|N|||F\r",
    )
    .as_bytes();

    // Build a >120 KiB message to verify zero allocs even on huge multi-thousand-chunk segments.
    let mut huge = Vec::with_capacity(130 * 1024);
    huge.extend_from_slice(
        b"MSH|^~\\&|PACS|RAD|EHR|HOSP|20260115||ORU^R01|HUGE01|P|2.5.1\rPID|1||MRN99||DOE^JANE\rOBX|1|ED|PDF||",
    );
    huge.extend(std::iter::repeat_n(b'B', 125_000));
    huge.extend_from_slice(b"\rOBX|2|NM|GLU||105\r");

    let paths = [
        FieldPath::parse("MSH.9.1").unwrap(),
        FieldPath::parse("MSH.10").unwrap(),
        FieldPath::parse("PID.3(0).1").unwrap(),
        FieldPath::parse("PID.5.1").unwrap(),
        FieldPath::parse("PV1.19").unwrap(),
        FieldPath::parse("OBX[0].5").unwrap(),
    ];

    // 1. parse_header does 0 allocations even without warmup.
    let hdr_allocs = count_allocs(|| {
        for _ in 0..500 {
            let h = parse_header(adt).unwrap();
            assert_eq!(h.message_type, b"ADT");
            assert_eq!(h.control_id, b"MSG00001");
        }
    });
    assert_eq!(hdr_allocs, 0, "parse_header must perform 0 heap allocations");

    // 2. Parser::parse + query_path + query_path_raw_bytes does 0 allocations after warmup.
    let mut parser = Parser::new();
    // Warm up on both standard and >120 KiB messages.
    let _ = parser.parse(&huge).unwrap();
    let _ = parser.parse(adt).unwrap();

    let parse_allocs = count_allocs(|| {
        for _ in 0..500 {
            let msg = parser.parse(adt).unwrap();
            assert_eq!(msg.segment_count(), 5);
            for p in &paths {
                let s = msg.query_path(p).unwrap();
                let b = msg.query_path_raw_bytes(p).unwrap();
                assert_eq!(s.as_bytes(), b);
            }
        }
        for _ in 0..20 {
            let msg = parser.parse(&huge).unwrap();
            assert_eq!(msg.segment_count(), 4);
            assert_eq!(msg.query_path(&paths[1]).as_deref(), Some("HUGE01"));
        }
    });
    assert_eq!(
        parse_allocs, 0,
        "steady-state Parser::parse + query_path must perform strictly 0 heap allocations"
    );

    // 3. Steady-state HIPAA Safe Harbor de-identification (`redact_safe_harbor_into`)
    //    must perform strictly 0 heap allocations (both standard and keyed pseudonymization).
    let cfg_default = SafeHarborConfig::default();
    let cfg_pseudo = SafeHarborConfig::default().with_pseudonym_key(*b"0123456789abcdef");
    let mut sh_out = Vec::with_capacity(2048);

    // Warm up output buffer.
    {
        let msg = parser.parse(adt).unwrap();
        let _ = redact_safe_harbor_into(&msg, &cfg_default, &mut sh_out);
        let _ = redact_safe_harbor_into(&msg, &cfg_pseudo, &mut sh_out);
    }

    let sh_allocs = count_allocs(|| {
        for _ in 0..500 {
            let msg = parser.parse(adt).unwrap();
            let a1 = redact_safe_harbor_into(&msg, &cfg_default, &mut sh_out);
            assert!(a1.fields_redacted > 0);
            assert_eq!(a1.zips_generalized, 1);
            let a2 = redact_safe_harbor_into(&msg, &cfg_pseudo, &mut sh_out);
            assert!(a2.fields_pseudonymized > 0);
        }
    });
    assert_eq!(
        sh_allocs, 0,
        "steady-state redact_safe_harbor_into must perform strictly 0 heap allocations"
    );
}
