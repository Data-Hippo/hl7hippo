#![no_main]

use libfuzzer_sys::fuzz_target;

use hl7hippo_core::{FieldPath, ParseMode, Parser, parse_header, split_messages};
use hl7hippo_fhir::{FhirVersion, to_fhir_bundle_json, validate_fhir_json};

fuzz_target!(|data: &[u8]| {
    let mut parser = Parser::with_mode(ParseMode::Lenient);
    if let Ok(msg) = parser.parse(data) {
        let _ = msg.message_type();
        let _ = msg.trigger_event();
        let _ = msg.control_id();
        let _ = msg.version();
        if let Ok(path) = FieldPath::parse("PID.5.1") {
            let _ = msg.query_path(&path);
        }
        let mut json_buf = Vec::new();
        msg.write_json(&mut json_buf);

        let fhir = to_fhir_bundle_json(&msg, FhirVersion::R4);
        let _ = validate_fhir_json(fhir.as_bytes(), FhirVersion::R4);
    }

    let mut strict = Parser::with_mode(ParseMode::Strict);
    let _ = strict.parse(data);
    let _ = parse_header(data);
    let _ = split_messages(data);
    let _ = validate_fhir_json(data, FhirVersion::R4);
    let _ = validate_fhir_json(data, FhirVersion::R5);

    // Exercise C-ABI flat tape writer with both small and growing buffers.
    let mut tape = [0u32; 64];
    let needed = unsafe {
        hl7hippo_ffi::hl7_parse_to_flat_tape_u32(
            data.as_ptr(),
            data.len(),
            tape.as_mut_ptr(),
            tape.len(),
        )
    };
    if needed > tape.len() as i64 && needed < 1_000_000 {
        let mut big = vec![0u32; needed as usize];
        let written = unsafe {
            hl7hippo_ffi::hl7_parse_to_flat_tape_u32(
                data.as_ptr(),
                data.len(),
                big.as_mut_ptr(),
                big.len(),
            )
        };
        assert_eq!(written, needed);
    }
});
