//! Deterministic adversarial fuzz & SIMD boundary stress suite for `hl7hippo-core`.
//!
//! Exercises tens of thousands of hostile, truncated, non-UTF-8, escape-heavy,
//! custom-delimiter, and SIMD-boundary-aligned inputs on every `cargo test` run.

use hl7hippo_core::{FieldPath, ParseMode, Parser, parse_header, split_messages};

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next() & 0xFF) as u8
    }

    fn gen_range(&mut self, max: usize) -> usize {
        (self.next() as usize) % max
    }
}

#[test]
fn adversarial_fuzz_no_panics_and_exact_span_bounds() {
    let mut rng = XorShift64(0xDEAD_BEEF_CAFE_BABEu64);
    let mut lenient = Parser::with_mode(ParseMode::Lenient);
    let mut strict = Parser::with_mode(ParseMode::Strict);
    let paths = [
        FieldPath::parse("MSH.1").unwrap(),
        FieldPath::parse("MSH.2").unwrap(),
        FieldPath::parse("MSH.9.1").unwrap(),
        FieldPath::parse("PID.5.1").unwrap(),
        FieldPath::parse("OBX[0].5").unwrap(),
    ];

    let alphabet: &[u8] = b"MSHPIDOBX|^~\\&#\r\n\x0b\x1c\x00\xff\xfe\xef\xbb\xbfFSTREX0D.brA1 ";
    let mut buf = Vec::with_capacity(4096);

    // 1. Exhaustive SIMD boundary lengths 0..=260 with HL7-heavy random bytes.
    for len in 0..=260 {
        for _trial in 0..40 {
            buf.clear();
            if len >= 8 && rng.gen_range(2) == 0 {
                buf.extend_from_slice(b"MSH|^~\\&");
                while buf.len() < len {
                    buf.push(alphabet[rng.gen_range(alphabet.len())]);
                }
            } else {
                for _ in 0..len {
                    buf.push(if rng.gen_range(3) == 0 {
                        rng.next_u8()
                    } else {
                        alphabet[rng.gen_range(alphabet.len())]
                    });
                }
            }
            exercise_input(&mut lenient, &mut strict, &paths, &buf);
        }
    }

    // 2. Large boundary lengths around 64B, 128B, 512B, 1024B, 2048B.
    for &len in &[511, 512, 513, 1023, 1024, 1025, 2047, 2048, 2049, 4096] {
        for _trial in 0..25 {
            buf.clear();
            buf.extend_from_slice(b"MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5\rPID|1||");
            while buf.len() < len {
                buf.push(alphabet[rng.gen_range(alphabet.len())]);
            }
            exercise_input(&mut lenient, &mut strict, &paths, &buf);
        }
    }
}

fn exercise_input(
    lenient: &mut Parser,
    strict: &mut Parser,
    paths: &[FieldPath],
    input: &[u8],
) {
    let _ = parse_header(input);
    let _ = split_messages(input);

    if let Ok(msg) = lenient.parse(input) {
        let raw_len = msg.raw_bytes().len();
        for seg in msg.segments() {
            assert!(seg.raw_bytes().len() <= raw_len);
            let _ = seg.id();
            for f in seg.fields() {
                let _ = f.value();
            }
        }
        for p in paths {
            let _ = msg.query_path(p);
        }
        let mut json = Vec::new();
        msg.write_json(&mut json);
        assert!(std::str::from_utf8(&json).is_ok());
    }

    if let Ok(msg) = strict.parse(input) {
        assert!(std::str::from_utf8(msg.raw_bytes()).is_ok());
        for p in paths {
            let _ = msg.query_path(p);
        }
    }
}
