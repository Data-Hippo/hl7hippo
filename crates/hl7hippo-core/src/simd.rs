//! SIMD structural byte scanner for HL7 v2 messages.
//!
//! Processes 64 bytes per iteration on `aarch64` (NEON) and `x86_64` (AVX2),
//! 16 bytes on `x86_64` (SSE2), and 8 bytes via SWAR on other targets.
//!
//! Produces two `u64` bitmasks per 64-byte chunk:
//! - `sep_mask`: positions of the dynamic field separator (`MSH-1`, typically `|`)
//! - `term_mask`: positions of segment terminators (`\r` or `\n`)
//! - `esc_mask`: positions of the dynamic escape character (`MSH-2[2]`, typically `\`)

#[derive(Debug, Clone, Copy)]
pub struct ChunkMasks {
    pub sep: u64,
    pub term: u64,
    pub esc: u64,
}

#[cfg(not(feature = "pure-safe"))]
mod hw_scan {
    use super::ChunkMasks;

/// Scan a 64-byte aligned-or-unaligned block and return bitmasks for
/// `field_sep`, `\r`/`\n`, and `escape_char`.
///
/// # Safety
/// Caller must ensure `ptr` is valid for reading 64 bytes.
#[inline(always)]
pub unsafe fn scan_64(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        unsafe { scan_64_neon(ptr, field_sep, escape_char) }
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    {
        if is_x86_feature_detected!("avx512bw") {
            unsafe { scan_64_avx512(ptr, field_sep, escape_char) }
        } else if is_x86_feature_detected!("avx2") {
            unsafe { scan_64_avx2(ptr, field_sep, escape_char) }
        } else {
            unsafe { scan_64_sse2(ptr, field_sep, escape_char) }
        }
    }
    #[cfg(any(kani, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
    {
        unsafe { scan_64_scalar(ptr, field_sep, escape_char) }
    }
}

/// Fast 64-byte scanner returning only `sep | \r | \n` (used by `parse_header`).
///
/// # Safety
/// Caller must ensure `ptr` is valid for reading 64 bytes.
#[inline(always)]
pub(crate) unsafe fn scan_64_struct_only(ptr: *const u8, field_sep: u8) -> u64 {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        unsafe { scan_64_struct_only_neon(ptr, field_sep) }
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    {
        if is_x86_feature_detected!("avx512bw") {
            unsafe { scan_64_struct_only_avx512(ptr, field_sep) }
        } else if is_x86_feature_detected!("avx2") {
            unsafe { scan_64_struct_only_avx2(ptr, field_sep) }
        } else {
            unsafe { scan_64_struct_only_sse2(ptr, field_sep) }
        }
    }
    #[cfg(any(kani, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
    {
        let m = unsafe { scan_64_scalar(ptr, field_sep, 0) };
        m.sep | m.term
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub(super) unsafe fn movemask_64_neon(
    m0: std::arch::aarch64::uint8x16_t,
    m1: std::arch::aarch64::uint8x16_t,
    m2: std::arch::aarch64::uint8x16_t,
    m3: std::arch::aarch64::uint8x16_t,
    bit_mask: std::arch::aarch64::uint8x16_t,
) -> u64 {
    use std::arch::aarch64::*;
    unsafe {
        let a0 = vandq_u8(m0, bit_mask);
        let a1 = vandq_u8(m1, bit_mask);
        let a2 = vandq_u8(m2, bit_mask);
        let a3 = vandq_u8(m3, bit_mask);
        let t0 = vpaddq_u8(a0, a1);
        let t1 = vpaddq_u8(a2, a3);
        let t2 = vpaddq_u8(t0, t1);
        let t3 = vpaddq_u8(t2, t2);
        vgetq_lane_u64(vreinterpretq_u64_u8(t3), 0)
    }
}

#[cfg(target_arch = "aarch64")]
pub(super) const NEON_BIT_MASK: [u8; 16] = [
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
];

/// ARM64 NEON 64-byte SIMD structural scanner (simdjson-style `vpaddq_u8` movemask)
/// with fast zero-mask short-circuiting for `any`, `term`, and `esc`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn scan_64_neon(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    use std::arch::aarch64::*;

    unsafe {
        let v0 = vld1q_u8(ptr);
        let v1 = vld1q_u8(ptr.add(16));
        let v2 = vld1q_u8(ptr.add(32));
        let v3 = vld1q_u8(ptr.add(48));

        let v_sep = vdupq_n_u8(field_sep);
        let v_cr = vdupq_n_u8(b'\r');
        let v_lf = vdupq_n_u8(b'\n');
        let v_esc = vdupq_n_u8(escape_char);

        let s0 = vceqq_u8(v0, v_sep);
        let s1 = vceqq_u8(v1, v_sep);
        let s2 = vceqq_u8(v2, v_sep);
        let s3 = vceqq_u8(v3, v_sep);

        let t0 = vorrq_u8(vceqq_u8(v0, v_cr), vceqq_u8(v0, v_lf));
        let t1 = vorrq_u8(vceqq_u8(v1, v_cr), vceqq_u8(v1, v_lf));
        let t2 = vorrq_u8(vceqq_u8(v2, v_cr), vceqq_u8(v2, v_lf));
        let t3 = vorrq_u8(vceqq_u8(v3, v_cr), vceqq_u8(v3, v_lf));

        let e0 = vceqq_u8(v0, v_esc);
        let e1 = vceqq_u8(v1, v_esc);
        let e2 = vceqq_u8(v2, v_esc);
        let e3 = vceqq_u8(v3, v_esc);

        let t_any = vorrq_u8(vorrq_u8(t0, t1), vorrq_u8(t2, t3));
        let e_any = vorrq_u8(vorrq_u8(e0, e1), vorrq_u8(e2, e3));
        let te_any = vorrq_u8(t_any, e_any);
        let bit_mask = vld1q_u8(NEON_BIT_MASK.as_ptr());

        // Fast path (~85% of chunks): no segment terminator and no escape char in this 64B block.
        // Single horizontal reduction replaces up to 4 reductions on the hot pipe-only path.
        if vmaxvq_u32(vreinterpretq_u32_u8(te_any)) == 0 {
            let s_any = vorrq_u8(vorrq_u8(s0, s1), vorrq_u8(s2, s3));
            let sep = if vmaxvq_u32(vreinterpretq_u32_u8(s_any)) == 0 {
                0
            } else {
                movemask_64_neon(s0, s1, s2, s3, bit_mask)
            };
            return ChunkMasks {
                sep,
                term: 0,
                esc: 0,
            };
        }

        let s_any = vorrq_u8(vorrq_u8(s0, s1), vorrq_u8(s2, s3));
        let sep = if vmaxvq_u32(vreinterpretq_u32_u8(s_any)) == 0 {
            0
        } else {
            movemask_64_neon(s0, s1, s2, s3, bit_mask)
        };

        let term = if vmaxvq_u32(vreinterpretq_u32_u8(t_any)) == 0 {
            0
        } else {
            movemask_64_neon(t0, t1, t2, t3, bit_mask)
        };

        let esc = if vmaxvq_u32(vreinterpretq_u32_u8(e_any)) == 0 {
            0
        } else {
            movemask_64_neon(e0, e1, e2, e3, bit_mask)
        };

        ChunkMasks { sep, term, esc }
    }
}

/// Fast-skip consecutive 64-byte chunks containing NO `field_sep`, `\r`, `\n`, or `escape_char`.
/// Used after hitting an all-plain 64B chunk (e.g., large OBX text/base64 payloads).
///
/// # Safety
/// Caller must ensure `ptr` is valid for reading `len` bytes and `base <= len`.
#[inline(never)]
pub(crate) unsafe fn skip_plain_chunks(
    ptr: *const u8,
    len: usize,
    base: usize,
    field_sep: u8,
    escape_char: u8,
) -> usize {
    #[cfg(all(target_arch = "aarch64", not(kani)))]
    {
        use std::arch::aarch64::*;
        let mut base = base;
        unsafe {
            // Exact 4-bit nibble LUT: bit k is set iff byte matches target k (0 false positives).
            let mut lo_arr = [0u8; 16];
            let mut hi_arr = [0u8; 16];
            lo_arr[(field_sep & 0x0F) as usize] |= 1;
            hi_arr[(field_sep >> 4) as usize] |= 1;
            lo_arr[0x0D] |= 2;
            hi_arr[0x00] |= 2;
            lo_arr[0x0A] |= 4;
            hi_arr[0x00] |= 4;
            lo_arr[(escape_char & 0x0F) as usize] |= 8;
            hi_arr[(escape_char >> 4) as usize] |= 8;

            let lo_lut = vld1q_u8(lo_arr.as_ptr());
            let hi_lut = vld1q_u8(hi_arr.as_ptr());
            let low_mask = vdupq_n_u8(0x0F);

            #[inline(always)]
            unsafe fn test_16(
                v: uint8x16_t,
                lo_lut: uint8x16_t,
                hi_lut: uint8x16_t,
                low_mask: uint8x16_t,
            ) -> uint8x16_t {
                unsafe {
                    vandq_u8(
                        vqtbl1q_u8(lo_lut, vandq_u8(v, low_mask)),
                        vqtbl1q_u8(hi_lut, vshrq_n_u8(v, 4)),
                    )
                }
            }

            // 128-byte unrolled loop: 1 horizontal reduction per 128 bytes.
            while base + 128 <= len {
                let p = ptr.add(base);
                let a0 = test_16(vld1q_u8(p), lo_lut, hi_lut, low_mask);
                let a1 = test_16(vld1q_u8(p.add(16)), lo_lut, hi_lut, low_mask);
                let a2 = test_16(vld1q_u8(p.add(32)), lo_lut, hi_lut, low_mask);
                let a3 = test_16(vld1q_u8(p.add(48)), lo_lut, hi_lut, low_mask);
                let b0 = test_16(vld1q_u8(p.add(64)), lo_lut, hi_lut, low_mask);
                let b1 = test_16(vld1q_u8(p.add(80)), lo_lut, hi_lut, low_mask);
                let b2 = test_16(vld1q_u8(p.add(96)), lo_lut, hi_lut, low_mask);
                let b3 = test_16(vld1q_u8(p.add(112)), lo_lut, hi_lut, low_mask);

                let any_lo = vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(a2, a3));
                let any_hi = vorrq_u8(vorrq_u8(b0, b1), vorrq_u8(b2, b3));
                let any = vorrq_u8(any_lo, any_hi);
                if vmaxvq_u32(vreinterpretq_u32_u8(any)) != 0 {
                    if vmaxvq_u32(vreinterpretq_u32_u8(any_lo)) == 0 {
                        base += 64;
                    }
                    break;
                }
                base += 128;
            }
            while base + 64 <= len {
                let p = ptr.add(base);
                let a0 = test_16(vld1q_u8(p), lo_lut, hi_lut, low_mask);
                let a1 = test_16(vld1q_u8(p.add(16)), lo_lut, hi_lut, low_mask);
                let a2 = test_16(vld1q_u8(p.add(32)), lo_lut, hi_lut, low_mask);
                let a3 = test_16(vld1q_u8(p.add(48)), lo_lut, hi_lut, low_mask);
                let any = vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(a2, a3));
                if vmaxvq_u32(vreinterpretq_u32_u8(any)) != 0 {
                    break;
                }
                base += 64;
            }
        }
        base
    }
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    {
        if is_x86_feature_detected!("avx512bw") {
            unsafe { skip_plain_chunks_avx512(ptr, len, base, field_sep, escape_char) }
        } else if is_x86_feature_detected!("avx2") {
            unsafe { skip_plain_chunks_avx2(ptr, len, base, field_sep, escape_char) }
        } else {
            let _ = (ptr, len, field_sep, escape_char);
            base
        }
    }
    #[cfg(any(kani, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
    {
        let _ = (ptr, len, field_sep, escape_char);
        base
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn skip_plain_chunks_avx2(
    ptr: *const u8,
    len: usize,
    mut base: usize,
    field_sep: u8,
    escape_char: u8,
) -> usize {
    use std::arch::x86_64::*;
    unsafe {
        let mut lo_arr = [0u8; 16];
        let mut hi_arr = [0u8; 16];
        lo_arr[(field_sep & 0x0F) as usize] |= 1;
        hi_arr[(field_sep >> 4) as usize] |= 1;
        lo_arr[0x0D] |= 2;
        hi_arr[0x00] |= 2;
        lo_arr[0x0A] |= 4;
        hi_arr[0x00] |= 4;
        lo_arr[(escape_char & 0x0F) as usize] |= 8;
        hi_arr[(escape_char >> 4) as usize] |= 8;

        let lo_128 = _mm_loadu_si128(lo_arr.as_ptr() as *const __m128i);
        let hi_128 = _mm_loadu_si128(hi_arr.as_ptr() as *const __m128i);
        let lo_lut = _mm256_broadcastsi128_si256(lo_128);
        let hi_lut = _mm256_broadcastsi128_si256(hi_128);
        let low_mask = _mm256_set1_epi8(0x0F);

        while base + 64 <= len {
            let p = ptr.add(base);
            let v0 = _mm256_loadu_si256(p as *const __m256i);
            let v1 = _mm256_loadu_si256(p.add(32) as *const __m256i);

            let m0 = _mm256_and_si256(
                _mm256_shuffle_epi8(lo_lut, _mm256_and_si256(v0, low_mask)),
                _mm256_shuffle_epi8(hi_lut, _mm256_and_si256(_mm256_srli_epi16(v0, 4), low_mask)),
            );
            let m1 = _mm256_and_si256(
                _mm256_shuffle_epi8(lo_lut, _mm256_and_si256(v1, low_mask)),
                _mm256_shuffle_epi8(hi_lut, _mm256_and_si256(_mm256_srli_epi16(v1, 4), low_mask)),
            );
            let any = _mm256_or_si256(m0, m1);
            if _mm256_testz_si256(any, any) == 0 {
                break;
            }
            base += 64;
        }
    }
    base
}

/// ARM64 NEON structural-only 64-byte scanner (`field_sep | \r | \n`).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn scan_64_struct_only_neon(ptr: *const u8, field_sep: u8) -> u64 {
    use std::arch::aarch64::*;

    unsafe {
        let v0 = vld1q_u8(ptr);
        let v1 = vld1q_u8(ptr.add(16));
        let v2 = vld1q_u8(ptr.add(32));
        let v3 = vld1q_u8(ptr.add(48));

        let v_sep = vdupq_n_u8(field_sep);
        let v_cr = vdupq_n_u8(b'\r');
        let v_lf = vdupq_n_u8(b'\n');

        let s0 = vorrq_u8(
            vceqq_u8(v0, v_sep),
            vorrq_u8(vceqq_u8(v0, v_cr), vceqq_u8(v0, v_lf)),
        );
        let s1 = vorrq_u8(
            vceqq_u8(v1, v_sep),
            vorrq_u8(vceqq_u8(v1, v_cr), vceqq_u8(v1, v_lf)),
        );
        let s2 = vorrq_u8(
            vceqq_u8(v2, v_sep),
            vorrq_u8(vceqq_u8(v2, v_cr), vceqq_u8(v2, v_lf)),
        );
        let s3 = vorrq_u8(
            vceqq_u8(v3, v_sep),
            vorrq_u8(vceqq_u8(v3, v_cr), vceqq_u8(v3, v_lf)),
        );

        let bit_mask = vld1q_u8(NEON_BIT_MASK.as_ptr());
        movemask_64_neon(s0, s1, s2, s3, bit_mask)
    }
}

/// x86_64 AVX-512BW 64-byte SIMD structural scanner (native 64-bit mask registers).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
unsafe fn scan_64_avx512(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    use std::arch::x86_64::*;

    unsafe {
        let v = _mm512_loadu_si512(ptr as *const __m512i);
        let sep = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(field_sep as i8));
        let term = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\r' as i8))
            | _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\n' as i8));
        let esc = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(escape_char as i8));
        ChunkMasks { sep, term, esc }
    }
}

/// x86_64 AVX-512BW structural-only 64-byte scanner.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
unsafe fn scan_64_struct_only_avx512(ptr: *const u8, field_sep: u8) -> u64 {
    use std::arch::x86_64::*;

    unsafe {
        let v = _mm512_loadu_si512(ptr as *const __m512i);
        _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(field_sep as i8))
            | _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\r' as i8))
            | _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(b'\n' as i8))
    }
}

/// x86_64 AVX-512BW 128-byte unrolled plain-chunk skipper.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512bw")]
unsafe fn skip_plain_chunks_avx512(
    ptr: *const u8,
    len: usize,
    mut base: usize,
    field_sep: u8,
    escape_char: u8,
) -> usize {
    use std::arch::x86_64::*;

    unsafe {
        let v_sep = _mm512_set1_epi8(field_sep as i8);
        let v_cr = _mm512_set1_epi8(b'\r' as i8);
        let v_lf = _mm512_set1_epi8(b'\n' as i8);
        let v_esc = _mm512_set1_epi8(escape_char as i8);

        while base + 64 <= len {
            let v = _mm512_loadu_si512(ptr.add(base) as *const __m512i);
            let m = _mm512_cmpeq_epi8_mask(v, v_sep)
                | _mm512_cmpeq_epi8_mask(v, v_cr)
                | _mm512_cmpeq_epi8_mask(v, v_lf)
                | _mm512_cmpeq_epi8_mask(v, v_esc);
            if m != 0 {
                break;
            }
            base += 64;
        }
    }
    base
}

/// x86_64 AVX2 64-byte SIMD structural scanner (2 × 32-byte lanes).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_64_avx2(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    use std::arch::x86_64::*;

    unsafe {
        let v0 = _mm256_loadu_si256(ptr as *const __m256i);
        let v1 = _mm256_loadu_si256(ptr.add(32) as *const __m256i);

        let v_sep = _mm256_set1_epi8(field_sep as i8);
        let v_cr = _mm256_set1_epi8(b'\r' as i8);
        let v_lf = _mm256_set1_epi8(b'\n' as i8);
        let v_esc = _mm256_set1_epi8(escape_char as i8);

        let s0 = _mm256_cmpeq_epi8(v0, v_sep);
        let s1 = _mm256_cmpeq_epi8(v1, v_sep);
        let t0 = _mm256_or_si256(_mm256_cmpeq_epi8(v0, v_cr), _mm256_cmpeq_epi8(v0, v_lf));
        let t1 = _mm256_or_si256(_mm256_cmpeq_epi8(v1, v_cr), _mm256_cmpeq_epi8(v1, v_lf));
        let e0 = _mm256_cmpeq_epi8(v0, v_esc);
        let e1 = _mm256_cmpeq_epi8(v1, v_esc);

        let s_any = _mm256_or_si256(s0, s1);
        let t_any = _mm256_or_si256(t0, t1);
        let e_any = _mm256_or_si256(e0, e1);
        let any = _mm256_or_si256(_mm256_or_si256(s_any, t_any), e_any);
        if _mm256_testz_si256(any, any) != 0 {
            return ChunkMasks {
                sep: 0,
                term: 0,
                esc: 0,
            };
        }

        let sep = if _mm256_testz_si256(s_any, s_any) != 0 {
            0
        } else {
            let sep_lo = _mm256_movemask_epi8(s0) as u32 as u64;
            let sep_hi = _mm256_movemask_epi8(s1) as u32 as u64;
            sep_lo | (sep_hi << 32)
        };

        let term = if _mm256_testz_si256(t_any, t_any) != 0 {
            0
        } else {
            let term_lo = _mm256_movemask_epi8(t0) as u32 as u64;
            let term_hi = _mm256_movemask_epi8(t1) as u32 as u64;
            term_lo | (term_hi << 32)
        };

        let esc = if _mm256_testz_si256(e_any, e_any) != 0 {
            0
        } else {
            let esc_lo = _mm256_movemask_epi8(e0) as u32 as u64;
            let esc_hi = _mm256_movemask_epi8(e1) as u32 as u64;
            esc_lo | (esc_hi << 32)
        };

        ChunkMasks { sep, term, esc }
    }
}

/// x86_64 AVX2 structural-only 64-byte scanner.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_64_struct_only_avx2(ptr: *const u8, field_sep: u8) -> u64 {
    use std::arch::x86_64::*;

    unsafe {
        let v0 = _mm256_loadu_si256(ptr as *const __m256i);
        let v1 = _mm256_loadu_si256(ptr.add(32) as *const __m256i);

        let v_sep = _mm256_set1_epi8(field_sep as i8);
        let v_cr = _mm256_set1_epi8(b'\r' as i8);
        let v_lf = _mm256_set1_epi8(b'\n' as i8);

        let s0 = _mm256_or_si256(
            _mm256_cmpeq_epi8(v0, v_sep),
            _mm256_or_si256(_mm256_cmpeq_epi8(v0, v_cr), _mm256_cmpeq_epi8(v0, v_lf)),
        );
        let s1 = _mm256_or_si256(
            _mm256_cmpeq_epi8(v1, v_sep),
            _mm256_or_si256(_mm256_cmpeq_epi8(v1, v_cr), _mm256_cmpeq_epi8(v1, v_lf)),
        );
        (_mm256_movemask_epi8(s0) as u32 as u64) | ((_mm256_movemask_epi8(s1) as u32 as u64) << 32)
    }
}

/// x86_64 SSE2 64-byte SIMD structural scanner (4 × 16-byte lanes).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn scan_64_sse2(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    use std::arch::x86_64::*;

    unsafe {
        let v0 = _mm_loadu_si128(ptr as *const __m128i);
        let v1 = _mm_loadu_si128(ptr.add(16) as *const __m128i);
        let v2 = _mm_loadu_si128(ptr.add(32) as *const __m128i);
        let v3 = _mm_loadu_si128(ptr.add(48) as *const __m128i);

        let v_sep = _mm_set1_epi8(field_sep as i8);
        let v_cr = _mm_set1_epi8(b'\r' as i8);
        let v_lf = _mm_set1_epi8(b'\n' as i8);
        let v_esc = _mm_set1_epi8(escape_char as i8);

        let sep = (_mm_movemask_epi8(_mm_cmpeq_epi8(v0, v_sep)) as u16 as u64)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v1, v_sep)) as u16 as u64) << 16)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v2, v_sep)) as u16 as u64) << 32)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v3, v_sep)) as u16 as u64) << 48);

        let term = (_mm_movemask_epi8(_mm_or_si128(
            _mm_cmpeq_epi8(v0, v_cr),
            _mm_cmpeq_epi8(v0, v_lf),
        )) as u16 as u64)
            | ((_mm_movemask_epi8(_mm_or_si128(
                _mm_cmpeq_epi8(v1, v_cr),
                _mm_cmpeq_epi8(v1, v_lf),
            )) as u16 as u64)
                << 16)
            | ((_mm_movemask_epi8(_mm_or_si128(
                _mm_cmpeq_epi8(v2, v_cr),
                _mm_cmpeq_epi8(v2, v_lf),
            )) as u16 as u64)
                << 32)
            | ((_mm_movemask_epi8(_mm_or_si128(
                _mm_cmpeq_epi8(v3, v_cr),
                _mm_cmpeq_epi8(v3, v_lf),
            )) as u16 as u64)
                << 48);

        let esc = (_mm_movemask_epi8(_mm_cmpeq_epi8(v0, v_esc)) as u16 as u64)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v1, v_esc)) as u16 as u64) << 16)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v2, v_esc)) as u16 as u64) << 32)
            | ((_mm_movemask_epi8(_mm_cmpeq_epi8(v3, v_esc)) as u16 as u64) << 48);

        ChunkMasks { sep, term, esc }
    }
}

/// x86_64 SSE2 structural-only 64-byte scanner.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn scan_64_struct_only_sse2(ptr: *const u8, field_sep: u8) -> u64 {
    use std::arch::x86_64::*;

    unsafe {
        let v0 = _mm_loadu_si128(ptr as *const __m128i);
        let v1 = _mm_loadu_si128(ptr.add(16) as *const __m128i);
        let v2 = _mm_loadu_si128(ptr.add(32) as *const __m128i);
        let v3 = _mm_loadu_si128(ptr.add(48) as *const __m128i);

        let v_sep = _mm_set1_epi8(field_sep as i8);
        let v_cr = _mm_set1_epi8(b'\r' as i8);
        let v_lf = _mm_set1_epi8(b'\n' as i8);

        let s0 = _mm_or_si128(
            _mm_cmpeq_epi8(v0, v_sep),
            _mm_or_si128(_mm_cmpeq_epi8(v0, v_cr), _mm_cmpeq_epi8(v0, v_lf)),
        );
        let s1 = _mm_or_si128(
            _mm_cmpeq_epi8(v1, v_sep),
            _mm_or_si128(_mm_cmpeq_epi8(v1, v_cr), _mm_cmpeq_epi8(v1, v_lf)),
        );
        let s2 = _mm_or_si128(
            _mm_cmpeq_epi8(v2, v_sep),
            _mm_or_si128(_mm_cmpeq_epi8(v2, v_cr), _mm_cmpeq_epi8(v2, v_lf)),
        );
        let s3 = _mm_or_si128(
            _mm_cmpeq_epi8(v3, v_sep),
            _mm_or_si128(_mm_cmpeq_epi8(v3, v_cr), _mm_cmpeq_epi8(v3, v_lf)),
        );

        (_mm_movemask_epi8(s0) as u16 as u64)
            | ((_mm_movemask_epi8(s1) as u16 as u64) << 16)
            | ((_mm_movemask_epi8(s2) as u16 as u64) << 32)
            | ((_mm_movemask_epi8(s3) as u16 as u64) << 48)
    }
}

/// Portable scalar fallback for non-NEON / non-x86_64 targets (and Kani formal verification).
#[cfg(any(kani, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
#[inline(always)]
unsafe fn scan_64_scalar(ptr: *const u8, field_sep: u8, escape_char: u8) -> ChunkMasks {
    let slice = unsafe { std::slice::from_raw_parts(ptr, 64) };
    let mut sep = 0u64;
    let mut term = 0u64;
    let mut esc = 0u64;
    for (i, &b) in slice.iter().enumerate() {
        let bit = 1u64 << i;
        if b == field_sep {
            sep |= bit;
        } else if b == b'\r' || b == b'\n' {
            term |= bit;
        } else if b == escape_char {
            esc |= bit;
        }
    }
    ChunkMasks { sep, term, esc }
}

} // mod hw_scan

#[cfg(not(feature = "pure-safe"))]
pub use hw_scan::scan_64;

/// 64-bit SWAR byte equality: sets MSB (`0x80`) of every byte lane equal to `splat`.
#[cfg(any(
    feature = "pure-safe",
    kani,
    not(any(target_arch = "aarch64", target_arch = "x86_64"))
))]
#[inline(always)]
fn swar_eq(word: u64, splat: u64) -> u64 {
    let x = word ^ splat;
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
}

/// 2-instruction SWAR movemask (formally verified by Lean 4 `swar_movemask_exact`).
#[cfg(feature = "pure-safe")]
#[inline(always)]
fn swar_movemask(eq: u64) -> u64 {
    (eq >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56
}

/// Pure-safe 64-byte SWAR structural scanner (8 bytes/word, 0 `unsafe`, branchless movemask).
#[cfg(feature = "pure-safe")]
#[inline(always)]
fn scan_64_safe(chunk: &[u8], field_sep: u8, escape_char: u8) -> ChunkMasks {
    let b: &[u8; 64] = (&chunk[..64]).try_into().unwrap();
    let s_sep = u64::from_le_bytes([field_sep; 8]);
    let s_cr = u64::from_le_bytes([b'\r'; 8]);
    let s_lf = u64::from_le_bytes([b'\n'; 8]);
    let s_esc = u64::from_le_bytes([escape_char; 8]);

    let w0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let w1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let w2 = u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]);
    let w3 = u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]);
    let w4 = u64::from_le_bytes([b[32], b[33], b[34], b[35], b[36], b[37], b[38], b[39]]);
    let w5 = u64::from_le_bytes([b[40], b[41], b[42], b[43], b[44], b[45], b[46], b[47]]);
    let w6 = u64::from_le_bytes([b[48], b[49], b[50], b[51], b[52], b[53], b[54], b[55]]);
    let w7 = u64::from_le_bytes([b[56], b[57], b[58], b[59], b[60], b[61], b[62], b[63]]);

    let s0 = swar_eq(w0, s_sep);
    let s1 = swar_eq(w1, s_sep);
    let s2 = swar_eq(w2, s_sep);
    let s3 = swar_eq(w3, s_sep);
    let s4 = swar_eq(w4, s_sep);
    let s5 = swar_eq(w5, s_sep);
    let s6 = swar_eq(w6, s_sep);
    let s7 = swar_eq(w7, s_sep);

    let t0 = swar_eq(w0, s_cr) | swar_eq(w0, s_lf);
    let t1 = swar_eq(w1, s_cr) | swar_eq(w1, s_lf);
    let t2 = swar_eq(w2, s_cr) | swar_eq(w2, s_lf);
    let t3 = swar_eq(w3, s_cr) | swar_eq(w3, s_lf);
    let t4 = swar_eq(w4, s_cr) | swar_eq(w4, s_lf);
    let t5 = swar_eq(w5, s_cr) | swar_eq(w5, s_lf);
    let t6 = swar_eq(w6, s_cr) | swar_eq(w6, s_lf);
    let t7 = swar_eq(w7, s_cr) | swar_eq(w7, s_lf);

    let e0 = swar_eq(w0, s_esc);
    let e1 = swar_eq(w1, s_esc);
    let e2 = swar_eq(w2, s_esc);
    let e3 = swar_eq(w3, s_esc);
    let e4 = swar_eq(w4, s_esc);
    let e5 = swar_eq(w5, s_esc);
    let e6 = swar_eq(w6, s_esc);
    let e7 = swar_eq(w7, s_esc);

    let sep = if (s0 | s1 | s2 | s3 | s4 | s5 | s6 | s7) == 0 {
        0
    } else {
        swar_movemask(s0)
            | (swar_movemask(s1) << 8)
            | (swar_movemask(s2) << 16)
            | (swar_movemask(s3) << 24)
            | (swar_movemask(s4) << 32)
            | (swar_movemask(s5) << 40)
            | (swar_movemask(s6) << 48)
            | (swar_movemask(s7) << 56)
    };

    let term = if (t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) == 0 {
        0
    } else {
        swar_movemask(t0)
            | (swar_movemask(t1) << 8)
            | (swar_movemask(t2) << 16)
            | (swar_movemask(t3) << 24)
            | (swar_movemask(t4) << 32)
            | (swar_movemask(t5) << 40)
            | (swar_movemask(t6) << 48)
            | (swar_movemask(t7) << 56)
    };

    let esc = if (e0 | e1 | e2 | e3 | e4 | e5 | e6 | e7) == 0 {
        0
    } else {
        swar_movemask(e0)
            | (swar_movemask(e1) << 8)
            | (swar_movemask(e2) << 16)
            | (swar_movemask(e3) << 24)
            | (swar_movemask(e4) << 32)
            | (swar_movemask(e5) << 40)
            | (swar_movemask(e6) << 48)
            | (swar_movemask(e7) << 56)
    };

    ChunkMasks { sep, term, esc }
}

/// Pure-safe 64-byte SWAR plain-chunk skipper for large OBX/base64 payloads.
#[cfg(feature = "pure-safe")]
#[inline(never)]
fn skip_plain_chunks_safe(
    input: &[u8],
    mut base: usize,
    field_sep: u8,
    escape_char: u8,
) -> usize {
    let s_sep = u64::from_le_bytes([field_sep; 8]);
    let s_cr = u64::from_le_bytes([b'\r'; 8]);
    let s_lf = u64::from_le_bytes([b'\n'; 8]);
    let s_esc = u64::from_le_bytes([escape_char; 8]);

    for chunk in input[base..].as_chunks::<64>().0 {
        let mut any = 0u64;
        for wbytes in chunk.as_chunks::<8>().0 {
            let w = u64::from_le_bytes(*wbytes);
            any |= swar_eq(w, s_sep) | swar_eq(w, s_cr) | swar_eq(w, s_lf) | swar_eq(w, s_esc);
        }
        if any != 0 {
            break;
        }
        base += 64;
    }
    base
}

/// Safe slice-based 64-byte structural scanner (dispatches to SIMD unless `pure-safe` is enabled).
#[inline(always)]
pub fn scan_64_slice(chunk: &[u8], field_sep: u8, escape_char: u8) -> ChunkMasks {
    debug_assert!(chunk.len() >= 64);
    #[cfg(not(feature = "pure-safe"))]
    {
        assert!(chunk.len() >= 64);
        // SAFETY: asserted `chunk.len() >= 64`.
        unsafe { hw_scan::scan_64(chunk.as_ptr(), field_sep, escape_char) }
    }
    #[cfg(feature = "pure-safe")]
    {
        scan_64_safe(chunk, field_sep, escape_char)
    }
}

/// Safe slice-based 64-byte header-only scanner returning `sep | \r | \n`.
#[inline(always)]
pub(crate) fn scan_64_struct_only_slice(chunk: &[u8], field_sep: u8) -> u64 {
    #[cfg(not(feature = "pure-safe"))]
    {
        assert!(chunk.len() >= 64);
        // SAFETY: asserted `chunk.len() >= 64`.
        unsafe { hw_scan::scan_64_struct_only(chunk.as_ptr(), field_sep) }
    }
    #[cfg(feature = "pure-safe")]
    {
        let m = scan_64_safe(chunk, field_sep, 0);
        m.sep | m.term
    }
}

/// Safe slice-based plain-chunk skipper (uses 128B nibble-LUT SIMD unless `pure-safe` is enabled).
#[inline(always)]
pub(crate) fn skip_plain_chunks_slice(
    input: &[u8],
    base: usize,
    field_sep: u8,
    escape_char: u8,
) -> usize {
    #[cfg(not(feature = "pure-safe"))]
    {
        debug_assert!(base <= input.len());
        // SAFETY: `base <= input.len()` and `input.as_ptr()` is valid for `input.len()` bytes.
        unsafe { hw_scan::skip_plain_chunks(input.as_ptr(), input.len(), base, field_sep, escape_char) }
    }
    #[cfg(feature = "pure-safe")]
    {
        skip_plain_chunks_safe(input, base, field_sep, escape_char)
    }
}

/// Report the active SIMD backend at runtime (for benchmark reports and diagnostics).
pub fn simd_backend_name() -> &'static str {
    #[cfg(feature = "pure-safe")]
    {
        "pure-safe-swar-64B"
    }
    #[cfg(all(target_arch = "aarch64", not(feature = "pure-safe")))]
    {
        "aarch64-neon-64B"
    }
    #[cfg(all(target_arch = "x86_64", not(feature = "pure-safe")))]
    {
        if is_x86_feature_detected!("avx512bw") {
            "x86_64-avx512bw-64B"
        } else if is_x86_feature_detected!("avx2") {
            "x86_64-avx2-64B"
        } else {
            "x86_64-sse2-64B"
        }
    }
    #[cfg(all(
        not(feature = "pure-safe"),
        not(any(target_arch = "aarch64", target_arch = "x86_64"))
    ))]
    {
        "scalar-64B"
    }
}

// ============================================================================
// Zero-dependency SIMD byte search primitives (replaces external `memchr`)
// ============================================================================

/// Find the first occurrence of `needle` in `haystack` using NEON/AVX2/SSE2/SWAR.
#[inline(always)]
pub fn find_byte(needle: u8, haystack: &[u8]) -> Option<usize> {
    let len = haystack.len();
    if len < 16 {
        let mut i = 0;
        while i < len {
            if haystack[i] == needle {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    #[cfg(all(target_arch = "aarch64", not(kani), not(feature = "pure-safe")))]
    {
        unsafe { hw_find::find_byte_neon(needle, haystack) }
    }
    #[cfg(all(target_arch = "x86_64", not(kani), not(feature = "pure-safe")))]
    {
        if is_x86_feature_detected!("avx2") {
            unsafe { hw_find::find_byte_avx2(needle, haystack) }
        } else {
            unsafe { hw_find::find_byte_sse2(needle, haystack) }
        }
    }
    #[cfg(any(
        feature = "pure-safe",
        kani,
        not(any(target_arch = "aarch64", target_arch = "x86_64"))
    ))]
    {
        find_byte_swar(needle, haystack)
    }
}

/// Find the first occurrence of either `n1` or `n2` in `haystack`.
#[inline(always)]
pub fn find_byte2(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    let len = haystack.len();
    if len < 16 {
        let mut i = 0;
        while i < len {
            let b = haystack[i];
            if b == n1 || b == n2 {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    #[cfg(all(target_arch = "aarch64", not(kani), not(feature = "pure-safe")))]
    {
        unsafe { hw_find::find_byte2_neon(n1, n2, haystack) }
    }
    #[cfg(all(target_arch = "x86_64", not(kani), not(feature = "pure-safe")))]
    {
        if is_x86_feature_detected!("avx2") {
            unsafe { hw_find::find_byte2_avx2(n1, n2, haystack) }
        } else {
            unsafe { hw_find::find_byte2_sse2(n1, n2, haystack) }
        }
    }
    #[cfg(any(
        feature = "pure-safe",
        kani,
        not(any(target_arch = "aarch64", target_arch = "x86_64"))
    ))]
    {
        find_byte2_scalar(n1, n2, haystack)
    }
}

/// Find the last occurrence of either `n1` or `n2` in `haystack`.
#[inline(always)]
pub fn rfind_byte2(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    let mut i = haystack.len();
    while i > 0 {
        i -= 1;
        let b = haystack[i];
        if b == n1 || b == n2 {
            return Some(i);
        }
    }
    None
}

/// SIMD-accelerated search for the 3-byte literal `b"MSH"` inside `haystack`.
#[inline]
pub fn find_msh(haystack: &[u8]) -> Option<usize> {
    let len = haystack.len();
    if len < 3 {
        return None;
    }
    #[cfg(kani)]
    {
        let mut i = 0usize;
        while i + 3 <= len {
            if haystack[i] == b'M' && haystack[i + 1] == b'S' && haystack[i + 2] == b'H' {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    #[cfg(not(kani))]
    {
        let mut pos = 0usize;
        let limit = len - 2;
        while let Some(rel) = find_byte(b'M', &haystack[pos..limit]) {
            let idx = pos + rel;
            if haystack[idx + 1] == b'S' && haystack[idx + 2] == b'H' {
                return Some(idx);
            }
            pos = idx + 1;
        }
        None
    }
}

#[cfg(not(feature = "pure-safe"))]
mod hw_find {
    #[cfg(target_arch = "aarch64")]
    use super::hw_scan::{NEON_BIT_MASK, movemask_64_neon};

#[cfg(target_arch = "aarch64")]
#[inline]
pub(super) unsafe fn find_byte_neon(needle: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let vn = vdupq_n_u8(needle);
    let mut i = 0usize;

    unsafe {
        while i + 64 <= len {
            let p = ptr.add(i);
            let m0 = vceqq_u8(vld1q_u8(p), vn);
            let m1 = vceqq_u8(vld1q_u8(p.add(16)), vn);
            let m2 = vceqq_u8(vld1q_u8(p.add(32)), vn);
            let m3 = vceqq_u8(vld1q_u8(p.add(48)), vn);
            let any = vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3));
            if vmaxvq_u32(vreinterpretq_u32_u8(any)) != 0 {
                let bm = vld1q_u8(NEON_BIT_MASK.as_ptr());
                let mask = movemask_64_neon(m0, m1, m2, m3, bm);
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 64;
        }
        while i + 16 <= len {
            let m = vceqq_u8(vld1q_u8(ptr.add(i)), vn);
            if vmaxvq_u32(vreinterpretq_u32_u8(m)) != 0 {
                let bm = vld1q_u8(NEON_BIT_MASK.as_ptr());
                let a = vandq_u8(m, bm);
                let t0 = vpaddq_u8(a, a);
                let t1 = vpaddq_u8(t0, t0);
                let t2 = vpaddq_u8(t1, t1);
                let mask = vgetq_lane_u16(vreinterpretq_u16_u8(t2), 0);
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub(super) unsafe fn find_byte2_neon(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::aarch64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let v1 = vdupq_n_u8(n1);
    let v2 = vdupq_n_u8(n2);
    let mut i = 0usize;

    unsafe {
        while i + 64 <= len {
            let p = ptr.add(i);
            let x0 = vld1q_u8(p);
            let x1 = vld1q_u8(p.add(16));
            let x2 = vld1q_u8(p.add(32));
            let x3 = vld1q_u8(p.add(48));
            let m0 = vorrq_u8(vceqq_u8(x0, v1), vceqq_u8(x0, v2));
            let m1 = vorrq_u8(vceqq_u8(x1, v1), vceqq_u8(x1, v2));
            let m2 = vorrq_u8(vceqq_u8(x2, v1), vceqq_u8(x2, v2));
            let m3 = vorrq_u8(vceqq_u8(x3, v1), vceqq_u8(x3, v2));
            let any = vorrq_u8(vorrq_u8(m0, m1), vorrq_u8(m2, m3));
            if vmaxvq_u32(vreinterpretq_u32_u8(any)) != 0 {
                let bm = vld1q_u8(NEON_BIT_MASK.as_ptr());
                let mask = movemask_64_neon(m0, m1, m2, m3, bm);
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 64;
        }
        while i + 16 <= len {
            let x = vld1q_u8(ptr.add(i));
            let m = vorrq_u8(vceqq_u8(x, v1), vceqq_u8(x, v2));
            if vmaxvq_u32(vreinterpretq_u32_u8(m)) != 0 {
                let bm = vld1q_u8(NEON_BIT_MASK.as_ptr());
                let a = vandq_u8(m, bm);
                let t0 = vpaddq_u8(a, a);
                let t1 = vpaddq_u8(t0, t0);
                let t2 = vpaddq_u8(t1, t1);
                let mask = vgetq_lane_u16(vreinterpretq_u16_u8(t2), 0);
                return Some(i + mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        let b = haystack[i];
        if b == n1 || b == n2 {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn find_byte_avx2(needle: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let vn = _mm256_set1_epi8(needle as i8);
    let mut i = 0usize;
    unsafe {
        while i + 32 <= len {
            let m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(
                _mm256_loadu_si256(ptr.add(i) as *const __m256i),
                vn,
            )) as u32;
            if m != 0 {
                return Some(i + m.trailing_zeros() as usize);
            }
            i += 32;
        }
    }
    find_byte_sse2(needle, &haystack[i..]).map(|r| i + r)
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn find_byte_sse2(needle: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let vn = _mm_set1_epi8(needle as i8);
    let mut i = 0usize;
    unsafe {
        while i + 16 <= len {
            let m = _mm_movemask_epi8(_mm_cmpeq_epi8(
                _mm_loadu_si128(ptr.add(i) as *const __m128i),
                vn,
            )) as u32;
            if m != 0 {
                return Some(i + m.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub(super) unsafe fn find_byte2_avx2(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let v1 = _mm256_set1_epi8(n1 as i8);
    let v2 = _mm256_set1_epi8(n2 as i8);
    let mut i = 0usize;
    unsafe {
        while i + 32 <= len {
            let x = _mm256_loadu_si256(ptr.add(i) as *const __m256i);
            let eq = _mm256_or_si256(_mm256_cmpeq_epi8(x, v1), _mm256_cmpeq_epi8(x, v2));
            let m = _mm256_movemask_epi8(eq) as u32;
            if m != 0 {
                return Some(i + m.trailing_zeros() as usize);
            }
            i += 32;
        }
    }
    find_byte2_sse2(n1, n2, &haystack[i..]).map(|r| i + r)
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn find_byte2_sse2(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    use std::arch::x86_64::*;
    let ptr = haystack.as_ptr();
    let len = haystack.len();
    let v1 = _mm_set1_epi8(n1 as i8);
    let v2 = _mm_set1_epi8(n2 as i8);
    let mut i = 0usize;
    unsafe {
        while i + 16 <= len {
            let x = _mm_loadu_si128(ptr.add(i) as *const __m128i);
            let eq = _mm_or_si128(_mm_cmpeq_epi8(x, v1), _mm_cmpeq_epi8(x, v2));
            let m = _mm_movemask_epi8(eq) as u32;
            if m != 0 {
                return Some(i + m.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        let b = haystack[i];
        if b == n1 || b == n2 {
            return Some(i);
        }
        i += 1;
    }
    None
}

} // mod hw_find

#[cfg(any(
    feature = "pure-safe",
    kani,
    not(any(target_arch = "aarch64", target_arch = "x86_64"))
))]
#[inline]
fn find_byte_swar(needle: u8, haystack: &[u8]) -> Option<usize> {
    let splat = u64::from_le_bytes([needle; 8]);
    let mut i = 0usize;
    while i + 8 <= haystack.len() {
        let word = u64::from_le_bytes(haystack[i..i + 8].try_into().unwrap());
        let eq = swar_eq(word, splat);
        if eq != 0 {
            return Some(i + (eq.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < haystack.len() {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(any(
    feature = "pure-safe",
    kani,
    not(any(target_arch = "aarch64", target_arch = "x86_64"))
))]
#[inline]
fn find_byte2_scalar(n1: u8, n2: u8, haystack: &[u8]) -> Option<usize> {
    let s1 = u64::from_le_bytes([n1; 8]);
    let s2 = u64::from_le_bytes([n2; 8]);
    let mut i = 0usize;
    while i + 8 <= haystack.len() {
        let word = u64::from_le_bytes(haystack[i..i + 8].try_into().unwrap());
        let eq = swar_eq(word, s1) | swar_eq(word, s2);
        if eq != 0 {
            return Some(i + (eq.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }
    while i < haystack.len() {
        let b = haystack[i];
        if b == n1 || b == n2 {
            return Some(i);
        }
        i += 1;
    }
    None
}
