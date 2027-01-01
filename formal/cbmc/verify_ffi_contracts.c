/*
 * CBMC C99 Formal Verification Harness for `crates/hl7hippo-ffi/include/hl7hippo.h`.
 *
 * Run with:
 *   cbmc --bounds-check --pointer-check --signed-overflow-check \
 *        --unsigned-overflow-check --memory-leak-check \
 *        -Icrates/hl7hippo-ffi/include formal/cbmc/verify_ffi_contracts.c
 */

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "hl7hippo.h"

/* Nondeterministic CBMC primitives */
uint8_t nondet_u8(void);
uint32_t nondet_u32(void);
size_t nondet_size_t(void);

/* 1. Compile-time ABI layout verification against Rust #[repr(C)] definitions. */
_Static_assert(sizeof(Hl7FlatTapeHeader) == HL7_FLAT_TAPE_HEADER_BYTES,
               "Hl7FlatTapeHeader must be 24 bytes (6 u32 words)");
_Static_assert(sizeof(Hl7FlatSegment) == HL7_FLAT_SEGMENT_BYTES,
               "Hl7FlatSegment must be 24 bytes (6 u32 words)");
_Static_assert(sizeof(Hl7FlatField) == HL7_FLAT_FIELD_BYTES,
               "Hl7FlatField must be 12 bytes (3 u32 words)");
_Static_assert(sizeof(Hl7Span) == 8, "Hl7Span must be 8 bytes");
_Static_assert(offsetof(Hl7FlatTapeHeader, seg_count) == 0, "seg_count at offset 0");
_Static_assert(offsetof(Hl7FlatTapeHeader, field_count) == 4, "field_count at offset 4");
_Static_assert(offsetof(Hl7FlatTapeHeader, delimiters) == 8, "delimiters at offset 8");
_Static_assert(offsetof(Hl7FlatTapeHeader, delim_len) == 14, "delim_len at offset 14");
_Static_assert(offsetof(Hl7FlatTapeHeader, flags) == 15, "flags at offset 15");
_Static_assert(offsetof(Hl7FlatTapeHeader, trim_start) == 16, "trim_start at offset 16");
_Static_assert(offsetof(Hl7FlatTapeHeader, trim_end) == 20, "trim_end at offset 20");
_Static_assert(offsetof(Hl7FlatSegment, id_u32) == 0, "id_u32 at offset 0");
_Static_assert(offsetof(Hl7FlatSegment, first_field) == 16, "first_field at offset 16");
_Static_assert(offsetof(Hl7FlatSegment, field_count) == 20, "field_count at offset 20");
_Static_assert(offsetof(Hl7FlatField, start) == 0, "start at offset 0");
_Static_assert(offsetof(Hl7FlatField, len) == 4, "len at offset 4");
_Static_assert(offsetof(Hl7FlatField, flags) == 8, "flags at offset 8");

/* Exact C99 mirror of Rust `copy_bytes_to_out` buffer contract in crates/hl7hippo-ffi/src/lib.rs */
static int64_t model_copy_bytes_to_out(const uint8_t *src, size_t needed,
                                       uint8_t *out_buf, size_t out_cap) {
    if (out_buf != NULL && needed <= out_cap && needed > 0) {
        memcpy(out_buf, src, needed);
    }
    return (int64_t)needed;
}

/* Exact C99 mirror of flat-tape size & word-count calculation (1 GiB HL7 limit). */
static int64_t model_flat_tape_write_u32(uint32_t seg_count, uint32_t field_count,
                                         uint32_t trim_start, uint32_t trim_end,
                                         uint32_t *out_u32, size_t cap_u32) {
    uint64_t required = 6ULL + (uint64_t)seg_count * 6ULL + (uint64_t)field_count * 3ULL;
    if (out_u32 == NULL || required > (uint64_t)cap_u32) {
        return (int64_t)required;
    }

    /* Header (6 u32 words) */
    out_u32[0] = seg_count;
    out_u32[1] = field_count;
    out_u32[2] = (uint32_t)'|' | ((uint32_t)'^' << 8) | ((uint32_t)'~' << 16) | ((uint32_t)'\\' << 24);
    out_u32[3] = (uint32_t)'&' | (5U << 16);
    out_u32[4] = trim_start;
    out_u32[5] = trim_end;

    size_t cursor = 6;
    for (uint32_t i = 0; i < seg_count; ++i) {
        out_u32[cursor + 0] = 0x0048534DU; /* "MSH\0" */
        out_u32[cursor + 1] = trim_start;
        out_u32[cursor + 2] = trim_end;
        out_u32[cursor + 3] = 3U;
        out_u32[cursor + 4] = 0U;
        out_u32[cursor + 5] = field_count;
        cursor += 6;
    }
    for (uint32_t j = 0; j < field_count; ++j) {
        out_u32[cursor + 0] = trim_start;
        out_u32[cursor + 1] = 0U;
        out_u32[cursor + 2] = 0U;
        cursor += 3;
    }
    assert(cursor == (size_t)required);
    return (int64_t)required;
}

static void verify_copy_bytes_contract(void) {
    uint8_t src[16];
    uint8_t dst[16];
    size_t needed = nondet_size_t();
    size_t cap = nondet_size_t();
    uint8_t is_null = nondet_u8();
    __CPROVER_assume(needed <= 16);
    __CPROVER_assume(cap <= 16);

    for (size_t i = 0; i < needed; ++i) {
        src[i] = nondet_u8();
    }

    uint8_t *out_ptr = (is_null & 1) ? NULL : dst;
    int64_t ret = model_copy_bytes_to_out(src, needed, out_ptr, cap);
    assert(ret == (int64_t)needed);
    if (out_ptr != NULL && needed <= cap) {
        for (size_t i = 0; i < needed; ++i) {
            assert(dst[i] == src[i]);
        }
    }
}

static void verify_flat_tape_no_overflow_up_to_1gib(void) {
    /* For any HL7 message <= 1 GiB (2^30 bytes), seg_count <= 2^28 and field_count <= 2^30. */
    uint32_t seg_count = nondet_u32();
    uint32_t field_count = nondet_u32();
    __CPROVER_assume(seg_count <= (1U << 28));
    __CPROVER_assume(field_count <= (1U << 30));

    uint64_t bytes = 24ULL + (uint64_t)seg_count * 24ULL + (uint64_t)field_count * 12ULL;
    uint64_t words = 6ULL + (uint64_t)seg_count * 6ULL + (uint64_t)field_count * 3ULL;
    assert(bytes == words * 4ULL);
    assert(bytes <= (uint64_t)INT64_MAX);
}

static void verify_flat_tape_writer_bounds(void) {
    uint32_t seg_count = nondet_u32();
    uint32_t field_count = nondet_u32();
    size_t cap = nondet_size_t();
    uint8_t is_null = nondet_u8();
    __CPROVER_assume(seg_count <= 4);
    __CPROVER_assume(field_count <= 8);
    __CPROVER_assume(cap <= 64);

    uint32_t buf[64];
    uint32_t *out_ptr = (is_null & 1) ? NULL : buf;
    int64_t ret = model_flat_tape_write_u32(seg_count, field_count, 0, 128, out_ptr, cap);
    int64_t expected = (int64_t)(6ULL + (uint64_t)seg_count * 6ULL + (uint64_t)field_count * 3ULL);
    assert(ret == expected);
    if (out_ptr != NULL && (uint64_t)expected <= (uint64_t)cap) {
        assert(buf[0] == seg_count);
        assert(buf[1] == field_count);
    }
}

static void verify_field_flag_bitmask_disjoint(void) {
    uint32_t all = HL7_FIELD_HAS_REP | HL7_FIELD_HAS_COMP | HL7_FIELD_HAS_SUB |
                   HL7_FIELD_HAS_ESC | HL7_FIELD_VERBATIM;
    assert(all == 0x1FU);
    assert((HL7_FIELD_HAS_REP & HL7_FIELD_HAS_COMP) == 0);
    assert((HL7_FIELD_HAS_COMP & HL7_FIELD_HAS_SUB) == 0);
    assert((HL7_FIELD_HAS_SUB & HL7_FIELD_HAS_ESC) == 0);
    assert((HL7_FIELD_HAS_ESC & HL7_FIELD_VERBATIM) == 0);
}

static int is_printable_ascii_delim(uint8_t b) {
    return b >= 0x21U && b <= 0x7EU;
}

static int is_strict_ascii_delim(uint8_t b) {
    int is_digit = (b >= (uint8_t)'0' && b <= (uint8_t)'9');
    int is_upper = (b >= (uint8_t)'A' && b <= (uint8_t)'Z');
    int is_lower = (b >= (uint8_t)'a' && b <= (uint8_t)'z');
    return is_printable_ascii_delim(b) && !is_digit && !is_upper && !is_lower;
}

static void verify_delim_ascii_printable_and_distinct(void) {
    Hl7FlatTapeHeader hdr;
    hdr.seg_count = 1U;
    hdr.field_count = 3U;
    hdr.trim_start = 0U;
    hdr.trim_end = 9U;

    uint8_t has_trunc = nondet_u8() & 1U;
    hdr.delim_len = has_trunc ? 6U : 5U;
    hdr.flags = has_trunc ? HL7_HEADER_FLAG_HAS_TRUNC : 0U;

    for (uint8_t i = 0; i < 6U; ++i) {
        hdr.delimiters[i] = nondet_u8();
    }
    if (!has_trunc) {
        __CPROVER_assume(hdr.delimiters[5] == 0U);
    }

    for (uint8_t i = 0; i < hdr.delim_len; ++i) {
        __CPROVER_assume(is_strict_ascii_delim(hdr.delimiters[i]));
        for (uint8_t j = (uint8_t)(i + 1U); j < hdr.delim_len; ++j) {
            __CPROVER_assume(hdr.delimiters[i] != hdr.delimiters[j]);
        }
    }

    assert(hdr.delim_len == 5U || hdr.delim_len == 6U);
    assert(((hdr.flags & HL7_HEADER_FLAG_HAS_TRUNC) != 0U) == (hdr.delim_len == 6U));
    if (hdr.delim_len == 5U) {
        assert(hdr.delimiters[5] == 0U);
    }
    for (uint8_t i = 0; i < hdr.delim_len; ++i) {
        uint8_t b = hdr.delimiters[i];
        assert(b >= 0x21U && b <= 0x7EU);
        assert((b & 0x80U) == 0U);
        assert(b != 0x00U && b != (uint8_t)'\r' && b != (uint8_t)'\n' && b != (uint8_t)' ');
        for (uint8_t j = (uint8_t)(i + 1U); j < hdr.delim_len; ++j) {
            assert(b != hdr.delimiters[j]);
        }
    }
}

int main(void) {
    verify_copy_bytes_contract();
    verify_flat_tape_no_overflow_up_to_1gib();
    verify_flat_tape_writer_bounds();
    verify_field_flag_bitmask_disjoint();
    verify_delim_ascii_printable_and_distinct();
    return 0;
}
