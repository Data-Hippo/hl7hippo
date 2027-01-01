/*
 * hl7hippo.h - C99 FFI for hl7hippo-core (SIMD-accelerated HL7 v2.x engine)
 *
 * Designed for zero-copy, single-crossing integration with C/C++, Go (CGo),
 * Node.js (koffi / N-API), and Java (direct JNI symbols in the same library).
 *
 * License: Apache-2.0
 */

#ifndef HL7HIPPO_H
#define HL7HIPPO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Error Codes (int32_t / int64_t return values < 0)
 * ============================================================================ */

#define HL7_OK                       0
#define HL7_ERR_NULL_PTR            -1
#define HL7_ERR_EMPTY_INPUT         -2
#define HL7_ERR_TOO_SHORT           -3
#define HL7_ERR_MISSING_MSH         -4
#define HL7_ERR_INVALID_DELIMITERS  -5
#define HL7_ERR_INVALID_SEGMENT_ID  -6
#define HL7_ERR_INVALID_UTF8        -7
#define HL7_ERR_MESSAGE_TOO_LARGE   -8
#define HL7_ERR_INVALID_PATH        -9
#define HL7_ERR_NOT_FOUND          -10
#define HL7_ERR_OUT_OF_RANGE       -11

/* ============================================================================
 * Parse Modes
 * ============================================================================ */

#define HL7_MODE_LENIENT 0
#define HL7_MODE_STRICT  1

/* ============================================================================
 * Per-Field Bitflags (returned in Hl7FlatField.flags and out_flags)
 *
 * When `flags == 0`, the field is a plain scalar with NO repetitions, NO
 * components, NO subcomponents, and NO escapes — callers can skip all
 * splitting and unescaping and slice `input[start .. start + len]` directly!
 * ============================================================================ */

/** Bit 0: field contains at least one repetition separator (e.g. `~`). */
#define HL7_FIELD_HAS_REP    (1u << 0)  /* 0x01 */
/** Bit 1: field contains at least one component separator (e.g. `^`). */
#define HL7_FIELD_HAS_COMP   (1u << 1)  /* 0x02 */
/** Bit 2: field contains at least one subcomponent separator (e.g. `&`). */
#define HL7_FIELD_HAS_SUB    (1u << 2)  /* 0x04 */
/** Bit 3: field contains at least one escape character (e.g. `\`). */
#define HL7_FIELD_HAS_ESC    (1u << 3)  /* 0x08 */
/** Bit 4: field must be read verbatim without splitting/unescaping (MSH-1, MSH-2, etc.). */
#define HL7_FIELD_VERBATIM   (1u << 4)  /* 0x10 */

/** Header flag bit 0: HL7 v2.7+ truncation character is present in delimiters[5]. */
#define HL7_HEADER_FLAG_HAS_TRUNC (1u << 0)

/* ============================================================================
 * Opaque Handles
 * ============================================================================ */

/** Reusable, arena-backed SIMD HL7 v2 parser (not thread-safe; one per thread). */
typedef struct Hl7Parser Hl7Parser;

/** Parsed HL7 v2 message handle (either borrowed from Hl7Parser or owned). */
typedef struct Hl7Message Hl7Message;

/** Pre-compiled HL7 field path (thread-safe, immutable once created). */
typedef struct Hl7FieldPath Hl7FieldPath;

/* ============================================================================
 * Plain-Old-Data Structs (4-byte aligned, native little-endian)
 * ============================================================================ */

/** Byte span into the caller's input buffer: input[start .. start + len]. */
typedef struct Hl7Span {
    uint32_t start;
    uint32_t len;
} Hl7Span;

/**
 * Result of `hl7_parse_header_fast` (sub-100ns zero-allocation MSH router).
 * Every `Hl7Span.start` is a byte offset into the caller's `input_ptr` buffer.
 */
typedef struct Hl7Header {
    /** [field, component, repetition, escape, subcomponent, truncation(0 if none)] */
    uint8_t delimiters[6];
    /** 5 for standard 4-char MSH-2 (`|^~\&`), 6 for v2.7+ 5-char MSH-2 (`|^~\&#`). */
    uint8_t delim_len;
    /** Bit 0 = HL7_HEADER_FLAG_HAS_TRUNC. */
    uint8_t flags;
    Hl7Span sending_app;        /* MSH-3 */
    Hl7Span sending_facility;   /* MSH-4 */
    Hl7Span receiving_app;      /* MSH-5 */
    Hl7Span receiving_facility; /* MSH-6 */
    Hl7Span timestamp;          /* MSH-7 */
    Hl7Span security;           /* MSH-8 */
    Hl7Span message_type;       /* MSH-9.1 */
    Hl7Span trigger_event;      /* MSH-9.2 */
    Hl7Span message_structure;  /* MSH-9.3 */
    Hl7Span control_id;         /* MSH-10 */
    Hl7Span processing_id;      /* MSH-11 */
    Hl7Span version;            /* MSH-12.1 */
} Hl7Header;

/**
 * Flat Binary Tape Layout (returned in ONE FFI call by `hl7_parse_to_flat_tape`,
 * `hl7_parse_to_flat_tape_u32`, `hl7_parser_parse_to_flat_tape`, `hl7_message_export_flat`,
 * and JNI `Hl7HippoNative.parseFlatTape`):
 *
 *   Byte Offset 0                   (u32[0..6])          : Hl7FlatTapeHeader (24 bytes = 6 u32s)
 *   Byte Offset 24                  (u32[6 + i*6 ..])    : Hl7FlatSegment[seg_count] (24 bytes = 6 u32s each)
 *   Byte Offset 24 + seg_count * 24 (u32[6 + seg*6 + j*3]): Hl7FlatField[field_count] (12 bytes = 3 u32s each)
 *
 *   Total bytes     = 24 + seg_count * 24 + field_count * 12
 *   Total u32 words =  6 + seg_count *  6 + field_count *  3
 *
 * All `start` and `end` offsets in Hl7FlatSegment and Hl7FlatField are byte offsets
 * relative to the caller's original `input_ptr` buffer, so callers can slice
 * `input[start .. start + len]` directly even when MLLP framing or UTF-8 BOM was trimmed.
 */
#define HL7_FLAT_TAPE_HEADER_BYTES 24u
#define HL7_FLAT_TAPE_HEADER_WORDS  6u
#define HL7_FLAT_SEGMENT_BYTES     24u
#define HL7_FLAT_SEGMENT_WORDS      6u
#define HL7_FLAT_FIELD_BYTES       12u
#define HL7_FLAT_FIELD_WORDS        3u

typedef struct Hl7FlatTapeHeader {
    uint32_t seg_count;
    uint32_t field_count;
    uint8_t  delimiters[6]; /* [field, comp, rep, esc, subcomp, trunc(0 if none)] */
    uint8_t  delim_len;     /* 5 or 6 */
    uint8_t  flags;         /* bit 0 = HL7_HEADER_FLAG_HAS_TRUNC */
    uint32_t trim_start;    /* start byte offset in original input buffer */
    uint32_t trim_end;      /* end byte offset in original input buffer */
} Hl7FlatTapeHeader;

typedef struct Hl7FlatSegment {
    uint32_t id_u32;        /* first 3 ASCII bytes of segment ID packed LE [b0, b1, b2, 0] */
    uint32_t start;         /* segment start byte offset in caller's input buffer (== id_offset) */
    uint32_t end;           /* segment end byte offset (exclusive) in caller's input buffer */
    uint32_t id_len;        /* byte length of segment ID (normally 3) */
    uint32_t first_field;   /* index of field 0 (segment ID) in Hl7FlatField[] */
    uint32_t field_count;   /* number of fields in this segment (including field 0) */
} Hl7FlatSegment;

typedef struct Hl7FlatField {
    uint32_t start;         /* field start byte offset in caller's input buffer */
    uint32_t len;           /* field byte length */
    uint32_t flags;         /* bitmask of HL7_FIELD_HAS_REP|HAS_COMP|HAS_SUB|HAS_ESC|VERBATIM */
} Hl7FlatField;

/* ============================================================================
 * Parser Lifecycle
 * ============================================================================ */

/** Create a reusable parser in Lenient mode (default). Free with `hl7_parser_free`. */
Hl7Parser* hl7_parser_new(void);

/** Create a reusable parser in Strict mode. Free with `hl7_parser_free`. */
Hl7Parser* hl7_parser_new_strict(void);

/** Set parse mode (`HL7_MODE_LENIENT` or `HL7_MODE_STRICT`). Returns `HL7_OK` or error. */
int32_t hl7_parser_set_mode(Hl7Parser* parser, int32_t mode);

/** Return the error code (`HL7_OK` or `HL7_ERR_*`) from the last parse call on `parser`. */
int32_t hl7_parser_last_error(const Hl7Parser* parser);

/** Free a parser allocated by `hl7_parser_new` / `hl7_parser_new_strict`. Safe on NULL. */
void hl7_parser_free(Hl7Parser* parser);

/* ============================================================================
 * Message Parsing
 * ============================================================================ */

/**
 * Parse `input_ptr[0..input_len]` reusing `parser`'s internal tape arena with ZERO
 * heap allocations in steady state.
 *
 * Lifetime:
 * - The returned handle borrows both `parser`'s tape AND `input_ptr[0..input_len]`.
 * - It remains valid until the next `hl7_parse` / `hl7_parser_parse_to_flat_tape` call
 *   on `parser`, `hl7_parser_free(parser)`, or freeing/mutating `input_ptr`.
 * - Calling `hl7_message_free(msg)` on a borrowed handle is a safe no-op.
 * - Returns NULL on error (inspect `hl7_parser_last_error(parser)`).
 */
Hl7Message* hl7_parse(Hl7Parser* parser, const uint8_t* input_ptr, size_t input_len);

/**
 * Parse `input_ptr[0..input_len]` into a self-contained owned `Hl7Message*` (Lenient mode).
 * Safe to outlive `input_ptr` and any parser. Must be freed with `hl7_message_free`.
 * Returns NULL on error.
 */
Hl7Message* hl7_parse_owned(const uint8_t* input_ptr, size_t input_len);

/**
 * Parse `input_ptr[0..input_len]` into an owned `Hl7Message*` using `parser`'s mode and arena.
 * Must be freed with `hl7_message_free`. Returns NULL on error (check `hl7_parser_last_error`).
 */
Hl7Message* hl7_parser_parse_owned(Hl7Parser* parser, const uint8_t* input_ptr, size_t input_len);

/** Free an owned `Hl7Message*`. Safe no-op on NULL or borrowed handles from `hl7_parse`. */
void hl7_message_free(Hl7Message* msg);

/* ============================================================================
 * Single-Call Flat Binary Tape Dump (Recommended for Go / Node.js / Java)
 * ============================================================================ */

/**
 * Parse `input_ptr[0..input_len]` and serialize the entire structural tape (including
 * per-field `HAS_REP|HAS_COMP|HAS_SUB|HAS_ESC|VERBATIM` bitflags) into `out_buf`
 * in a SINGLE FFI call using a thread-local reusable SIMD parser (zero Rust heap allocs
 * in steady state, Lenient mode).
 *
 * Return value (`int64_t`):
 * - `< 0`        : `HL7_ERR_*` parse/argument error.
 * - `<= out_cap` : success; exact number of BYTES written to `out_buf`.
 * - `> out_cap`  : `out_buf` too small (nothing written); exact required BYTE capacity.
 *                  Pass `out_buf = NULL, out_cap = 0` to query required size.
 */
int64_t hl7_parse_to_flat_tape(
    const uint8_t* input_ptr,
    size_t input_len,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * Same as `hl7_parse_to_flat_tape`, operating in `uint32_t` word units (ideal for
 * Go `[]uint32` and Node.js `Uint32Array`).
 *
 * Return value (`int64_t`):
 * - `< 0`            : `HL7_ERR_*` parse/argument error.
 * - `<= out_u32_cap` : success; exact number of `uint32_t` WORDS written.
 * - `> out_u32_cap`  : buffer too small (nothing written); exact required `uint32_t` word count.
 */
int64_t hl7_parse_to_flat_tape_u32(
    const uint8_t* input_ptr,
    size_t input_len,
    uint32_t* out_u32_buf,
    size_t out_u32_cap
);

/**
 * Same as `hl7_parse_to_flat_tape`, but uses caller's explicit `Hl7Parser*`
 * (respects `HL7_MODE_STRICT` / `HL7_MODE_LENIENT` and updates `hl7_parser_last_error`).
 */
int64_t hl7_parser_parse_to_flat_tape(
    Hl7Parser* parser,
    const uint8_t* input_ptr,
    size_t input_len,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * Export an already-parsed `Hl7Message*` into the flat binary tape layout.
 * Same return value convention (in bytes) as `hl7_parse_to_flat_tape`.
 */
int64_t hl7_message_export_flat(
    const Hl7Message* msg,
    uint8_t* out_buf,
    size_t out_cap
);

/* ============================================================================
 * Zero-Copy Tape & Message Inspection
 * ============================================================================ */

/** Return total number of segments in `msg` (0 if `msg` is NULL). */
size_t hl7_message_segment_count(const Hl7Message* msg);

/** Return total number of field slots across all segments (including field 0). */
size_t hl7_message_field_count_total(const Hl7Message* msg);

/**
 * Copy the message delimiters `[field, comp, rep, esc, subcomp, trunc]` into `out_delims_6`.
 * Returns 5 (standard) or 6 (v2.7+ with truncation char), or negative error.
 */
int32_t hl7_message_delimiters(const Hl7Message* msg, uint8_t out_delims_6[6]);

/**
 * Write the null-terminated segment ID (up to 3 bytes + '\0') for segment `seg_idx`
 * into `out_buf_4`. Returns the byte length (typically 3) or negative error.
 */
int32_t hl7_message_segment_id(const Hl7Message* msg, size_t seg_idx, char out_buf_4[4]);

/**
 * Return the byte span (`*out_start`, `*out_len`) of segment `seg_idx` in the caller's
 * input buffer. Returns `HL7_OK` or negative error.
 */
int32_t hl7_message_segment_span(
    const Hl7Message* msg,
    size_t seg_idx,
    uint32_t* out_start,
    uint32_t* out_len
);

/**
 * Return the number of field slots in segment `seg_idx` (including field 0 = segment ID),
 * or negative error (`HL7_ERR_OUT_OF_RANGE`, `HL7_ERR_NULL_PTR`).
 */
int32_t hl7_message_segment_field_count(const Hl7Message* msg, size_t seg_idx);

/**
 * Find the `occurrence`-th (0-based) segment matching `seg_id_ptr[0..seg_id_len]`
 * (e.g. "PID", "OBX") using O(1) packed-u32 comparison.
 * Returns the 0-based segment index (`>= 0`) or `HL7_ERR_NOT_FOUND`.
 */
int32_t hl7_message_find_segment(
    const Hl7Message* msg,
    const char* seg_id_ptr,
    size_t seg_id_len,
    size_t occurrence
);

/**
 * Retrieve the byte span and per-field bitflags of field `field_idx` (0 = segment ID,
 * 1 = first field) in segment `seg_idx`. `*out_start` is a byte offset into the caller's
 * input buffer so Go/Node/Java can slice directly without copying.
 *
 * `*out_flags` receives the bitmask of `HL7_FIELD_HAS_REP | HAS_COMP | HAS_SUB | HAS_ESC | VERBATIM`.
 * Any `out_*` pointer may be NULL if that output is not needed.
 * Returns `HL7_OK` or negative error.
 */
int32_t hl7_message_field_span(
    const Hl7Message* msg,
    size_t seg_idx,
    size_t field_idx,
    uint32_t* out_start,
    uint32_t* out_len,
    uint32_t* out_flags
);

/**
 * Retrieve a direct zero-copy pointer (`*out_ptr`) and byte length (`*out_len`) to field
 * `field_idx` in segment `seg_idx`. Valid for the lifetime of `msg`.
 * Returns `HL7_OK` or negative error.
 */
int32_t hl7_message_field_ptr(
    const Hl7Message* msg,
    size_t seg_idx,
    size_t field_idx,
    const uint8_t** out_ptr,
    size_t* out_len,
    uint32_t* out_flags
);

/**
 * Retrieve a direct pointer to `msg`'s trimmed raw bytes and length.
 * Returns `HL7_OK` or negative error.
 */
int32_t hl7_message_raw_bytes(
    const Hl7Message* msg,
    const uint8_t** out_ptr,
    size_t* out_len
);

/* ============================================================================
 * Path Queries (Unescaped UTF-8 Output)
 * ============================================================================ */

/**
 * Evaluate an HL7 field path (e.g. `"PID.5.1"`, `"PID-3(1)-1"`, `"OBX[0].5"`) on `msg`
 * and write the unescaped UTF-8 bytes into `out_buf` (NOT null-terminated).
 *
 * Return value (`int64_t`):
 * - `< 0`        : `HL7_ERR_NOT_FOUND`, `HL7_ERR_INVALID_PATH`, or `HL7_ERR_NULL_PTR`.
 * - `<= out_cap` : success; exact byte length written to `out_buf`.
 * - `> out_cap`  : `out_buf` too small (nothing written); exact required byte length.
 */
int64_t hl7_message_get_path(
    const Hl7Message* msg,
    const char* path_ptr,
    size_t path_len,
    uint8_t* out_buf,
    size_t out_cap
);

/** Pre-compile an HL7 field path for zero-parse-overhead repeated queries. Returns NULL on error. */
Hl7FieldPath* hl7_path_compile(const char* path_ptr, size_t path_len);

/** Free a pre-compiled `Hl7FieldPath*`. Safe on NULL. */
void hl7_path_free(Hl7FieldPath* path);

/** Evaluate a pre-compiled `Hl7FieldPath*` on `msg`. Same return convention as `hl7_message_get_path`. */
int64_t hl7_message_get_compiled_path(
    const Hl7Message* msg,
    const Hl7FieldPath* path,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * One-shot parse + path query on raw HL7 bytes using a thread-local reusable parser.
 * Same return convention as `hl7_message_get_path`.
 */
int64_t hl7_get_path_bytes(
    const uint8_t* input_ptr,
    size_t input_len,
    const char* path_ptr,
    size_t path_len,
    uint8_t* out_buf,
    size_t out_cap
);

/* ============================================================================
 * Fast Canonical JSON Serialization
 * ============================================================================ */

/**
 * Serialize `msg` to fast canonical HL7 JSON (`{"delimiters":...,"segments":[...]}`)
 * into `out_buf` (UTF-8, NOT null-terminated).
 *
 * Return value (`int64_t`):
 * - `< 0`        : error code.
 * - `<= out_cap` : success; exact JSON byte length written.
 * - `> out_cap`  : `out_buf` too small (nothing written); exact required byte length.
 */
int64_t hl7_message_to_json(
    const Hl7Message* msg,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * One-shot SIMD parse + canonical JSON serialization using thread-local reusable buffers.
 * Same return convention as `hl7_message_to_json`.
 */
int64_t hl7_parse_to_json(
    const uint8_t* input_ptr,
    size_t input_len,
    uint8_t* out_buf,
    size_t out_cap
);

/* ============================================================================
 * HIPAA 45 CFR § 164.514(b)(2) Safe Harbor De-Identification
 * ============================================================================ */

/**
 * De-identify `msg` according to HIPAA 45 CFR § 164.514(b)(2) Safe Harbor rules,
 * writing the de-identified ER7 bytes into `out_buf` (NOT null-terminated).
 *
 * - `reference_year`: reference year for age > 89 suppression (pass 0 for default 2026).
 * - `replacement_ptr` / `replacement_len`: replacement bytes for redacted fields
 *   (pass `replacement_ptr = NULL, replacement_len = 0` for default `"[REDACTED]"`).
 *
 * Return value (`int64_t`) — exact same buffer-sizing contract as `hl7_message_to_json`:
 * - `< 0`        : `HL7_ERR_*` error code.
 * - `<= out_cap` : success; exact de-identified byte length written to `out_buf`.
 * - `> out_cap`  : `out_buf` too small (nothing written); exact required byte length.
 */
int64_t hl7_message_redact_safe_harbor(
    const Hl7Message* msg,
    uint16_t reference_year,
    const uint8_t* replacement_ptr,
    size_t replacement_len,
    uint8_t* out_buf,
    size_t out_cap
);

/* ============================================================================
 * Sub-100ns Header-Only Routing
 * ============================================================================ */

/**
 * Parse only the MSH segment (MSH-1..MSH-12) in <100ns with zero heap allocations.
 * Populates `out_header` with byte spans relative to `input_ptr`.
 * Returns `HL7_OK` or negative `HL7_ERR_*`.
 */
int32_t hl7_parse_header_fast(
    const uint8_t* input_ptr,
    size_t input_len,
    Hl7Header* out_header
);

/* ============================================================================
 * HL7 v2 Escape / Unescape Helpers
 * ============================================================================ */

/**
 * Unescape HL7 v2 escape sequences (`\F\`, `\S\`, `\T\`, `\R\`, `\E\`, `\.br\`, `\Xhh\`, etc.).
 * `delims` is `[field, comp, rep, esc, subcomp, trunc]`; pass `delims = NULL` or `delim_len = 0`
 * for standard `|^~\&` delimiters.
 * Same return convention as `hl7_message_get_path`.
 */
int64_t hl7_unescape(
    const uint8_t* input_ptr,
    size_t input_len,
    const uint8_t* delims,
    size_t delim_len,
    uint8_t* out_buf,
    size_t out_cap
);

/**
 * Escape raw text into HL7 v2 escaped text using `delims` (NULL/0 for standard `|^~\&`).
 * Same return convention as `hl7_message_get_path`.
 */
int64_t hl7_escape(
    const uint8_t* input_ptr,
    size_t input_len,
    const uint8_t* delims,
    size_t delim_len,
    uint8_t* out_buf,
    size_t out_cap
);

/* ============================================================================
 * Diagnostics & Version Info
 * ============================================================================ */

/** Return a static null-terminated string naming the active SIMD backend (e.g. "aarch64-neon"). */
const char* hl7_simd_backend(void);

/** Return a static null-terminated library version string (e.g. "0.1.0"). */
const char* hl7_version(void);

/** Return a static null-terminated description for an `HL7_ERR_*` code. */
const char* hl7_error_message(int32_t code);

#ifdef __cplusplus
}
#endif

#endif /* HL7HIPPO_H */
