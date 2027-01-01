//! Zero-dependency direct JNI symbols (`extern "system"`) for `ca.uhn.hl7v2.parser.Hl7HippoNative`.
//!
//! Matches the standard JNI 1.6+ `JNINativeInterface_` ABI from OpenJDK `<jni.h>` so Java HAPI
//! can load `libhl7hippo_ffi.dylib` / `.so` / `.dll` via `System.load(...)` with zero extra JARs.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{c_char, c_void};
use std::ptr;

use hl7hippo_core::tape::index_into_tape;
use hl7hippo_core::{Delimiters, FieldPath, ParseMode, escape, parse_header, simd_backend_name};

use crate::{
    HL7_ERR_EMPTY_INPUT, HL7_ERR_NULL_PTR, Hl7Message, TLS_JSON_BUF, TLS_PARSER, decode_bytes,
    delims_from_slice, error_code, flat_tape_byte_len, hl7_message_free, pack_delimiters,
    write_flat_tape_from_parts,
};

// ============================================================================
// Standard JNI primitive & opaque handle types (matching <jni.h> / <jni_md.h>)
// ============================================================================

pub type jboolean = u8;
pub type jbyte = i8;
pub type jchar = u16;
pub type jshort = i16;
pub type jint = i32;
pub type jlong = i64;
pub type jsize = jint;

pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jstring = jobject;
pub type jarray = jobject;
pub type jobjectArray = jarray;
pub type jbyteArray = jarray;
pub type jintArray = jarray;

pub const JNI_ABORT: jint = 2;

/// `JNIEnv` is a pointer to a pointer to `JNINativeInterface_` (`const struct JNINativeInterface_*`).
pub type JNIEnv = *const *const JNINativeInterface;

type VoidFn = *const c_void;

/// Exact C layout of `struct JNINativeInterface_` from OpenJDK `<jni.h>` (slots 0..=233).
#[repr(C)]
pub struct JNINativeInterface {
    // 0..=3
    reserved0: VoidFn,
    reserved1: VoidFn,
    reserved2: VoidFn,
    reserved3: VoidFn,
    // 4..=6
    GetVersion: VoidFn,
    DefineClass: VoidFn,
    FindClass: unsafe extern "system" fn(env: JNIEnv, name: *const c_char) -> jclass,
    // 7..=12
    _reflect_and_class: [VoidFn; 6],
    // 13..=18
    _exceptions: [VoidFn; 6],
    // 19..=20
    _local_frames: [VoidFn; 2],
    // 21..=26
    _refs: [VoidFn; 6],
    // 27..=30
    _alloc_obj: [VoidFn; 4],
    // 31..=32
    _obj_class: [VoidFn; 2],
    // 33
    GetMethodID: VoidFn,
    // 34..=63 (10 types * 3)
    _call_method: [VoidFn; 30],
    // 64..=93 (10 types * 3)
    _call_nonvirtual: [VoidFn; 30],
    // 94
    GetFieldID: VoidFn,
    // 95..=103
    _get_field: [VoidFn; 9],
    // 104..=112
    _set_field: [VoidFn; 9],
    // 113
    GetStaticMethodID: VoidFn,
    // 114..=143 (10 types * 3)
    _call_static_method: [VoidFn; 30],
    // 144
    GetStaticFieldID: VoidFn,
    // 145..=153
    _get_static_field: [VoidFn; 9],
    // 154..=162
    _set_static_field: [VoidFn; 9],
    // 163..=166
    NewString: unsafe extern "system" fn(env: JNIEnv, unicode: *const jchar, len: jsize) -> jstring,
    GetStringLength: VoidFn,
    GetStringChars: VoidFn,
    ReleaseStringChars: VoidFn,
    // 167..=170
    NewStringUTF: unsafe extern "system" fn(env: JNIEnv, utf: *const c_char) -> jstring,
    GetStringUTFLength: unsafe extern "system" fn(env: JNIEnv, s: jstring) -> jsize,
    GetStringUTFChars:
        unsafe extern "system" fn(env: JNIEnv, s: jstring, is_copy: *mut jboolean) -> *const c_char,
    ReleaseStringUTFChars: unsafe extern "system" fn(env: JNIEnv, s: jstring, chars: *const c_char),
    // 171
    GetArrayLength: unsafe extern "system" fn(env: JNIEnv, array: jarray) -> jsize,
    // 172..=174
    NewObjectArray: unsafe extern "system" fn(
        env: JNIEnv,
        len: jsize,
        cls: jclass,
        init: jobject,
    ) -> jobjectArray,
    GetObjectArrayElement:
        unsafe extern "system" fn(env: JNIEnv, array: jobjectArray, index: jsize) -> jobject,
    SetObjectArrayElement:
        unsafe extern "system" fn(env: JNIEnv, array: jobjectArray, index: jsize, val: jobject),
    // 175..=182: New{Boolean,Byte,Char,Short,Int,Long,Float,Double}Array
    _new_bool_array: VoidFn,
    NewByteArray: unsafe extern "system" fn(env: JNIEnv, len: jsize) -> jbyteArray,
    _new_char_short_array: [VoidFn; 2],
    NewIntArray: unsafe extern "system" fn(env: JNIEnv, len: jsize) -> jintArray,
    _new_prim_array_5_7: [VoidFn; 3],
    // 183..=190: Get*ArrayElements
    _get_prim_array_elems: [VoidFn; 8],
    // 191..=198: Release*ArrayElements
    _release_prim_array_elems: [VoidFn; 8],
    // 199..=206: Get*ArrayRegion
    _get_bool_region: VoidFn,
    GetByteArrayRegion: unsafe extern "system" fn(
        env: JNIEnv,
        array: jbyteArray,
        start: jsize,
        len: jsize,
        buf: *mut jbyte,
    ),
    _get_region_rest: [VoidFn; 6],
    // 207..=214: Set*ArrayRegion
    _set_bool_region: VoidFn,
    SetByteArrayRegion: unsafe extern "system" fn(
        env: JNIEnv,
        array: jbyteArray,
        start: jsize,
        len: jsize,
        buf: *const jbyte,
    ),
    _set_char_short_region: [VoidFn; 2],
    SetIntArrayRegion: unsafe extern "system" fn(
        env: JNIEnv,
        array: jintArray,
        start: jsize,
        len: jsize,
        buf: *const jint,
    ),
    _set_region_5_7: [VoidFn; 3],
    // 215..=219
    _natives_and_monitors: [VoidFn; 5],
    // 220..=221
    _string_regions: [VoidFn; 2],
    // 222..=223
    GetPrimitiveArrayCritical:
        unsafe extern "system" fn(env: JNIEnv, array: jarray, is_copy: *mut jboolean) -> *mut c_void,
    ReleasePrimitiveArrayCritical:
        unsafe extern "system" fn(env: JNIEnv, array: jarray, carray: *mut c_void, mode: jint),
    // 224..=228
    _string_crit_and_weak: [VoidFn; 5],
    // 229..=231
    NewDirectByteBuffer: VoidFn,
    GetDirectBufferAddress: unsafe extern "system" fn(env: JNIEnv, buf: jobject) -> *mut c_void,
    GetDirectBufferCapacity: unsafe extern "system" fn(env: JNIEnv, buf: jobject) -> jlong,
}

// Compile-time verification of critical JNI vtable slot offsets!
const _: () = {
    const PTR_SZ: usize = std::mem::size_of::<*const c_void>();
    assert!(std::mem::offset_of!(JNINativeInterface, FindClass) == 6 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, NewString) == 163 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, NewStringUTF) == 167 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetStringUTFLength) == 168 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetStringUTFChars) == 169 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, ReleaseStringUTFChars) == 170 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetArrayLength) == 171 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, NewObjectArray) == 172 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetObjectArrayElement) == 173 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, SetObjectArrayElement) == 174 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, NewByteArray) == 176 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, NewIntArray) == 179 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetByteArrayRegion) == 200 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, SetByteArrayRegion) == 208 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, SetIntArrayRegion) == 211 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetPrimitiveArrayCritical) == 222 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, ReleasePrimitiveArrayCritical) == 223 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetDirectBufferAddress) == 230 * PTR_SZ);
    assert!(std::mem::offset_of!(JNINativeInterface, GetDirectBufferCapacity) == 231 * PTR_SZ);
};

#[inline(always)]
unsafe fn jni_fns(env: JNIEnv) -> &'static JNINativeInterface {
    unsafe { &**env }
}

/// Convert a Rust `&str` to a JVM `jstring` safely (fast stack path for ASCII/BMP without NUL,
/// UTF-16 `NewString` fallback for supplementary plane or embedded NULs).
unsafe fn str_to_jstring(env: JNIEnv, s: &str) -> jstring {
    let fns = unsafe { jni_fns(env) };
    let bytes = s.as_bytes();

    let mut mutf8_ok = true;
    for &b in bytes {
        if b == 0 || b >= 0xF0 {
            mutf8_ok = false;
            break;
        }
    }

    if mutf8_ok {
        if bytes.len() < 512 {
            let mut stack = [0u8; 512];
            stack[..bytes.len()].copy_from_slice(bytes);
            stack[bytes.len()] = 0;
            return unsafe { (fns.NewStringUTF)(env, stack.as_ptr() as *const c_char) };
        }
        let mut owned = Vec::with_capacity(bytes.len() + 1);
        owned.extend_from_slice(bytes);
        owned.push(0);
        return unsafe { (fns.NewStringUTF)(env, owned.as_ptr() as *const c_char) };
    }

    let utf16: Vec<u16> = s.encode_utf16().collect();
    unsafe { (fns.NewString)(env, utf16.as_ptr(), utf16.len() as jsize) }
}

/// Borrow `jstring` UTF bytes for the duration of `f`.
unsafe fn with_jstring_utf<R>(env: JNIEnv, s: jstring, f: impl FnOnce(&str) -> R) -> Option<R> {
    if s.is_null() {
        return None;
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetStringUTFLength)(env, s) };
    if len < 0 {
        return None;
    }
    let ptr = unsafe { (fns.GetStringUTFChars)(env, s, ptr::null_mut()) };
    if ptr.is_null() {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let res = std::str::from_utf8(slice).ok().map(f);
    unsafe { (fns.ReleaseStringUTFChars)(env, s, ptr) };
    res
}

/// Parse a `jbyteArray` directly into the thread-local `Tape` and simultaneously write the
/// serialized flat tape bytes into `TLS_JSON_BUF` (reused as scratch), holding
/// `GetPrimitiveArrayCritical` only during pure CPU work (zero JNI calls while pinned!).
unsafe fn parse_jbyte_array_to_flat_scratch(env: JNIEnv, input: jbyteArray) -> Result<usize, jint> {
    if env.is_null() || input.is_null() {
        return Err(HL7_ERR_NULL_PTR);
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len < 0 {
        return Err(HL7_ERR_NULL_PTR);
    }
    let len = len as usize;
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return Err(HL7_ERR_NULL_PTR);
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len) };
    let res = TLS_PARSER.with(|pcell| {
        let mut tape = pcell.borrow_mut();
        index_into_tape(slice, ParseMode::Lenient, &mut tape).map_err(error_code)?;
        let total_bytes = flat_tape_byte_len(&tape);
        let trimmed = &slice[tape.trim_start..tape.trim_end];
        TLS_JSON_BUF.with(|bcell| {
            let mut scratch = bcell.borrow_mut();
            scratch.resize(total_bytes, 0);
            unsafe {
                write_flat_tape_from_parts(
                    trimmed,
                    &tape,
                    tape.trim_start,
                    tape.trim_end,
                    scratch.as_mut_ptr(),
                    total_bytes,
                );
            }
        });
        Ok(total_bytes)
    });
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };
    res
}

// ============================================================================
// Exported JNI Symbols for `ca.uhn.hl7v2.parser.Hl7HippoNative`
// ============================================================================

/// Java: `public static native int parseFlatTape(byte[] input, int[] outTape);`
///
/// Zero-allocation Java hot path! Writes the flat tape (6-int header + 6 ints/segment
/// and 3 ints/field including `HAS_REP|HAS_COMP|HAS_SUB|HAS_ESC|VERBATIM` bitflags)
/// into caller's reusable `int[] outTape`.
///
/// Return value:
/// - `< 0`: `HL7_ERR_*` error code
/// - `<= outTape.length`: success; exact number of `int` words written into `outTape`
/// - `> outTape.length`: `outTape` too small (nothing written); exact required `int[]` length
///   (pass `outTape = null` to query required length)
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseFlatTape(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
    out_tape: jintArray,
) -> jint {
    let total_bytes = match unsafe { parse_jbyte_array_to_flat_scratch(env, input) } {
        Ok(n) => n,
        Err(code) => return code,
    };
    let needed_ints = (total_bytes / 4) as jint;

    if out_tape.is_null() {
        return needed_ints;
    }
    let fns = unsafe { jni_fns(env) };
    let cap_ints = unsafe { (fns.GetArrayLength)(env, out_tape) };
    if cap_ints < needed_ints {
        return needed_ints;
    }

    TLS_JSON_BUF.with(|bcell| {
        let scratch = bcell.borrow();
        unsafe {
            (fns.SetIntArrayRegion)(
                env,
                out_tape,
                0,
                needed_ints,
                scratch.as_ptr() as *const jint,
            );
        }
    });
    needed_ints
}

/// Java: `public static native int[] parseFlatTapeAlloc(byte[] input);`
///
/// Convenience allocating version returning a newly allocated `int[]`, or `null` on error.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseFlatTapeAlloc(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
) -> jintArray {
    let total_bytes = match unsafe { parse_jbyte_array_to_flat_scratch(env, input) } {
        Ok(n) => n,
        Err(_) => return ptr::null_mut(),
    };
    let total_ints = (total_bytes / 4) as jsize;
    let fns = unsafe { jni_fns(env) };
    let arr = unsafe { (fns.NewIntArray)(env, total_ints) };
    if arr.is_null() {
        return ptr::null_mut();
    }
    TLS_JSON_BUF.with(|bcell| {
        let scratch = bcell.borrow();
        unsafe {
            (fns.SetIntArrayRegion)(env, arr, 0, total_ints, scratch.as_ptr() as *const jint);
        }
    });
    arr
}

/// Java: `public static native int parseFlatTapeDirect(ByteBuffer input, int inputLen, ByteBuffer outBuf);`
///
/// Direct `ByteBuffer` zero-copy flat tape parse. Returns byte count (same semantics as
/// `hl7_parse_to_flat_tape`: `< 0` error, `<= outCap` written, `> outCap` needed bytes).
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseFlatTapeDirect(
    env: JNIEnv,
    _class: jclass,
    input_buf: jobject,
    input_len: jint,
    out_buf: jobject,
) -> jint {
    if env.is_null() || input_buf.is_null() || input_len < 0 {
        return HL7_ERR_NULL_PTR;
    }
    let fns = unsafe { jni_fns(env) };
    let in_ptr = unsafe { (fns.GetDirectBufferAddress)(env, input_buf) } as *const u8;
    let in_cap = unsafe { (fns.GetDirectBufferCapacity)(env, input_buf) };
    if in_ptr.is_null() || in_cap < input_len as jlong {
        return HL7_ERR_NULL_PTR;
    }
    let (out_ptr, out_cap) = if out_buf.is_null() {
        (ptr::null_mut(), 0usize)
    } else {
        let p = unsafe { (fns.GetDirectBufferAddress)(env, out_buf) } as *mut u8;
        let c = unsafe { (fns.GetDirectBufferCapacity)(env, out_buf) };
        if p.is_null() || c < 0 {
            (ptr::null_mut(), 0usize)
        } else {
            (p, c as usize)
        }
    };

    unsafe { crate::hl7_parse_to_flat_tape(in_ptr, input_len as usize, out_ptr, out_cap) as jint }
}

/// Java: `public static native long parseOwned(byte[] input);`
///
/// Parses `input` into a native owned `Hl7Message*` handle (`long`), or `0` on error.
/// Free with `freeMessage(handle)`.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseOwned(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
) -> jlong {
    if env.is_null() || input.is_null() {
        return 0;
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return 0;
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return 0;
    }
    let msg_ptr = unsafe { crate::hl7_parse_owned(raw_ptr as *const u8, len as usize) };
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };
    msg_ptr as usize as jlong
}

/// Java: `public static native void freeMessage(long handle);`
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_freeMessage(
    _env: JNIEnv,
    _class: jclass,
    handle: jlong,
) {
    if handle != 0 {
        unsafe { hl7_message_free(handle as usize as *mut Hl7Message) };
    }
}

/// Java: `public static native String getPath(byte[] input, byte[] path);`
///
/// Single-call parse + unescaped path query taking UTF-8 `byte[] path` (avoids Java String
/// UTF-8 marshaling for cached path bytes). Returns `null` if not found / error.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_getPath(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
    path_bytes_arr: jbyteArray,
) -> jstring {
    if env.is_null() || input.is_null() || path_bytes_arr.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let plen = unsafe { (fns.GetArrayLength)(env, path_bytes_arr) };
    if plen <= 0 || plen > 256 {
        return ptr::null_mut();
    }
    let mut pbuf = [0u8; 256];
    unsafe {
        (fns.GetByteArrayRegion)(
            env,
            path_bytes_arr,
            0,
            plen,
            pbuf.as_mut_ptr() as *mut jbyte,
        );
    }
    let Ok(pstr) = std::str::from_utf8(&pbuf[..plen as usize]) else {
        return ptr::null_mut();
    };
    let Ok(field_path) = FieldPath::parse(pstr) else {
        return ptr::null_mut();
    };

    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let value: Option<String> = TLS_PARSER.with(|cell| {
        let mut tape = cell.borrow_mut();
        if index_into_tape(slice, ParseMode::Lenient, &mut tape).is_err() {
            return None;
        }
        let trimmed = &slice[tape.trim_start..tape.trim_end];
        let msg = crate::borrow_core_message(trimmed, &tape);
        msg.query_path(&field_path).map(|cow| cow.into_owned())
    });
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    match value {
        Some(s) => unsafe { str_to_jstring(env, &s) },
        None => ptr::null_mut(),
    }
}

/// Java: `public static native String getPathStr(byte[] input, String path);`
///
/// Same as `getPath`, accepting a Java `String` path directly.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_getPathStr(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
    path: jstring,
) -> jstring {
    if env.is_null() || input.is_null() || path.is_null() {
        return ptr::null_mut();
    }
    let compiled = unsafe { with_jstring_utf(env, path, FieldPath::parse) };
    let Ok(field_path) = (match compiled {
        Some(r) => r,
        None => return ptr::null_mut(),
    }) else {
        return ptr::null_mut();
    };

    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let value: Option<String> = TLS_PARSER.with(|cell| {
        let mut tape = cell.borrow_mut();
        if index_into_tape(slice, ParseMode::Lenient, &mut tape).is_err() {
            return None;
        }
        let trimmed = &slice[tape.trim_start..tape.trim_end];
        let msg = crate::borrow_core_message(trimmed, &tape);
        msg.query_path(&field_path).map(|cow| cow.into_owned())
    });
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    match value {
        Some(s) => unsafe { str_to_jstring(env, &s) },
        None => ptr::null_mut(),
    }
}

/// Java: `public static native String getPathFromHandle(long handle, String path);`
///
/// Zero-reparse path query on an owned native `Hl7Message*` handle (`parseOwned`).
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_getPathFromHandle(
    env: JNIEnv,
    _class: jclass,
    handle: jlong,
    path: jstring,
) -> jstring {
    if env.is_null() || handle == 0 || path.is_null() {
        return ptr::null_mut();
    }
    let msg_ref = unsafe { &*(handle as usize as *const Hl7Message) };
    let msg = unsafe { msg_ref.as_core_message() };
    let val: Option<String> = unsafe {
        with_jstring_utf(env, path, |p| msg.get(p).map(|cow| cow.into_owned()))
    }
    .flatten();
    match val {
        Some(s) => unsafe { str_to_jstring(env, &s) },
        None => ptr::null_mut(),
    }
}

/// Java: `public static native String[] getPathsBatch(long handle, String[] paths);`
///
/// Evaluates multiple HL7 paths against an already-parsed native handle in ONE JNI crossing!
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_getPathsBatch(
    env: JNIEnv,
    _class: jclass,
    handle: jlong,
    paths: jobjectArray,
) -> jobjectArray {
    if env.is_null() || handle == 0 || paths.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let count = unsafe { (fns.GetArrayLength)(env, paths) };
    if count < 0 {
        return ptr::null_mut();
    }
    let str_cls = unsafe { (fns.FindClass)(env, c"java/lang/String".as_ptr()) };
    if str_cls.is_null() {
        return ptr::null_mut();
    }
    let out = unsafe { (fns.NewObjectArray)(env, count, str_cls, ptr::null_mut()) };
    if out.is_null() {
        return ptr::null_mut();
    }

    let msg_ref = unsafe { &*(handle as usize as *const Hl7Message) };
    let msg = unsafe { msg_ref.as_core_message() };

    for i in 0..count {
        let jpath = unsafe { (fns.GetObjectArrayElement)(env, paths, i) };
        if jpath.is_null() {
            continue;
        }
        let val: Option<String> = unsafe {
            with_jstring_utf(env, jpath, |p| msg.get(p).map(|cow| cow.into_owned()))
        }
        .flatten();
        if let Some(s) = val {
            let js = unsafe { str_to_jstring(env, &s) };
            unsafe { (fns.SetObjectArrayElement)(env, out, i, js) };
        }
    }
    out
}

/// Fill a 26-int array with header routing metadata (2 delimiter words + 12 `(start, len)` spans).
#[inline]
fn encode_header_to_ints(slice: &[u8], out: &mut [i32; 26]) -> Result<(), jint> {
    let hdr = parse_header(slice).map_err(error_code)?;
    let base = slice.as_ptr() as usize;
    let (d, delim_len, hdr_flags) = pack_delimiters(hdr.delimiters);

    out[0] = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as i32;
    out[1] = u32::from_le_bytes([d[4], d[5], delim_len, hdr_flags]) as i32;

    let spans: [&[u8]; 12] = [
        hdr.sending_app,
        hdr.sending_facility,
        hdr.receiving_app,
        hdr.receiving_facility,
        hdr.timestamp,
        hdr.security,
        hdr.message_type,
        hdr.trigger_event,
        hdr.message_structure,
        hdr.control_id,
        hdr.processing_id,
        hdr.version,
    ];
    for (i, sp) in spans.iter().enumerate() {
        let start = if sp.is_empty() {
            0i32
        } else {
            (sp.as_ptr() as usize - base) as i32
        };
        out[2 + i * 2] = start;
        out[2 + i * 2 + 1] = sp.len() as i32;
    }
    Ok(())
}

/// Java: `public static native int[] parseHeader(byte[] input);`
///
/// Sub-100ns header-only parser returning a 26-element `int[]`:
/// - `[0]` = LE-packed `[field, comp, rep, esc]`
/// - `[1]` = LE-packed `[subcomp, trunc(0 if none), delim_len(5 or 6), flags]`
/// - `[2..26]` = 12 `(start, len)` pairs for:
///   0: sending_app (MSH-3), 1: sending_facility (MSH-4), 2: receiving_app (MSH-5),
///   3: receiving_facility (MSH-6), 4: timestamp (MSH-7), 5: security (MSH-8),
///   6: message_type (MSH-9.1), 7: trigger_event (MSH-9.2), 8: message_structure (MSH-9.3),
///   9: control_id (MSH-10), 10: processing_id (MSH-11), 11: version (MSH-12.1).
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseHeader(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
) -> jintArray {
    if env.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let mut vals = [0i32; 26];
    let res = encode_header_to_ints(slice, &mut vals);
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    if res.is_err() {
        return ptr::null_mut();
    }
    let arr = unsafe { (fns.NewIntArray)(env, 26) };
    if arr.is_null() {
        return ptr::null_mut();
    }
    unsafe { (fns.SetIntArrayRegion)(env, arr, 0, 26, vals.as_ptr()) };
    arr
}

/// Java: `public static native int parseHeaderInto(byte[] input, int[] out26);`
///
/// Zero-allocation header-only parser writing 26 ints into caller's reusable `int[26]`.
/// Returns `0` (`HL7_OK`) on success, `26` if `out26.length < 26`, or `< 0` error code.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseHeaderInto(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
    out26: jintArray,
) -> jint {
    if env.is_null() || input.is_null() || out26.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let fns = unsafe { jni_fns(env) };
    let out_len = unsafe { (fns.GetArrayLength)(env, out26) };
    if out_len < 26 {
        return 26;
    }
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return HL7_ERR_EMPTY_INPUT;
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return HL7_ERR_NULL_PTR;
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let mut vals = [0i32; 26];
    let res = encode_header_to_ints(slice, &mut vals);
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    match res {
        Ok(()) => {
            unsafe { (fns.SetIntArrayRegion)(env, out26, 0, 26, vals.as_ptr()) };
            0
        }
        Err(code) => code,
    }
}

/// Java: `public static native String[] parseHeaderStrings(byte[] input);`
///
/// Instant 1-call header extraction for `PipeParser.getVersion`/`getStructure`/`getCriticalResponseData`.
/// Returns 8-element `String[]`:
/// `[delims, version, msgType, trigger, structure, controlId, processingId, sendingApp]`, or `null` on error.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_parseHeaderStrings(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
) -> jobjectArray {
    if env.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let extracted: Option<[String; 8]> = parse_header(slice).ok().map(|hdr| {
        let (d, dlen, _) = pack_delimiters(hdr.delimiters);
        let dstr = std::str::from_utf8(&d[..dlen as usize])
            .unwrap_or("|^~\\&")
            .to_owned();
        [
            dstr,
            hdr.version_str().to_owned(),
            hdr.message_type_str().to_owned(),
            hdr.trigger_event_str().to_owned(),
            std::str::from_utf8(hdr.message_structure).unwrap_or("").to_owned(),
            hdr.control_id_str().to_owned(),
            std::str::from_utf8(hdr.processing_id).unwrap_or("").to_owned(),
            hdr.sending_app_str().to_owned(),
        ]
    });
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    let Some(fields) = extracted else {
        return ptr::null_mut();
    };
    let str_cls = unsafe { (fns.FindClass)(env, c"java/lang/String".as_ptr()) };
    if str_cls.is_null() {
        return ptr::null_mut();
    }
    let out = unsafe { (fns.NewObjectArray)(env, 8, str_cls, ptr::null_mut()) };
    if out.is_null() {
        return ptr::null_mut();
    }
    for (i, s) in fields.iter().enumerate() {
        let js = unsafe { str_to_jstring(env, s) };
        unsafe { (fns.SetObjectArrayElement)(env, out, i as jsize, js) };
    }
    out
}

/// Java: `public static native String toJson(byte[] input);`
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_toJson(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
) -> jstring {
    if env.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len <= 0 {
        return ptr::null_mut();
    }
    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let ok = TLS_PARSER.with(|pcell| {
        let mut tape = pcell.borrow_mut();
        if index_into_tape(slice, ParseMode::Lenient, &mut tape).is_err() {
            return false;
        }
        let trimmed = &slice[tape.trim_start..tape.trim_end];
        let msg = crate::borrow_core_message(trimmed, &tape);
        TLS_JSON_BUF.with(|bcell| {
            let mut buf = bcell.borrow_mut();
            buf.clear();
            msg.write_json(&mut buf);
        });
        true
    });
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    if !ok {
        return ptr::null_mut();
    }
    TLS_JSON_BUF.with(|bcell| {
        let buf = bcell.borrow();
        let s = unsafe { std::str::from_utf8_unchecked(&buf) };
        unsafe { str_to_jstring(env, s) }
    })
}

/// Java: `public static native String toJsonFromHandle(long handle);`
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_toJsonFromHandle(
    env: JNIEnv,
    _class: jclass,
    handle: jlong,
) -> jstring {
    if env.is_null() || handle == 0 {
        return ptr::null_mut();
    }
    let msg_ref = unsafe { &*(handle as usize as *const Hl7Message) };
    let msg = unsafe { msg_ref.as_core_message() };
    TLS_JSON_BUF.with(|bcell| {
        let mut buf = bcell.borrow_mut();
        buf.clear();
        msg.write_json(&mut buf);
        let s = unsafe { std::str::from_utf8_unchecked(&buf) };
        unsafe { str_to_jstring(env, s) }
    })
}

/// Java: `public static native byte[] unescape(byte[] input, byte fieldSep, byte compSep, byte repSep, byte escChar, byte subSep);`
///
/// Fast SIMD-backed HL7 v2 unescape for fields where `HL7_FIELD_HAS_ESC` is set.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_unescape(
    env: JNIEnv,
    _class: jclass,
    input: jbyteArray,
    field_sep: jbyte,
    comp_sep: jbyte,
    rep_sep: jbyte,
    esc_char: jbyte,
    sub_sep: jbyte,
) -> jbyteArray {
    if env.is_null() || input.is_null() {
        return ptr::null_mut();
    }
    let fns = unsafe { jni_fns(env) };
    let len = unsafe { (fns.GetArrayLength)(env, input) };
    if len < 0 {
        return ptr::null_mut();
    }
    let delims = Delimiters {
        field: field_sep as u8,
        component: comp_sep as u8,
        repetition: rep_sep as u8,
        escape: esc_char as u8,
        subcomponent: sub_sep as u8,
        truncation: None,
    };

    let raw_ptr = unsafe { (fns.GetPrimitiveArrayCritical)(env, input, ptr::null_mut()) };
    if raw_ptr.is_null() {
        return ptr::null_mut();
    }
    let slice = unsafe { std::slice::from_raw_parts(raw_ptr as *const u8, len as usize) };
    let decoded_bytes: Vec<u8> = {
        let text = decode_bytes(slice);
        escape::unescape(&text, &delims).into_owned().into_bytes()
    };
    unsafe { (fns.ReleasePrimitiveArrayCritical)(env, input, raw_ptr, JNI_ABORT) };

    let out = unsafe { (fns.NewByteArray)(env, decoded_bytes.len() as jsize) };
    if out.is_null() {
        return ptr::null_mut();
    }
    if !decoded_bytes.is_empty() {
        unsafe {
            (fns.SetByteArrayRegion)(
                env,
                out,
                0,
                decoded_bytes.len() as jsize,
                decoded_bytes.as_ptr() as *const jbyte,
            );
        }
    }
    out
}

/// Java: `public static native String unescapeString(String raw, String delims);`
///
/// Pass `delims = null` for standard `|^~\&` delimiters.
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_unescapeString(
    env: JNIEnv,
    _class: jclass,
    raw: jstring,
    delims_str: jstring,
) -> jstring {
    if env.is_null() || raw.is_null() {
        return ptr::null_mut();
    }
    let delims = if delims_str.is_null() {
        Delimiters::STANDARD
    } else {
        unsafe {
            with_jstring_utf(env, delims_str, |d| delims_from_slice(d.as_bytes()))
                .unwrap_or(Delimiters::STANDARD)
        }
    };
    let result: Option<String> = unsafe {
        with_jstring_utf(env, raw, |s| escape::unescape(s, &delims).into_owned())
    };
    match result {
        Some(s) => unsafe { str_to_jstring(env, &s) },
        None => ptr::null_mut(),
    }
}

/// Java: `public static native String simdBackend();`
#[no_mangle]
pub unsafe extern "system" fn Java_ca_uhn_hl7v2_parser_Hl7HippoNative_simdBackend(
    env: JNIEnv,
    _class: jclass,
) -> jstring {
    if env.is_null() {
        return ptr::null_mut();
    }
    unsafe { str_to_jstring(env, simd_backend_name()) }
}
