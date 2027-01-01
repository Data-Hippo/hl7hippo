//! PyO3 Python extension module for `hl7hippo`.

use std::cell::RefCell;
use std::ffi::CString;

use arrow_array::ffi_stream::FFI_ArrowArrayStream;
use arrow_array::{Array, RecordBatch, RecordBatchReader, StringArray, StructArray};
use arrow_data::ffi::FFI_ArrowArray;
use arrow_schema::ffi::FFI_ArrowSchema;
use arrow_schema::{ArrowError, SchemaRef};
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyCapsule, PyDict, PyList, PyString, PyTuple};

use hl7hippo_arrow::{ColumnSpec, archive_to_parquet, extract_to_record_batch, write_parquet};
use hl7hippo_core::tape::index_into_tape;
use hl7hippo_core::{
    AckCode, FieldPath, Message, MessageBuilder, ParseMode, Parser, SafeHarborAudit,
    SafeHarborConfig, Tape, batch_redact_safe_harbor, generate_ack, parse_header,
    redact_safe_harbor_into, simd_backend_name, split_messages,
};
use hl7hippo_fhir::{
    FhirVersion, batch_v2_to_fhir_ndjson, fhir_json_to_hl7_v2, to_fhir_bundle_json,
    validate_fhir_json, write_fhir_bundle_json,
};
use hl7hippo_mllp::{HeaderRouter, MllpStreamDecoder, RouteRule, frame};

thread_local! {
    static TLS_TAPE: RefCell<Tape> = RefCell::new(Tape::with_capacity(64, 512));
    static TLS_FHIR_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(8192));
    static TLS_SH_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
}

#[allow(clippy::too_many_arguments)]
fn build_safe_harbor_config(
    replacement: &str,
    reference_year: u16,
    suppress_age_over_89: bool,
    preserve_year_only: bool,
    preserve_zip3: bool,
    redact_obx_narrative: bool,
    redact_nte: bool,
    pseudonym_key: Option<&[u8]>,
) -> PyResult<SafeHarborConfig> {
    let key = match pseudonym_key {
        Some(b) => {
            let arr: [u8; 16] = b.try_into().map_err(|_| {
                PyValueError::new_err(format!(
                    "`pseudonym_key` must be exactly 16 bytes (got {} bytes)",
                    b.len()
                ))
            })?;
            Some(arr)
        }
        None => None,
    };
    Ok(SafeHarborConfig {
        replacement: replacement.to_string(),
        reference_year,
        suppress_age_over_89,
        preserve_year_only,
        preserve_zip3,
        redact_empty_fields: false,
        redact_obx_narrative,
        redact_nte,
        pseudonym_key: key,
        custom_rules: Vec::new(),
    })
}

fn audit_to_pydict<'py>(py: Python<'py>, audit: SafeHarborAudit) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("fields_redacted", audit.fields_redacted)?;
    d.set_item("dates_generalized", audit.dates_generalized)?;
    d.set_item("ages_over_89_suppressed", audit.ages_over_89_suppressed)?;
    d.set_item("zips_generalized", audit.zips_generalized)?;
    d.set_item("restricted_zips_zeroed", audit.restricted_zips_zeroed)?;
    d.set_item("fields_pseudonymized", audit.fields_pseudonymized)?;
    d.set_item("fields_preserved", audit.fields_preserved)?;
    Ok(d)
}

enum RawBacking {
    /// Zero-copy reference to caller's immutable Python `bytes` object (no memcpy!).
    PyBytes(Py<PyBytes>),
    /// Owned UTF-8 bytes when caller passed Python `str`.
    Owned(Box<[u8]>),
}

impl RawBacking {
    #[inline(always)]
    fn as_bytes<'py>(&'py self, py: Python<'py>) -> &'py [u8] {
        match self {
            Self::PyBytes(b) => b.as_bytes(py),
            Self::Owned(v) => v,
        }
    }
}

/// Freeze exact-sized `Tape` copy (no over-allocated scratch capacity) from a parsed `Tape`.
#[inline]
fn freeze_tape(src: &Tape) -> Tape {
    Tape {
        delimiters: src.delimiters,
        segments: src.segments.as_slice().to_vec(),
        fields: src.fields.as_slice().to_vec(),
        trim_start: src.trim_start,
        trim_end: src.trim_end,
    }
}

/// Extract raw bytes from either Python `bytes` or `str`.
fn extract_input_bytes<'py>(obj: &Bound<'py, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.downcast::<PyBytes>() {
        Ok(b.as_bytes().to_vec())
    } else if let Ok(s) = obj.downcast::<PyString>() {
        Ok(s.to_cow()?.as_bytes().to_vec())
    } else {
        Err(PyValueError::new_err("expected `bytes` or `str`"))
    }
}

/// Borrow raw bytes from Python `bytes` or `str` when possible.
fn with_input_bytes<T, F>(obj: &Bound<'_, PyAny>, f: F) -> PyResult<T>
where
    F: FnOnce(&[u8]) -> PyResult<T>,
{
    if let Ok(b) = obj.downcast::<PyBytes>() {
        f(b.as_bytes())
    } else if let Ok(s) = obj.downcast::<PyString>() {
        let cow = s.to_cow()?;
        f(cow.as_bytes())
    } else {
        Err(PyValueError::new_err("expected `bytes` or `str`"))
    }
}

fn parse_fhir_version(version: &str) -> PyResult<FhirVersion> {
    FhirVersion::parse_str(version)
        .ok_or_else(|| PyValueError::new_err(format!("unsupported FHIR version `{version}` (expected 'R4' or 'R5')")))
}

/// Lazy Rust-backed HL7 v2 message view (zero-copy over Python `bytes`, no dict/list tree).
#[pyclass(name = "Message")]
pub struct PyMessage {
    raw: RawBacking,
    tape: Tape,
}

impl PyMessage {
    #[inline(always)]
    fn as_msg<'py>(&'py self, py: Python<'py>) -> Message<'py, 'py> {
        Message::from_raw_and_tape(self.raw.as_bytes(py), &self.tape)
    }

    fn from_py_any(data: &Bound<'_, PyAny>, mode: ParseMode, scratch: &mut Tape) -> PyResult<Self> {
        if let Ok(b) = data.downcast::<PyBytes>() {
            index_into_tape(b.as_bytes(), mode, scratch)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let tape = freeze_tape(scratch);
            Ok(Self {
                raw: RawBacking::PyBytes(b.clone().unbind()),
                tape,
            })
        } else if let Ok(s) = data.downcast::<PyString>() {
            let cow = s.to_cow()?;
            let bytes = cow.as_bytes();
            index_into_tape(bytes, mode, scratch)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let trimmed: Box<[u8]> = bytes[scratch.trim_start..scratch.trim_end].into();
            let mut tape = freeze_tape(scratch);
            tape.trim_start = 0;
            tape.trim_end = trimmed.len();
            Ok(Self {
                raw: RawBacking::Owned(trimmed),
                tape,
            })
        } else {
            Err(PyValueError::new_err("expected `bytes` or `str`"))
        }
    }
}

#[pymethods]
impl PyMessage {
    /// Query a path such as `"PID.5.1"`, `"PID-3(0)-1"`, or `"OBX[0].5"`.
    pub fn get(&self, py: Python<'_>, path: &str) -> Option<String> {
        self.as_msg(py).get(path).map(|c| c.into_owned())
    }

    pub fn __getitem__(&self, py: Python<'_>, path: &str) -> PyResult<String> {
        self.get(py, path)
            .ok_or_else(|| PyKeyError::new_err(format!("path not found: {path}")))
    }

    pub fn __len__(&self) -> usize {
        self.tape.segments.len()
    }

    #[getter]
    pub fn segment_count(&self) -> usize {
        self.tape.segments.len()
    }

    #[getter]
    pub fn message_type(&self, py: Python<'_>) -> Option<String> {
        self.as_msg(py).message_type().map(|c| c.into_owned())
    }

    #[getter]
    pub fn trigger_event(&self, py: Python<'_>) -> Option<String> {
        self.as_msg(py).trigger_event().map(|c| c.into_owned())
    }

    #[getter]
    pub fn control_id(&self, py: Python<'_>) -> Option<String> {
        self.as_msg(py).control_id().map(|c| c.into_owned())
    }

    #[getter]
    pub fn version(&self, py: Python<'_>) -> Option<String> {
        self.as_msg(py).version().map(|c| c.into_owned())
    }

    /// Return segment IDs in message order.
    pub fn segment_ids(&self, py: Python<'_>) -> Vec<String> {
        self.as_msg(py)
            .segments()
            .map(|s| s.id().to_string())
            .collect()
    }

    /// Return all fields (1-based) of the `occurrence`-th segment matching `seg_id`.
    #[pyo3(signature = (seg_id, occurrence = 0))]
    pub fn segment_fields(
        &self,
        py: Python<'_>,
        seg_id: &str,
        occurrence: usize,
    ) -> Option<Vec<String>> {
        let msg = self.as_msg(py);
        let seg = msg.segment_nth(seg_id, occurrence)?;
        Some(
            seg.fields()
                .map(|f| f.value().map(|c| c.into_owned()).unwrap_or_default())
                .collect(),
        )
    }

    /// Return all occurrences of `seg_id` as lists of unescaped field values.
    pub fn segments(&self, py: Python<'_>, seg_id: &str) -> Vec<Vec<String>> {
        self.as_msg(py)
            .segments_by_id(seg_id)
            .map(|seg| {
                seg.fields()
                    .map(|f| f.value().map(|c| c.into_owned()).unwrap_or_default())
                    .collect()
            })
            .collect()
    }

    /// Raw HL7 bytes (trimmed).
    pub fn raw_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.as_msg(py).raw_bytes())
    }

    /// Canonical HL7 JSON representation.
    pub fn to_json(&self, py: Python<'_>) -> String {
        self.as_msg(py).to_json_string()
    }

    /// Convert directly to a FHIR R4 or R5 Bundle JSON string.
    #[pyo3(signature = (version = "R4"))]
    pub fn to_fhir_json(&self, py: Python<'_>, version: &str) -> PyResult<String> {
        let ver = parse_fhir_version(version)?;
        Ok(to_fhir_bundle_json(&self.as_msg(py), ver))
    }

    /// Generate an HL7 v2 ACK response (`AA`, `AE`, `AR`, `CA`, `CE`, `CR`).
    #[pyo3(signature = (code = "AA", text = None))]
    pub fn ack<'py>(
        &self,
        py: Python<'py>,
        code: &str,
        text: Option<&str>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let ack_code = match code.to_ascii_uppercase().as_str() {
            "AA" => AckCode::AA,
            "AE" => AckCode::AE,
            "AR" => AckCode::AR,
            "CA" => AckCode::CA,
            "CE" => AckCode::CE,
            "CR" => AckCode::CR,
            _ => return Err(PyValueError::new_err(format!("invalid ACK code: {code}"))),
        };
        let bytes = generate_ack(&self.as_msg(py), ack_code, text);
        Ok(PyBytes::new(py, &bytes))
    }

    /// Return a new HL7 byte message with specified `(seg_id, field_1based)` pairs redacted.
    #[pyo3(signature = (targets, replacement = "REDACTED"))]
    pub fn redact<'py>(
        &self,
        py: Python<'py>,
        targets: Vec<(String, usize)>,
        replacement: &str,
    ) -> Bound<'py, PyBytes> {
        let mut builder = MessageBuilder::from_message(&self.as_msg(py));
        for (seg, field) in targets {
            builder.redact_field(&seg, field, replacement);
        }
        PyBytes::new(py, &builder.to_hl7_bytes())
    }

    /// De-identify this message according to HIPAA 45 CFR § 164.514(b)(2) Safe Harbor rules.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        replacement = "[REDACTED]",
        reference_year = 2026,
        suppress_age_over_89 = true,
        preserve_year_only = true,
        preserve_zip3 = true,
        redact_obx_narrative = false,
        redact_nte = true,
        pseudonym_key = None,
    ))]
    pub fn safe_harbor<'py>(
        &self,
        py: Python<'py>,
        replacement: &str,
        reference_year: u16,
        suppress_age_over_89: bool,
        preserve_year_only: bool,
        preserve_zip3: bool,
        redact_obx_narrative: bool,
        redact_nte: bool,
        pseudonym_key: Option<&[u8]>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let cfg = build_safe_harbor_config(
            replacement,
            reference_year,
            suppress_age_over_89,
            preserve_year_only,
            preserve_zip3,
            redact_obx_narrative,
            redact_nte,
            pseudonym_key,
        )?;
        let msg = self.as_msg(py);
        TLS_SH_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            let _ = redact_safe_harbor_into(&msg, &cfg, &mut buf);
            Ok(PyBytes::new(py, &buf))
        })
    }

    pub fn __repr__(&self, py: Python<'_>) -> String {
        let m = self.as_msg(py);
        format!(
            "Message(type={:?}, trigger={:?}, control_id={:?}, segments={})",
            m.message_type(),
            m.trigger_event(),
            m.control_id(),
            m.segment_count()
        )
    }
}

/// Reusable zero-allocation HL7 v2 parser for high-throughput Python loops.
#[pyclass(name = "Parser")]
pub struct PyParser {
    mode: ParseMode,
    tape: Tape,
    json_buf: Vec<u8>,
    cached_specs: Vec<String>,
    cached_paths: Vec<FieldPath>,
}

#[pymethods]
impl PyParser {
    #[new]
    #[pyo3(signature = (strict = false))]
    pub fn new(strict: bool) -> Self {
        Self {
            mode: if strict {
                ParseMode::Strict
            } else {
                ParseMode::Lenient
            },
            tape: Tape::with_capacity(64, 512),
            json_buf: Vec::with_capacity(8192),
            cached_specs: Vec::new(),
            cached_paths: Vec::new(),
        }
    }

    /// Parse a single message into a lazy `Message` (zero-copy over Python `bytes`).
    pub fn parse(&mut self, data: &Bound<'_, PyAny>) -> PyResult<PyMessage> {
        PyMessage::from_py_any(data, self.mode, &mut self.tape)
    }

    /// Parse and extract `paths` in one zero-allocation Rust call (caches compiled paths).
    pub fn extract(
        &mut self,
        data: &Bound<'_, PyAny>,
        paths: Vec<String>,
    ) -> PyResult<Vec<Option<String>>> {
        if self.cached_specs != paths {
            let compiled = paths
                .iter()
                .map(|p| FieldPath::parse(p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            self.cached_specs = paths;
            self.cached_paths = compiled;
        }
        with_input_bytes(data, |bytes| {
            index_into_tape(bytes, self.mode, &mut self.tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let msg = Message::from_raw_and_tape(bytes, &self.tape);
            Ok(self
                .cached_paths
                .iter()
                .map(|p| msg.query_path(p).map(|c| c.into_owned()))
                .collect())
        })
    }

    /// Parse and return segment count without allocating a `PyMessage` (reuses internal tape).
    pub fn count_segments(&mut self, data: &Bound<'_, PyAny>) -> PyResult<usize> {
        with_input_bytes(data, |bytes| {
            index_into_tape(bytes, self.mode, &mut self.tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(self.tape.segments.len())
        })
    }

    /// Parse and convert directly to FHIR R4/R5 JSON reusing both tape and JSON output buffer.
    #[pyo3(signature = (data, version = "R4"))]
    pub fn to_fhir_json(&mut self, data: &Bound<'_, PyAny>, version: &str) -> PyResult<String> {
        let ver = parse_fhir_version(version)?;
        with_input_bytes(data, |bytes| {
            index_into_tape(bytes, self.mode, &mut self.tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let msg = Message::from_raw_and_tape(bytes, &self.tape);
            self.json_buf.clear();
            write_fhir_bundle_json(&msg, ver, &mut self.json_buf);
            // SAFETY: `write_fhir_bundle_json` only emits valid UTF-8.
            Ok(unsafe { std::str::from_utf8_unchecked(&self.json_buf) }.to_owned())
        })
    }
}

/// Sub-100ns header-only view (`MSH` fields without body parsing).
#[pyclass(name = "Header")]
pub struct PyHeader {
    #[pyo3(get)]
    pub sending_app: String,
    #[pyo3(get)]
    pub sending_facility: String,
    #[pyo3(get)]
    pub receiving_app: String,
    #[pyo3(get)]
    pub receiving_facility: String,
    #[pyo3(get)]
    pub timestamp: String,
    #[pyo3(get)]
    pub message_type: String,
    #[pyo3(get)]
    pub trigger_event: String,
    #[pyo3(get)]
    pub message_structure: String,
    #[pyo3(get)]
    pub control_id: String,
    #[pyo3(get)]
    pub processing_id: String,
    #[pyo3(get)]
    pub version: String,
}

#[pymethods]
impl PyHeader {
    pub fn __repr__(&self) -> String {
        format!(
            "Header(type={}^{}, control_id={}, version={})",
            self.message_type, self.trigger_event, self.control_id, self.version
        )
    }
}

struct SingleBatchReader {
    schema: SchemaRef,
    batch: Option<RecordBatch>,
}

impl Iterator for SingleBatchReader {
    type Item = Result<RecordBatch, ArrowError>;
    fn next(&mut self) -> Option<Self::Item> {
        self.batch.take().map(Ok)
    }
}

impl RecordBatchReader for SingleBatchReader {
    fn schema(&self) -> SchemaRef {
        self.schema.clone()
    }
}

/// Zero-copy Arrow RecordBatch exported via the Arrow C Data & Stream Interfaces (PyCapsule).
///
/// Directly consumable by `pyarrow.record_batch(batch)`, `pyarrow.table(batch)`,
/// `polars.from_arrow(batch)`, and DuckDB.
#[pyclass(name = "ArrowBatch")]
pub struct PyArrowBatch {
    batch: RecordBatch,
}

#[pymethods]
impl PyArrowBatch {
    #[getter]
    pub fn num_rows(&self) -> usize {
        self.batch.num_rows()
    }

    #[getter]
    pub fn num_columns(&self) -> usize {
        self.batch.num_columns()
    }

    #[getter]
    pub fn column_names(&self) -> Vec<String> {
        self.batch
            .schema()
            .fields()
            .iter()
            .map(|f| f.name().clone())
            .collect()
    }

    /// Arrow C Data Interface schema capsule (`__arrow_c_schema__`).
    pub fn __arrow_c_schema__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyCapsule>> {
        let ffi_schema = FFI_ArrowSchema::try_from(self.batch.schema().as_ref())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let name = CString::new("arrow_schema").unwrap();
        PyCapsule::new(py, ffi_schema, Some(name))
    }

    /// Arrow C Data Interface array capsule pair (`__arrow_c_array__`).
    #[pyo3(signature = (requested_schema = None))]
    pub fn __arrow_c_array__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let _ = requested_schema;
        let struct_arr = StructArray::from(self.batch.clone());
        let (ffi_arr, ffi_schema): (FFI_ArrowArray, FFI_ArrowSchema) =
            arrow_array::ffi::to_ffi(&struct_arr.to_data())
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let schema_cap = PyCapsule::new(py, ffi_schema, Some(CString::new("arrow_schema").unwrap()))?;
        let array_cap = PyCapsule::new(py, ffi_arr, Some(CString::new("arrow_array").unwrap()))?;
        PyTuple::new(py, [schema_cap.into_any(), array_cap.into_any()])
    }

    /// Arrow C Stream Interface (`__arrow_c_stream__`) for zero-copy `polars.from_arrow(batch)` & `pyarrow.table(batch)`.
    #[pyo3(signature = (requested_schema = None))]
    pub fn __arrow_c_stream__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyCapsule>> {
        let _ = requested_schema;
        let reader = SingleBatchReader {
            schema: self.batch.schema(),
            batch: Some(self.batch.clone()),
        };
        let ffi_stream = FFI_ArrowArrayStream::new(Box::new(reader));
        let name = CString::new("arrow_array_stream").unwrap();
        PyCapsule::new(py, ffi_stream, Some(name))
    }

    /// Convenience: convert zero-copy into a `pyarrow.RecordBatch`.
    pub fn to_pyarrow<'py>(slf: &Bound<'py, Self>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let pa = py.import("pyarrow")?;
        pa.call_method1("record_batch", (slf,))
    }

    /// Convenience: convert zero-copy into a `polars.DataFrame`.
    pub fn to_polars<'py>(slf: &Bound<'py, Self>, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let pl = py.import("polars")?;
        pl.call_method1("DataFrame", (slf,))
    }

    /// Write directly to a Zstd-compressed Apache Parquet file from Rust (GIL released).
    pub fn to_parquet(&self, py: Python<'_>, path: &str) -> PyResult<()> {
        let batch = self.batch.clone();
        let path_owned = path.to_string();
        py.allow_threads(move || write_parquet(&batch, &path_owned))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Materialize into a Python dict of `{column_name: list[str | None]}`.
    pub fn to_pydict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        let schema = self.batch.schema();
        for (ci, field) in schema.fields().iter().enumerate() {
            let arr = self
                .batch
                .column(ci)
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| PyRuntimeError::new_err("expected Utf8 Arrow column"))?;
            let mut vals: Vec<Option<&str>> = Vec::with_capacity(arr.len());
            for i in 0..arr.len() {
                if arr.is_null(i) {
                    vals.push(None);
                } else {
                    vals.push(Some(arr.value(i)));
                }
            }
            dict.set_item(field.name(), vals)?;
        }
        Ok(dict)
    }

    pub fn __repr__(&self) -> String {
        format!(
            "ArrowBatch(rows={}, cols={:?})",
            self.num_rows(),
            self.column_names()
        )
    }
}

/// Streaming zero-copy MLLP frame decoder.
#[pyclass(name = "MllpDecoder")]
pub struct PyMllpDecoder {
    inner: MllpStreamDecoder,
}

#[pymethods]
impl PyMllpDecoder {
    #[new]
    pub fn new() -> Self {
        Self {
            inner: MllpStreamDecoder::new(),
        }
    }

    /// Feed TCP bytes and return all complete HL7 message frames decoded so far.
    pub fn feed<'py>(&mut self, py: Python<'py>, chunk: &[u8]) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        self.inner
            .push(chunk)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let mut frames = Vec::new();
        self.inner.drain_frames(|payload| {
            frames.push(PyBytes::new(py, payload));
        });
        Ok(frames)
    }
}

/// Sub-microsecond MSH-only HL7 message router.
#[pyclass(name = "HeaderRouter")]
pub struct PyHeaderRouter {
    inner: HeaderRouter,
}

#[pymethods]
impl PyHeaderRouter {
    #[new]
    #[pyo3(signature = (default_destination = None))]
    pub fn new(default_destination: Option<String>) -> Self {
        let mut router = HeaderRouter::new();
        if let Some(d) = default_destination {
            router = router.with_default(d);
        }
        Self { inner: router }
    }

    #[pyo3(signature = (destination, message_type = None, trigger_event = None, sending_app = None, sending_facility = None, version_prefix = None))]
    pub fn add_rule(
        &mut self,
        destination: String,
        message_type: Option<String>,
        trigger_event: Option<String>,
        sending_app: Option<String>,
        sending_facility: Option<String>,
        version_prefix: Option<String>,
    ) {
        let mut rule = RouteRule::new(destination);
        if let Some(v) = message_type {
            rule = rule.message_type(v);
        }
        if let Some(v) = trigger_event {
            rule = rule.trigger_event(v);
        }
        if let Some(v) = sending_app {
            rule = rule.sending_app(v);
        }
        if let Some(v) = sending_facility {
            rule = rule.sending_facility(v);
        }
        if let Some(v) = version_prefix {
            rule = rule.version_prefix(v);
        }
        self.inner.add_rule(rule);
    }

    pub fn route(&self, data: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
        with_input_bytes(data, |bytes| {
            self.inner
                .route(bytes)
                .map(|o| o.map(str::to_string))
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }
}

/// Parse a single HL7 v2 message into a lazy Rust-backed `Message` (zero-copy over Python `bytes`).
#[pyfunction]
#[pyo3(signature = (data, strict = false))]
fn parse(data: &Bound<'_, PyAny>, strict: bool) -> PyResult<PyMessage> {
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    TLS_TAPE.with(|cell| {
        let mut scratch = cell.borrow_mut();
        PyMessage::from_py_any(data, mode, &mut scratch)
    })
}

/// Sub-100ns MSH-only header parser for routing and filtering.
#[pyfunction]
#[pyo3(name = "parse_header")]
fn py_parse_header(data: &Bound<'_, PyAny>) -> PyResult<PyHeader> {
    with_input_bytes(data, |bytes| {
        let h = parse_header(bytes).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyHeader {
            sending_app: hl7hippo_core::decode_bytes(h.sending_app).into_owned(),
            sending_facility: hl7hippo_core::decode_bytes(h.sending_facility).into_owned(),
            receiving_app: hl7hippo_core::decode_bytes(h.receiving_app).into_owned(),
            receiving_facility: hl7hippo_core::decode_bytes(h.receiving_facility).into_owned(),
            timestamp: hl7hippo_core::decode_bytes(h.timestamp).into_owned(),
            message_type: hl7hippo_core::decode_bytes(h.message_type).into_owned(),
            trigger_event: hl7hippo_core::decode_bytes(h.trigger_event).into_owned(),
            message_structure: hl7hippo_core::decode_bytes(h.message_structure).into_owned(),
            control_id: hl7hippo_core::decode_bytes(h.control_id).into_owned(),
            processing_id: hl7hippo_core::decode_bytes(h.processing_id).into_owned(),
            version: hl7hippo_core::decode_bytes(h.version).into_owned(),
        })
    })
}

/// Split a multi-message buffer (MLLP, batch, or concatenated MSH) into individual raw message bytes.
#[pyfunction]
#[pyo3(name = "split_messages")]
fn py_split_messages<'py>(py: Python<'py>, data: &Bound<'py, PyAny>) -> PyResult<Vec<Bound<'py, PyBytes>>> {
    with_input_bytes(data, |bytes| {
        Ok(split_messages(bytes)
            .into_iter()
            .map(|s| PyBytes::new(py, s))
            .collect())
    })
}

/// High-throughput batch SIMD parse + count (benchmark/validation helper, releases GIL).
#[pyfunction]
#[pyo3(signature = (data, strict = false))]
fn parse_batch_count(py: Python<'_>, data: &Bound<'_, PyAny>, strict: bool) -> PyResult<(usize, usize)> {
    let raw = extract_input_bytes(data)?;
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    py.allow_threads(move || {
        use rayon::prelude::*;
        let msgs = split_messages(&raw);
        let msg_count = msgs.len();
        let chunk_size = (msg_count / (rayon::current_num_threads() * 4)).clamp(64, 4096);
        let total_segments: Result<usize, hl7hippo_core::ParseError> = msgs
            .par_chunks(chunk_size)
            .map(|chunk| {
                let mut parser = Parser::with_mode(mode);
                let mut segs = 0usize;
                for &m in chunk {
                    let parsed = parser.parse(m)?;
                    segs += parsed.segment_count();
                }
                Ok(segs)
            })
            .try_reduce(|| 0usize, |a, b| Ok(a + b));
        total_segments.map(|segs| (msg_count, segs))
    })
    .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Parallel SIMD extraction of HL7 paths directly into a zero-copy Apache Arrow `ArrowBatch`.
///
/// Accepts either a raw multi-message `bytes`/`str` buffer OR a Python `list[bytes | str]`.
#[pyfunction]
#[pyo3(signature = (messages, paths, columns = None, strict = false))]
fn extract_arrow(
    py: Python<'_>,
    messages: &Bound<'_, PyAny>,
    paths: Vec<String>,
    columns: Option<Vec<String>>,
    strict: bool,
) -> PyResult<PyArrowBatch> {
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };

    let specs: Vec<ColumnSpec> = match columns {
        Some(cols) => {
            if cols.len() != paths.len() {
                return Err(PyValueError::new_err(
                    "`columns` and `paths` must have the same length",
                ));
            }
            cols.into_iter()
                .zip(paths.iter())
                .map(|(name, p)| ColumnSpec::named(name, p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| PyValueError::new_err(e.to_string()))?
        }
        None => paths
            .iter()
            .map(|p| ColumnSpec::from_path(p))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PyValueError::new_err(e.to_string()))?,
    };

    if let Ok(list) = messages.downcast::<PyList>() {
        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(list.len());
        for item in list.iter() {
            owned.push(extract_input_bytes(&item)?);
        }
        let batch = py
            .allow_threads(move || {
                let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
                extract_to_record_batch(&slices, &specs, mode)
            })
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyArrowBatch { batch })
    } else {
        let raw = extract_input_bytes(messages)?;
        let batch = py
            .allow_threads(move || {
                let slices = split_messages(&raw);
                extract_to_record_batch(&slices, &specs, mode)
            })
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyArrowBatch { batch })
    }
}

/// Memory-map an HL7 file on disk, extract columns in parallel, and write directly to Zstd Parquet.
#[pyfunction]
#[pyo3(signature = (hl7_path, parquet_path, paths, columns = None, strict = false))]
fn file_to_parquet(
    py: Python<'_>,
    hl7_path: String,
    parquet_path: String,
    paths: Vec<String>,
    columns: Option<Vec<String>>,
    strict: bool,
) -> PyResult<usize> {
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    let specs: Vec<ColumnSpec> = match columns {
        Some(cols) => {
            if cols.len() != paths.len() {
                return Err(PyValueError::new_err(
                    "`columns` and `paths` must have the same length",
                ));
            }
            cols.into_iter()
                .zip(paths.iter())
                .map(|(name, p)| ColumnSpec::named(name, p))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| PyValueError::new_err(e.to_string()))?
        }
        None => paths
            .iter()
            .map(|p| ColumnSpec::from_path(p))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PyValueError::new_err(e.to_string()))?,
    };

    py.allow_threads(move || archive_to_parquet(&hl7_path, &parquet_path, &specs, mode))
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Convert a single HL7 v2 message directly into a FHIR R4 or R5 Bundle JSON string.
#[pyfunction]
#[pyo3(signature = (data, version = "R4"))]
fn to_fhir_json(data: &Bound<'_, PyAny>, version: &str) -> PyResult<String> {
    let ver = parse_fhir_version(version)?;
    with_input_bytes(data, |bytes| {
        TLS_TAPE.with(|tcell| {
            let mut tape = tcell.borrow_mut();
            index_into_tape(bytes, ParseMode::Lenient, &mut tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let msg = Message::from_raw_and_tape(bytes, &tape);
            TLS_FHIR_BUF.with(|bcell| {
                let mut buf = bcell.borrow_mut();
                buf.clear();
                write_fhir_bundle_json(&msg, ver, &mut buf);
                // SAFETY: `write_fhir_bundle_json` only emits valid UTF-8.
                Ok(unsafe { std::str::from_utf8_unchecked(&buf) }.to_owned())
            })
        })
    })
}

/// Convert a multi-message HL7 buffer directly into Bulk FHIR NDJSON bytes in parallel (GIL released).
#[pyfunction]
#[pyo3(signature = (data, version = "R4"))]
fn batch_to_fhir_ndjson<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    version: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let ver = parse_fhir_version(version)?;
    let raw = extract_input_bytes(data)?;
    let out = py.allow_threads(move || {
        let msgs = split_messages(&raw);
        batch_v2_to_fhir_ndjson(&msgs, ver)
    });
    Ok(PyBytes::new(py, &out))
}

/// Convert a FHIR R4/R5 JSON resource or Bundle back into an HL7 v2.5.1 ER7 byte string.
#[pyfunction]
fn fhir_to_hl7<'py>(py: Python<'py>, data: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    with_input_bytes(data, |bytes| {
        let hl7 = fhir_json_to_hl7_v2(bytes).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &hl7))
    })
}

/// Validate a FHIR R4 or R5 JSON payload and return a dict `{valid, version, resource_type, issues}`.
#[pyfunction]
#[pyo3(signature = (data, version = "R4"))]
fn validate_fhir<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    version: &str,
) -> PyResult<Bound<'py, PyDict>> {
    let ver = parse_fhir_version(version)?;
    let report = with_input_bytes(data, |bytes| Ok(validate_fhir_json(bytes, ver)))?;
    let dict = PyDict::new(py);
    dict.set_item("valid", report.valid)?;
    dict.set_item("version", report.version.as_str())?;
    dict.set_item("resource_type", report.resource_type)?;
    let issues = PyList::empty(py);
    for iss in report.issues {
        let d = PyDict::new(py);
        d.set_item("severity", format!("{:?}", iss.severity).to_lowercase())?;
        d.set_item("path", iss.path)?;
        d.set_item("message", iss.message)?;
        issues.append(d)?;
    }
    dict.set_item("issues", issues)?;
    Ok(dict)
}

/// De-identify a single HL7 v2 message under HIPAA 45 CFR § 164.514(b)(2) Safe Harbor rules.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    data,
    replacement = "[REDACTED]",
    reference_year = 2026,
    suppress_age_over_89 = true,
    preserve_year_only = true,
    preserve_zip3 = true,
    redact_obx_narrative = false,
    redact_nte = true,
    pseudonym_key = None,
))]
fn safe_harbor<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    replacement: &str,
    reference_year: u16,
    suppress_age_over_89: bool,
    preserve_year_only: bool,
    preserve_zip3: bool,
    redact_obx_narrative: bool,
    redact_nte: bool,
    pseudonym_key: Option<&[u8]>,
) -> PyResult<Bound<'py, PyBytes>> {
    let cfg = build_safe_harbor_config(
        replacement,
        reference_year,
        suppress_age_over_89,
        preserve_year_only,
        preserve_zip3,
        redact_obx_narrative,
        redact_nte,
        pseudonym_key,
    )?;
    with_input_bytes(data, |bytes| {
        TLS_TAPE.with(|tcell| {
            let mut tape = tcell.borrow_mut();
            index_into_tape(bytes, ParseMode::Lenient, &mut tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let msg = Message::from_raw_and_tape(bytes, &tape);
            TLS_SH_BUF.with(|bcell| {
                let mut buf = bcell.borrow_mut();
                let _ = redact_safe_harbor_into(&msg, &cfg, &mut buf);
                Ok(PyBytes::new(py, &buf))
            })
        })
    })
}

/// De-identify a single HL7 v2 message under HIPAA Safe Harbor rules, returning `(bytes, audit_dict)`.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    data,
    replacement = "[REDACTED]",
    reference_year = 2026,
    suppress_age_over_89 = true,
    preserve_year_only = true,
    preserve_zip3 = true,
    redact_obx_narrative = false,
    redact_nte = true,
    pseudonym_key = None,
))]
fn safe_harbor_with_audit<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    replacement: &str,
    reference_year: u16,
    suppress_age_over_89: bool,
    preserve_year_only: bool,
    preserve_zip3: bool,
    redact_obx_narrative: bool,
    redact_nte: bool,
    pseudonym_key: Option<&[u8]>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let cfg = build_safe_harbor_config(
        replacement,
        reference_year,
        suppress_age_over_89,
        preserve_year_only,
        preserve_zip3,
        redact_obx_narrative,
        redact_nte,
        pseudonym_key,
    )?;
    with_input_bytes(data, |bytes| {
        TLS_TAPE.with(|tcell| {
            let mut tape = tcell.borrow_mut();
            index_into_tape(bytes, ParseMode::Lenient, &mut tape)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let msg = Message::from_raw_and_tape(bytes, &tape);
            TLS_SH_BUF.with(|bcell| {
                let mut buf = bcell.borrow_mut();
                let audit = redact_safe_harbor_into(&msg, &cfg, &mut buf);
                Ok((PyBytes::new(py, &buf), audit_to_pydict(py, audit)?))
            })
        })
    })
}

/// Parallel Rayon HIPAA Safe Harbor de-identification over a multi-message buffer (GIL released).
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    data,
    replacement = "[REDACTED]",
    reference_year = 2026,
    suppress_age_over_89 = true,
    preserve_year_only = true,
    preserve_zip3 = true,
    redact_obx_narrative = false,
    redact_nte = true,
    pseudonym_key = None,
    strict = false,
))]
fn batch_safe_harbor<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    replacement: &str,
    reference_year: u16,
    suppress_age_over_89: bool,
    preserve_year_only: bool,
    preserve_zip3: bool,
    redact_obx_narrative: bool,
    redact_nte: bool,
    pseudonym_key: Option<&[u8]>,
    strict: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let cfg = build_safe_harbor_config(
        replacement,
        reference_year,
        suppress_age_over_89,
        preserve_year_only,
        preserve_zip3,
        redact_obx_narrative,
        redact_nte,
        pseudonym_key,
    )?;
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    let raw = extract_input_bytes(data)?;
    let (out, audit) = py
        .allow_threads(move || batch_redact_safe_harbor(&raw, mode, &cfg))
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &out), audit_to_pydict(py, audit)?))
}

/// Wrap raw HL7 payload bytes in an MLLP frame (`0x0B ... 0x1C 0x0D`).
#[pyfunction]
fn mllp_frame<'py>(py: Python<'py>, payload: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    with_input_bytes(payload, |bytes| Ok(PyBytes::new(py, &frame(bytes))))
}

/// Report the active SIMD backend (`aarch64-neon-64B`, `x86_64-avx2-64B`, etc.).
#[pyfunction]
fn simd_backend() -> &'static str {
    simd_backend_name()
}

#[pymodule]
fn _hl7hippo(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_class::<PyMessage>()?;
    m.add_class::<PyParser>()?;
    m.add_class::<PyHeader>()?;
    m.add_class::<PyArrowBatch>()?;
    m.add_class::<PyMllpDecoder>()?;
    m.add_class::<PyHeaderRouter>()?;

    m.add_function(wrap_pyfunction!(parse, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_header, m)?)?;
    m.add_function(wrap_pyfunction!(py_split_messages, m)?)?;
    m.add_function(wrap_pyfunction!(parse_batch_count, m)?)?;
    m.add_function(wrap_pyfunction!(extract_arrow, m)?)?;
    m.add_function(wrap_pyfunction!(file_to_parquet, m)?)?;
    m.add_function(wrap_pyfunction!(to_fhir_json, m)?)?;
    m.add_function(wrap_pyfunction!(batch_to_fhir_ndjson, m)?)?;
    m.add_function(wrap_pyfunction!(fhir_to_hl7, m)?)?;
    m.add_function(wrap_pyfunction!(validate_fhir, m)?)?;
    m.add_function(wrap_pyfunction!(safe_harbor, m)?)?;
    m.add_function(wrap_pyfunction!(safe_harbor_with_audit, m)?)?;
    m.add_function(wrap_pyfunction!(batch_safe_harbor, m)?)?;
    m.add_function(wrap_pyfunction!(mllp_frame, m)?)?;
    m.add_function(wrap_pyfunction!(simd_backend, m)?)?;
    Ok(())
}
