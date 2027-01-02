//! PyO3 Python extension module for `hl7hippo`.

use std::cell::RefCell;
use std::ffi::CString;

use arrow_array::ffi_stream::FFI_ArrowArrayStream;
use arrow_array::{
    Array, Int64Array, RecordBatch, RecordBatchReader, StringArray, StructArray, UInt32Array,
    UInt64Array,
};
use arrow_data::ffi::FFI_ArrowArray;
use arrow_schema::ffi::FFI_ArrowSchema;
use arrow_schema::{ArrowError, SchemaRef};
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyCapsule, PyDict, PyList, PyString, PyTuple};

use hl7hippo_arrow::{
    ColumnSpec, WriteMode, archive_to_parquet, extract_to_record_batch,
    extract_tokenized_to_record_batch, postgres_table_ddl, vault_records_to_record_batch,
    write_delta, write_iceberg, write_json, write_ndjson, write_parquet, write_postgres,
    write_postgres_tls,
};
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
use hl7hippo_mllp::{
    HeaderRouter, HttpsClient, MllpStreamDecoder, MllpTlsClient, PqTlsClientConfig,
    PqTlsServerConfig, RouteRule, SecurityProfile, TlsSessionAttestation, frame,
};
use hl7hippo_vault::{
    InMemoryVault, PostgresVault, PqEnvelope, PqKemKeypair, PqKemPublicKey, PqSigningKeypair,
    PqVerifyingKey, ReIdAuditReceipt, ReIdContext, ReplayWindow, TokenVaultStore,
    TokenizationSchema, TokenizeAudit, detokenize_hl7, open_pq_envelope,
    postgres_governed_view_ddl, postgres_vault_ddl, seal_pq_envelope, tokenize_hl7,
};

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

    /// Write directly to a UTF-8 JSON array file (`[{...}, ...]`) from Rust (GIL released).
    pub fn to_json(&self, py: Python<'_>, path: &str) -> PyResult<()> {
        let batch = self.batch.clone();
        let path_owned = path.to_string();
        py.allow_threads(move || write_json(&batch, &path_owned))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Write directly to newline-delimited JSON (NDJSON / JSONL) from Rust (GIL released).
    pub fn to_ndjson(&self, py: Python<'_>, path: &str) -> PyResult<()> {
        let batch = self.batch.clone();
        let path_owned = path.to_string();
        py.allow_threads(move || write_ndjson(&batch, &path_owned))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Write directly to a spec-compliant Delta Lake table directory (`mode`: `"append"` or `"overwrite"`).
    #[pyo3(signature = (table_dir, mode = "append"))]
    pub fn to_delta<'py>(
        &self,
        py: Python<'py>,
        table_dir: &str,
        mode: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let wmode = parse_write_mode(mode)?;
        let batch = self.batch.clone();
        let dir = table_dir.to_string();
        let commit = py
            .allow_threads(move || write_delta(&batch, &dir, wmode))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let d = PyDict::new(py);
        d.set_item("table_dir", commit.table_dir.to_string_lossy().to_string())?;
        d.set_item("version", commit.version)?;
        d.set_item("data_file", commit.data_file)?;
        d.set_item("num_rows", commit.num_rows)?;
        d.set_item("file_size_bytes", commit.file_size_bytes)?;
        Ok(d)
    }

    /// Write directly to a spec-compliant Apache Iceberg v2 table directory (`mode`: `"append"` or `"overwrite"`).
    #[pyo3(signature = (table_dir, mode = "append"))]
    pub fn to_iceberg<'py>(
        &self,
        py: Python<'py>,
        table_dir: &str,
        mode: &str,
    ) -> PyResult<Bound<'py, PyDict>> {
        let wmode = parse_write_mode(mode)?;
        let batch = self.batch.clone();
        let dir = table_dir.to_string();
        let commit = py
            .allow_threads(move || write_iceberg(&batch, &dir, wmode))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let d = PyDict::new(py);
        d.set_item("table_dir", commit.table_dir.to_string_lossy().to_string())?;
        d.set_item("metadata_version", commit.metadata_version)?;
        d.set_item("snapshot_id", commit.snapshot_id)?;
        d.set_item("metadata_file", commit.metadata_file.to_string_lossy().to_string())?;
        d.set_item("data_file", commit.data_file.to_string_lossy().to_string())?;
        d.set_item("num_rows", commit.num_rows)?;
        d.set_item("file_size_bytes", commit.file_size_bytes)?;
        Ok(d)
    }

    /// Stream rows directly into a PostgreSQL table via `COPY ... FROM STDIN (FORMAT csv)`.
    #[pyo3(signature = (conn_url, table_name, create_table = true))]
    pub fn to_postgres(
        &self,
        py: Python<'_>,
        conn_url: &str,
        table_name: &str,
        create_table: bool,
    ) -> PyResult<usize> {
        let batch = self.batch.clone();
        let url = conn_url.to_string();
        let tbl = table_name.to_string();
        py.allow_threads(move || write_postgres(&batch, &url, &tbl, create_table))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Stream rows into PostgreSQL over hardened **Post-Quantum TLS 1.3** (`X25519MLKEM768` + mTLS).
    #[pyo3(signature = (conn_url, table_name, tls_config, create_table = true))]
    pub fn to_postgres_tls(
        &self,
        py: Python<'_>,
        conn_url: &str,
        table_name: &str,
        tls_config: &PyPqTlsClientConfig,
        create_table: bool,
    ) -> PyResult<usize> {
        let batch = self.batch.clone();
        let url = conn_url.to_string();
        let tbl = table_name.to_string();
        let cfg = tls_config.inner.clone();
        py.allow_threads(move || write_postgres_tls(&batch, &url, &tbl, create_table, cfg))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Return the safe `CREATE TABLE IF NOT EXISTS` PostgreSQL DDL matching this Arrow batch schema.
    pub fn postgres_ddl(&self, table_name: &str) -> PyResult<String> {
        postgres_table_ddl(self.batch.schema().as_ref(), table_name)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Materialize into a Python dict of `{column_name: list[str | int | None]}`.
    pub fn to_pydict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        let schema = self.batch.schema();
        for (ci, field) in schema.fields().iter().enumerate() {
            let col = self.batch.column(ci);
            if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
                let mut vals: Vec<Option<&str>> = Vec::with_capacity(arr.len());
                for i in 0..arr.len() {
                    vals.push(if arr.is_null(i) { None } else { Some(arr.value(i)) });
                }
                dict.set_item(field.name(), vals)?;
            } else if let Some(arr) = col.as_any().downcast_ref::<UInt32Array>() {
                let mut vals: Vec<Option<u32>> = Vec::with_capacity(arr.len());
                for i in 0..arr.len() {
                    vals.push(if arr.is_null(i) { None } else { Some(arr.value(i)) });
                }
                dict.set_item(field.name(), vals)?;
            } else if let Some(arr) = col.as_any().downcast_ref::<UInt64Array>() {
                let mut vals: Vec<Option<u64>> = Vec::with_capacity(arr.len());
                for i in 0..arr.len() {
                    vals.push(if arr.is_null(i) { None } else { Some(arr.value(i)) });
                }
                dict.set_item(field.name(), vals)?;
            } else if let Some(arr) = col.as_any().downcast_ref::<Int64Array>() {
                let mut vals: Vec<Option<i64>> = Vec::with_capacity(arr.len());
                for i in 0..arr.len() {
                    vals.push(if arr.is_null(i) { None } else { Some(arr.value(i)) });
                }
                dict.set_item(field.name(), vals)?;
            } else {
                return Err(PyRuntimeError::new_err(format!(
                    "unsupported Arrow column type for to_pydict: {:?}",
                    field.data_type()
                )));
            }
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

fn parse_write_mode(mode: &str) -> PyResult<WriteMode> {
    match mode.to_ascii_lowercase().as_str() {
        "append" => Ok(WriteMode::Append),
        "overwrite" => Ok(WriteMode::Overwrite),
        _ => Err(PyValueError::new_err(format!(
            "unsupported write mode `{mode}` (expected 'append' or 'overwrite')"
        ))),
    }
}

fn build_tokenization_schema(
    granularity: &str,
    safe_harbor: bool,
    reference_year: u16,
    extra_fields: Option<Vec<(String, String, String)>>,
) -> PyResult<TokenizationSchema> {
    let mut schema = match granularity.to_ascii_lowercase().as_str() {
        "entity" | "hybrid" | "clinical" => TokenizationSchema::hl7_clinical_default(),
        "field" => TokenizationSchema::field_level_default(),
        _ => {
            return Err(PyValueError::new_err(format!(
                "unsupported granularity `{granularity}` (expected 'entity' or 'field')"
            )));
        }
    };
    schema.apply_safe_harbor_generalization = safe_harbor;
    schema.reference_year = reference_year;
    if let Some(extras) = extra_fields {
        for (name, path, prefix) in extras {
            schema = schema.with_field_rule(name, path, prefix);
        }
    }
    schema
        .validate()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(schema)
}

fn tokenize_audit_to_pydict<'py>(
    py: Python<'py>,
    audit: TokenizeAudit,
) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("messages_processed", audit.messages_processed)?;
    d.set_item("entities_tokenized", audit.entities_tokenized)?;
    d.set_item("fields_tokenized", audit.fields_tokenized)?;
    d.set_item("tokens_created", audit.tokens_created)?;
    d.set_item("tokens_reused", audit.tokens_reused)?;
    d.set_item("dates_generalized", audit.dates_generalized)?;
    d.set_item("zips_generalized", audit.zips_generalized)?;
    d.set_item("fields_redacted", audit.fields_redacted)?;
    Ok(d)
}

fn receipt_to_pydict<'py>(py: Python<'py>, r: &ReIdAuditReceipt) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("receipt_id", &r.receipt_id)?;
    d.set_item("timestamp_epoch_ms", r.timestamp_epoch_ms)?;
    d.set_item("tenant_id", &r.tenant_id)?;
    d.set_item("actor", &r.actor)?;
    d.set_item("purpose", &r.purpose)?;
    d.set_item("tokens_accessed", &r.tokens_accessed)?;
    d.set_item("record_count", r.record_count)?;
    d.set_item("signer_key_id", &r.signer_key_id)?;
    d.set_item("signature_algorithm", &r.signature_algorithm)?;
    d.set_item("ml_dsa_65_sig_hex", &r.ml_dsa_65_sig_hex)?;
    d.set_item("ed25519_sig_hex", &r.ed25519_sig_hex)?;
    Ok(d)
}

fn pydict_to_receipt(d: &Bound<'_, PyDict>) -> PyResult<ReIdAuditReceipt> {
    let get_str = |k: &str| -> PyResult<String> {
        d.get_item(k)?
            .ok_or_else(|| PyKeyError::new_err(format!("missing receipt key `{k}`")))?
            .extract()
    };
    let ts: u64 = d
        .get_item("timestamp_epoch_ms")?
        .ok_or_else(|| PyKeyError::new_err("missing `timestamp_epoch_ms`"))?
        .extract()?;
    let tokens: Vec<String> = d
        .get_item("tokens_accessed")?
        .ok_or_else(|| PyKeyError::new_err("missing `tokens_accessed`"))?
        .extract()?;
    let rc: usize = d
        .get_item("record_count")?
        .ok_or_else(|| PyKeyError::new_err("missing `record_count`"))?
        .extract()?;
    Ok(ReIdAuditReceipt {
        receipt_id: get_str("receipt_id")?,
        timestamp_epoch_ms: ts,
        tenant_id: get_str("tenant_id")?,
        actor: get_str("actor")?,
        purpose: get_str("purpose")?,
        tokens_accessed: tokens,
        record_count: rc,
        signer_key_id: get_str("signer_key_id")?,
        signature_algorithm: get_str("signature_algorithm")?,
        ml_dsa_65_sig_hex: get_str("ml_dsa_65_sig_hex")?,
        ed25519_sig_hex: get_str("ed25519_sig_hex")?,
    })
}

/// Post-Quantum PII Tokenization Vault (ML-KEM-1024 + X25519 KEK, AES-256-GCM-SIV,
/// HMAC-SHA3-256 blind index, ML-DSA-65 + Ed25519 signed audit receipts).
///
/// Uses an in-memory encrypted store by default, or connects directly to PostgreSQL
/// when `postgres_url` is provided.
#[pyclass(name = "TokenVault")]
pub struct PyTokenVault {
    store: Box<dyn TokenVaultStore>,
    kek_public_json: String,
    verifying_key_json: String,
}

#[pymethods]
impl PyTokenVault {
    #[new]
    #[pyo3(signature = (postgres_url = None, schema_name = "vault", init_schema = true, tls_config = None))]
    pub fn new(
        postgres_url: Option<&str>,
        schema_name: &str,
        init_schema: bool,
        tls_config: Option<&PyPqTlsClientConfig>,
    ) -> PyResult<Self> {
        let kek = PqKemKeypair::generate().map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let signing =
            PqSigningKeypair::generate().map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let kek_public_json = serde_json::to_string(&kek.public_key())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let verifying_key_json = serde_json::to_string(&signing.verifying_key())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;

        let store: Box<dyn TokenVaultStore> = match (postgres_url, tls_config) {
            (Some(url), Some(tls)) => Box::new(
                PostgresVault::connect_tls(
                    url,
                    schema_name,
                    kek,
                    signing,
                    init_schema,
                    tls.inner.clone(),
                )
                .map_err(|e| PyRuntimeError::new_err(e.to_string()))?,
            ),
            (Some(url), None) => Box::new(
                PostgresVault::connect(url, schema_name, kek, signing, init_schema)
                    .map_err(|e| PyRuntimeError::new_err(e.to_string()))?,
            ),
            (None, _) => Box::new(InMemoryVault::new(kek, signing)),
        };

        Ok(Self {
            store,
            kek_public_json,
            verifying_key_json,
        })
    }

    /// JSON representation of the hybrid FIPS 203 ML-KEM-1024 + X25519 public KEK.
    pub fn kek_public_key_json(&self) -> &str {
        &self.kek_public_json
    }

    /// JSON representation of the hybrid FIPS 204 ML-DSA-65 + Ed25519 audit verifying key.
    pub fn audit_verifying_key_json(&self) -> &str {
        &self.verifying_key_json
    }

    /// Verify BOTH the FIPS 204 ML-DSA-65 and Ed25519 signatures on a re-identification receipt.
    pub fn verify_receipt(&self, receipt: &Bound<'_, PyDict>) -> PyResult<bool> {
        let parsed = pydict_to_receipt(receipt)?;
        self.store
            .audit_verifying_key()
            .verify_receipt(&parsed)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Export all encrypted vault records for `tenant_id` as an `ArrowBatch`
    /// (writable directly to Parquet, Iceberg, Delta Lake, JSON/NDJSON, or PostgreSQL).
    pub fn export_vault_batch(&self, tenant_id: &str) -> PyResult<PyArrowBatch> {
        let records = self
            .store
            .export_encrypted_records(tenant_id)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let batch = vault_records_to_record_batch(&records)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyArrowBatch { batch })
    }

    /// Return production PostgreSQL DDL for the vault tables and Row-Level Security policies.
    #[staticmethod]
    #[pyo3(signature = (schema_name = "vault"))]
    pub fn postgres_ddl(schema_name: &str) -> PyResult<String> {
        postgres_vault_ddl(schema_name).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Return governed PostgreSQL view DDL joining a tokenized analytical table with the vault.
    #[staticmethod]
    #[pyo3(signature = (view_schema, view_name, analytical_schema, analytical_table, vault_schema = "vault", token_column = "patient_token"))]
    pub fn governed_view_ddl(
        view_schema: &str,
        view_name: &str,
        analytical_schema: &str,
        analytical_table: &str,
        vault_schema: &str,
        token_column: &str,
    ) -> PyResult<String> {
        postgres_governed_view_ddl(
            view_schema,
            view_name,
            analytical_schema,
            analytical_table,
            vault_schema,
            token_column,
        )
        .map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

/// Tokenize a single HL7 v2 message into `(tokenized_bytes, info_dict)` using a post-quantum `TokenVault`.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    data,
    vault,
    tenant_id,
    granularity = "entity",
    safe_harbor = true,
    reference_year = 2027,
    extra_fields = None,
    strict = false,
))]
fn tokenize<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    vault: &PyTokenVault,
    tenant_id: &str,
    granularity: &str,
    safe_harbor: bool,
    reference_year: u16,
    extra_fields: Option<Vec<(String, String, String)>>,
    strict: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let schema = build_tokenization_schema(granularity, safe_harbor, reference_year, extra_fields)?;
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    let res = with_input_bytes(data, |bytes| {
        tokenize_hl7(bytes, tenant_id, &schema, vault.store.as_ref(), mode)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    })?;

    let info = PyDict::new(py);
    let ent_dict = PyDict::new(py);
    for (k, v) in res.entity_tokens {
        ent_dict.set_item(k, v)?;
    }
    let fld_dict = PyDict::new(py);
    for (k, v) in res.field_tokens {
        fld_dict.set_item(k, v)?;
    }
    info.set_item("entity_tokens", ent_dict)?;
    info.set_item("field_tokens", fld_dict)?;
    info.set_item("audit", tokenize_audit_to_pydict(py, res.audit)?)?;
    Ok((PyBytes::new(py, &res.tokenized_hl7), info))
}

/// Governed re-identification: restore PHI for an authorized tenant and emit a post-quantum signed audit receipt.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    tokenized_data,
    vault,
    tenant_id,
    actor,
    purpose,
    granularity = "entity",
    extra_fields = None,
    strict = false,
))]
fn detokenize<'py>(
    py: Python<'py>,
    tokenized_data: &Bound<'py, PyAny>,
    vault: &PyTokenVault,
    tenant_id: &str,
    actor: &str,
    purpose: &str,
    granularity: &str,
    extra_fields: Option<Vec<(String, String, String)>>,
    strict: bool,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
    let schema = build_tokenization_schema(granularity, false, 2027, extra_fields)?;
    let mode = if strict {
        ParseMode::Strict
    } else {
        ParseMode::Lenient
    };
    let ctx = ReIdContext {
        tenant_id: tenant_id.to_string(),
        actor: actor.to_string(),
        purpose: purpose.to_string(),
    };
    let res = with_input_bytes(tokenized_data, |bytes| {
        detokenize_hl7(bytes, &ctx, &schema, vault.store.as_ref(), mode)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    })?;
    Ok((
        PyBytes::new(py, &res.restored_hl7),
        receipt_to_pydict(py, &res.receipt)?,
    ))
}

/// Split-sink tokenized extraction returning `(analytical_batch, vault_batch, audit_dict)`.
///
/// Both returned `ArrowBatch` objects can be written directly to Parquet, Apache Iceberg,
/// Delta Lake, JSON, NDJSON, Polars, PyArrow, DuckDB, or PostgreSQL.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    messages,
    vault,
    tenant_id,
    paths,
    columns = None,
    granularity = "entity",
    safe_harbor = true,
    reference_year = 2027,
    extra_fields = None,
    strict = false,
))]
fn extract_tokenized<'py>(
    py: Python<'py>,
    messages: &Bound<'py, PyAny>,
    vault: &PyTokenVault,
    tenant_id: &str,
    paths: Vec<String>,
    columns: Option<Vec<String>>,
    granularity: &str,
    safe_harbor: bool,
    reference_year: u16,
    extra_fields: Option<Vec<(String, String, String)>>,
    strict: bool,
) -> PyResult<(PyArrowBatch, PyArrowBatch, Bound<'py, PyDict>)> {
    let schema = build_tokenization_schema(granularity, safe_harbor, reference_year, extra_fields)?;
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

    let split = if let Ok(list) = messages.downcast::<PyList>() {
        let mut owned: Vec<Vec<u8>> = Vec::with_capacity(list.len());
        for item in list.iter() {
            owned.push(extract_input_bytes(&item)?);
        }
        let slices: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
        extract_tokenized_to_record_batch(&slices, tenant_id, &schema, vault.store.as_ref(), &specs, mode)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
    } else {
        let raw = extract_input_bytes(messages)?;
        let slices = split_messages(&raw);
        extract_tokenized_to_record_batch(&slices, tenant_id, &schema, vault.store.as_ref(), &specs, mode)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?
    };

    let audit = tokenize_audit_to_pydict(py, split.audit)?;
    Ok((
        PyArrowBatch {
            batch: split.analytical_batch,
        },
        PyArrowBatch {
            batch: split.vault_batch,
        },
        audit,
    ))
}

fn parse_security_profile(name: &str) -> PyResult<SecurityProfile> {
    SecurityProfile::from_name(name).ok_or_else(|| {
        PyValueError::new_err(format!(
            "unsupported security profile `{name}` (expected 'cnsa2_strict', 'pq_strict', or 'pq_hybrid')"
        ))
    })
}

fn attestation_to_pydict<'py>(
    py: Python<'py>,
    att: &TlsSessionAttestation,
) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("profile", att.profile.as_str())?;
    d.set_item("protocol_version", att.protocol_version.as_str())?;
    d.set_item("kx_group", att.kx_group.as_str())?;
    d.set_item("cipher_suite", att.cipher_suite.as_str())?;
    d.set_item("is_post_quantum", att.is_post_quantum)?;
    d.set_item("is_cnsa2_compliant", att.is_cnsa2_compliant)?;
    d.set_item("peer_cert_count", att.peer_cert_count)?;
    d.set_item("peer_cert_sha256_hex", att.peer_cert_sha256_hex.as_deref())?;
    Ok(d)
}

/// Hardened Post-Quantum TLS 1.3 client configuration (for MLLPS, HTTPS, and PostgreSQL).
#[pyclass(name = "PqTlsClientConfig")]
#[derive(Clone)]
pub struct PyPqTlsClientConfig {
    inner: PqTlsClientConfig,
}

#[pymethods]
impl PyPqTlsClientConfig {
    #[new]
    #[pyo3(signature = (
        root_ca_pem,
        profile = "pq_strict",
        client_cert_pem = None,
        client_key_pem = None,
        pin_cert_sha256_hex = None,
    ))]
    pub fn new(
        root_ca_pem: &[u8],
        profile: &str,
        client_cert_pem: Option<&[u8]>,
        client_key_pem: Option<&[u8]>,
        pin_cert_sha256_hex: Option<Vec<String>>,
    ) -> PyResult<Self> {
        let prof = parse_security_profile(profile)?;
        let mut builder = PqTlsClientConfig::builder(prof, root_ca_pem);
        match (client_cert_pem, client_key_pem) {
            (Some(c), Some(k)) => builder = builder.with_client_identity_pem(c, k),
            (None, None) => {}
            _ => {
                return Err(PyValueError::new_err(
                    "client_cert_pem and client_key_pem must be provided together",
                ));
            }
        }
        if let Some(pins) = pin_cert_sha256_hex {
            for p in pins {
                builder = builder
                    .pin_cert_sha256_hex(&p)
                    .map_err(|e| PyValueError::new_err(e.to_string()))?;
            }
        }
        let inner = builder
            .build()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    #[getter]
    pub fn profile(&self) -> &'static str {
        self.inner.profile().as_str()
    }

    #[getter]
    pub fn has_client_auth(&self) -> bool {
        self.inner.has_client_auth()
    }
}

/// Hardened Post-Quantum TLS 1.3 server configuration (for MLLPS & HTTPS listeners).
#[pyclass(name = "PqTlsServerConfig")]
#[derive(Clone)]
pub struct PyPqTlsServerConfig {
    inner: PqTlsServerConfig,
}

#[pymethods]
impl PyPqTlsServerConfig {
    #[new]
    #[pyo3(signature = (
        server_cert_pem,
        server_key_pem,
        profile = "pq_strict",
        client_ca_pem = None,
        require_client_auth = true,
    ))]
    pub fn new(
        server_cert_pem: &[u8],
        server_key_pem: &[u8],
        profile: &str,
        client_ca_pem: Option<&[u8]>,
        require_client_auth: bool,
    ) -> PyResult<Self> {
        let prof = parse_security_profile(profile)?;
        let mut builder =
            PqTlsServerConfig::builder(prof, server_cert_pem, server_key_pem)
                .require_client_auth(require_client_auth);
        if let Some(ca) = client_ca_pem {
            builder = builder.with_client_ca_pem(ca);
        }
        let inner = builder
            .build()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    #[getter]
    pub fn profile(&self) -> &'static str {
        self.inner.profile().as_str()
    }

    #[getter]
    pub fn require_client_auth(&self) -> bool {
        self.inner.require_client_auth()
    }
}

/// Synchronous MLLPS client over PQ-TLS 1.3 (`X25519MLKEM768` + mTLS + fail-closed attestation).
#[pyclass(name = "MllpTlsClient")]
pub struct PyMllpTlsClient {
    inner: MllpTlsClient,
}

#[pymethods]
impl PyMllpTlsClient {
    #[new]
    pub fn connect(
        py: Python<'_>,
        addr: &str,
        server_name: &str,
        tls_config: &PyPqTlsClientConfig,
    ) -> PyResult<Self> {
        let a = addr.to_string();
        let sni = server_name.to_string();
        let cfg = tls_config.inner.clone();
        let inner = py
            .allow_threads(move || MllpTlsClient::connect(a, &sni, &cfg))
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Return cryptographic attestation dict for this active TLS 1.3 session.
    pub fn attestation<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        attestation_to_pydict(py, self.inner.attestation())
    }

    /// Send an HL7 message over the PQ-TLS 1.3 MLLP tunnel and return the ACK bytes.
    pub fn send_and_recv<'py>(
        &mut self,
        py: Python<'py>,
        payload: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw = extract_input_bytes(payload)?;
        let ack = self
            .inner
            .send_and_recv(&raw)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ack))
    }
}

/// Hardened Post-Quantum TLS 1.3 HTTPS client for HL7 v2, FHIR R4/R5, and PQ Envelopes.
#[pyclass(name = "HttpsClient")]
pub struct PyHttpsClient {
    inner: HttpsClient,
}

#[pymethods]
impl PyHttpsClient {
    #[new]
    pub fn new(tls_config: &PyPqTlsClientConfig) -> Self {
        Self {
            inner: HttpsClient::new(tls_config.inner.clone()),
        }
    }

    /// POST a payload over an attested PQ-TLS 1.3 session, returning `(status, body_bytes, attestation_dict)`.
    pub fn post<'py>(
        &self,
        py: Python<'py>,
        addr: &str,
        server_name: &str,
        path: &str,
        content_type: &str,
        body: &Bound<'py, PyAny>,
    ) -> PyResult<(u16, Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
        let raw = extract_input_bytes(body)?;
        let resp = self
            .inner
            .post(addr, server_name, path, content_type, &raw)
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let att = resp
            .attestation
            .as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("missing TLS attestation"))?;
        Ok((
            resp.status,
            PyBytes::new(py, &resp.body),
            attestation_to_pydict(py, att)?,
        ))
    }

    /// POST a raw HL7 v2 payload (`Content-Type: application/hl7-v2`).
    pub fn post_hl7<'py>(
        &self,
        py: Python<'py>,
        addr: &str,
        server_name: &str,
        path: &str,
        hl7: &Bound<'py, PyAny>,
    ) -> PyResult<(u16, Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
        self.post(py, addr, server_name, path, hl7hippo_mllp::CONTENT_TYPE_HL7_V2, hl7)
    }

    /// POST a FHIR R4/R5 JSON payload (`Content-Type: application/fhir+json`).
    pub fn post_fhir<'py>(
        &self,
        py: Python<'py>,
        addr: &str,
        server_name: &str,
        path: &str,
        fhir_json: &Bound<'py, PyAny>,
    ) -> PyResult<(u16, Bound<'py, PyBytes>, Bound<'py, PyDict>)> {
        self.post(
            py,
            addr,
            server_name,
            path,
            hl7hippo_mllp::CONTENT_TYPE_FHIR_JSON,
            fhir_json,
        )
    }
}

/// Formally verified 64-message sliding anti-replay window for Layer-7 Post-Quantum Envelopes.
#[pyclass(name = "ReplayWindow")]
pub struct PyReplayWindow {
    inner: ReplayWindow,
}

#[pymethods]
impl PyReplayWindow {
    #[new]
    pub fn new() -> Self {
        Self {
            inner: ReplayWindow::new(),
        }
    }

    #[getter]
    pub fn highest_seq(&self) -> u64 {
        self.inner.highest_seq()
    }

    /// Check and atomically record `seq_no`, raising `ValueError` on replay, zero, or stale seq.
    pub fn check_and_record(&mut self, seq_no: u64) -> PyResult<()> {
        self.inner
            .check_and_record(seq_no)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

/// End-to-End Post-Quantum Cryptographic Endpoint (FIPS 203 ML-KEM-1024 + X25519
/// & FIPS 204 ML-DSA-65 + Ed25519) for Layer-7 Encrypt-then-Sign HL7/FHIR envelopes.
#[pyclass(name = "PqEndpoint")]
pub struct PyPqEndpoint {
    kek: PqKemKeypair,
    signing: PqSigningKeypair,
}

#[pymethods]
impl PyPqEndpoint {
    #[new]
    pub fn generate() -> PyResult<Self> {
        let kek = PqKemKeypair::generate().map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        let signing =
            PqSigningKeypair::generate().map_err(|e| PyRuntimeError::new_err(e.to_string()))?;
        Ok(Self { kek, signing })
    }

    /// Export this endpoint's public **ML-KEM-1024 + X25519** encapsulation key as JSON.
    pub fn kem_public_key_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.kek.public_key())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Export this endpoint's public **ML-DSA-65 + Ed25519** verifying key as JSON.
    pub fn verifying_key_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.signing.verifying_key())
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Seal a payload for `recipient_kem_public_key_json` into a signed+encrypted JSON PQ envelope.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        tenant_id,
        sender_id,
        recipient_id,
        seq_no,
        recipient_kem_public_key_json,
        payload,
        content_type = "application/hl7-v2",
        timestamp_epoch_ms = 0,
    ))]
    pub fn seal(
        &self,
        tenant_id: &str,
        sender_id: &str,
        recipient_id: &str,
        seq_no: u64,
        recipient_kem_public_key_json: &str,
        payload: &Bound<'_, PyAny>,
        content_type: &str,
        timestamp_epoch_ms: u64,
    ) -> PyResult<String> {
        let recip_pk: PqKemPublicKey = serde_json::from_str(recipient_kem_public_key_json)
            .map_err(|e| PyValueError::new_err(format!("invalid recipient KEM public key JSON: {e}")))?;
        let env = with_input_bytes(payload, |bytes| {
            seal_pq_envelope(
                tenant_id,
                sender_id,
                recipient_id,
                content_type,
                seq_no,
                timestamp_epoch_ms,
                &recip_pk,
                &self.signing,
                bytes,
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))
        })?;
        env.to_json()
            .map_err(|e| PyRuntimeError::new_err(e.to_string()))
    }

    /// Verify ML-DSA-65 + Ed25519 signatures, check optional `replay_window`, decapsulate
    /// ML-KEM-1024 + X25519, and decrypt AES-256-GCM-SIV payload bytes.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        envelope_json,
        expected_tenant_id,
        expected_sender_id,
        expected_recipient_id,
        sender_verifying_key_json,
        replay_window = None,
    ))]
    pub fn open<'py>(
        &self,
        py: Python<'py>,
        envelope_json: &str,
        expected_tenant_id: &str,
        expected_sender_id: &str,
        expected_recipient_id: &str,
        sender_verifying_key_json: &str,
        mut replay_window: Option<PyRefMut<'_, PyReplayWindow>>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let env = PqEnvelope::from_json(envelope_json)
            .map_err(|e| PyValueError::new_err(format!("invalid PQ envelope JSON: {e}")))?;
        let sender_vk: PqVerifyingKey = serde_json::from_str(sender_verifying_key_json)
            .map_err(|e| PyValueError::new_err(format!("invalid sender verifying key JSON: {e}")))?;
        let win_opt = replay_window.as_deref_mut().map(|w| &mut w.inner);
        let pt = open_pq_envelope(
            &env,
            expected_tenant_id,
            expected_sender_id,
            expected_recipient_id,
            &self.kek,
            &sender_vk,
            win_opt,
        )
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt))
    }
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
    m.add_class::<PyTokenVault>()?;
    m.add_class::<PyPqTlsClientConfig>()?;
    m.add_class::<PyPqTlsServerConfig>()?;
    m.add_class::<PyMllpTlsClient>()?;
    m.add_class::<PyHttpsClient>()?;
    m.add_class::<PyReplayWindow>()?;
    m.add_class::<PyPqEndpoint>()?;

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
    m.add_function(wrap_pyfunction!(tokenize, m)?)?;
    m.add_function(wrap_pyfunction!(detokenize, m)?)?;
    m.add_function(wrap_pyfunction!(extract_tokenized, m)?)?;
    Ok(())
}
