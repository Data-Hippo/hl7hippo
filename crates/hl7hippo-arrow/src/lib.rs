//! `hl7hippo-arrow`: Zero-allocation parallel HL7 v2 → Apache Arrow `RecordBatch` and Parquet writer.

#![forbid(unsafe_code)]

#[cfg(feature = "lakehouse")]
pub mod delta;
#[cfg(feature = "lakehouse")]
pub mod iceberg;
pub mod postgres_sink;
pub mod sinks;
#[cfg(feature = "vault")]
pub mod tokenized;

#[cfg(feature = "lakehouse")]
pub use delta::{DeltaCommit, write_delta};
#[cfg(feature = "lakehouse")]
pub use iceberg::{IcebergCommit, write_iceberg};
pub use postgres_sink::{format_pg_table_name, postgres_table_ddl};
#[cfg(feature = "postgres")]
pub use postgres_sink::write_postgres;
#[cfg(all(feature = "postgres", feature = "vault", feature = "postgres-tls"))]
pub use postgres_sink::write_postgres_tls;
pub use sinks::{SinkFormat, WriteMode};
#[cfg(feature = "lakehouse")]
pub use sinks::{write_json, write_ndjson};
#[cfg(feature = "vault")]
pub use tokenized::{
    TokenizedSplitBatch, extract_tokenized_to_record_batch, vault_records_to_record_batch,
};

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use arrow_array::{ArrayRef, RecordBatch, StringArray};
use arrow_buffer::{Buffer, NullBufferBuilder, OffsetBuffer};
use arrow_schema::{ArrowError, DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use rayon::prelude::*;

use hl7hippo_core::{FieldPath, MmapArchive, ParseError, ParseMode, Parser};

/// Specification of a single projected Arrow column extracted from HL7 v2 messages.
#[derive(Debug, Clone)]
pub struct ColumnSpec {
    pub name: String,
    pub path: FieldPath,
}

impl ColumnSpec {
    /// Create a column whose name matches the HL7 path (e.g., `"PID.5.1"`).
    pub fn from_path(path_spec: &str) -> Result<Self, ParseError> {
        Ok(Self {
            name: path_spec.to_string(),
            path: FieldPath::parse(path_spec)?,
        })
    }

    /// Create a column with an explicit Arrow column name and HL7 path.
    pub fn named(name: impl Into<String>, path_spec: &str) -> Result<Self, ParseError> {
        Ok(Self {
            name: name.into(),
            path: FieldPath::parse(path_spec)?,
        })
    }
}

/// Errors produced during Arrow, Parquet, Iceberg, Delta, JSON, or PostgreSQL extraction.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArrowExtractError {
    Parse(ParseError),
    Arrow(ArrowError),
    Parquet(parquet::errors::ParquetError),
    Io(std::io::Error),
    Format(String),
    Database(String),
    Vault(String),
}

impl std::fmt::Display for ArrowExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "HL7 parse error: {e}"),
            Self::Arrow(e) => write!(f, "Arrow error: {e}"),
            Self::Parquet(e) => write!(f, "Parquet error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Format(msg) => write!(f, "sink format error: {msg}"),
            Self::Database(msg) => write!(f, "database error: {msg}"),
            Self::Vault(msg) => write!(f, "vault tokenization error: {msg}"),
        }
    }
}

impl std::error::Error for ArrowExtractError {}

impl From<ParseError> for ArrowExtractError {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}
impl From<ArrowError> for ArrowExtractError {
    fn from(e: ArrowError) -> Self {
        Self::Arrow(e)
    }
}
impl From<parquet::errors::ParquetError> for ArrowExtractError {
    fn from(e: parquet::errors::ParquetError) -> Self {
        Self::Parquet(e)
    }
}
impl From<std::io::Error> for ArrowExtractError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Per-chunk flat column buffer: zero per-cell `String` heap allocations.
struct ChunkCol {
    data: Vec<u8>,
    /// `-1` indicates null; `>= 0` indicates byte length of the UTF-8 string appended to `data`.
    lens: Vec<i32>,
}

impl ChunkCol {
    fn with_capacity(rows: usize) -> Self {
        Self {
            data: Vec::with_capacity(rows * 12),
            lens: Vec::with_capacity(rows),
        }
    }

    #[inline(always)]
    fn push_opt(&mut self, val: Option<&str>) {
        match val {
            Some(s) => {
                self.data.extend_from_slice(s.as_bytes());
                self.lens.push(s.len() as i32);
            }
            None => {
                self.lens.push(-1);
            }
        }
    }
}

/// Extract specified HL7 fields from a slice of raw messages directly into an Apache Arrow `RecordBatch`.
///
/// Uses Rayon multi-core work-stealing with thread-local reusable SIMD `Parser` arenas
/// and contiguous byte buffers (zero per-cell heap allocations).
pub fn extract_to_record_batch(
    messages: &[&[u8]],
    specs: &[ColumnSpec],
    mode: ParseMode,
) -> Result<RecordBatch, ArrowExtractError> {
    let ncols = specs.len();
    let nrows = messages.len();

    let fields: Vec<Field> = specs
        .iter()
        .map(|s| Field::new(&s.name, DataType::Utf8, true))
        .collect();
    let schema = Arc::new(Schema::new(fields));

    if nrows == 0 {
        let empty_cols: Vec<ArrayRef> = (0..ncols)
            .map(|_| Arc::new(StringArray::from(Vec::<Option<&str>>::new())) as ArrayRef)
            .collect();
        return Ok(RecordBatch::try_new(schema, empty_cols)?);
    }

    let threads = rayon::current_num_threads().max(1);
    let chunk_size = (nrows / (threads * 4)).clamp(128, 4096);

    let chunk_results: Result<Vec<Vec<ChunkCol>>, ParseError> = messages
        .par_chunks(chunk_size)
        .map(|chunk| {
            let mut parser = Parser::with_mode(mode);
            let mut cols: Vec<ChunkCol> = (0..ncols)
                .map(|_| ChunkCol::with_capacity(chunk.len()))
                .collect();

            for &raw in chunk {
                let msg = parser.parse(raw)?;
                for (ci, spec) in specs.iter().enumerate() {
                    match msg.query_path(&spec.path) {
                        Some(cow) => cols[ci].push_opt(Some(cow.as_ref())),
                        None => cols[ci].push_opt(None),
                    }
                }
            }
            Ok(cols)
        })
        .collect();

    let chunks = chunk_results?;

    // Merge chunk buffers directly into Arrow StringArrays (1 data buffer + 1 offset buffer per column).
    let arrays: Vec<ArrayRef> = (0..ncols)
        .into_par_iter()
        .map(|ci| {
            let total_bytes: usize = chunks.iter().map(|c| c[ci].data.len()).sum();
            let mut data = Vec::with_capacity(total_bytes);
            let mut offsets = Vec::with_capacity(nrows + 1);
            let mut nulls = NullBufferBuilder::new(nrows);
            offsets.push(0i32);
            let mut cur_off: i32 = 0;

            for chunk in &chunks {
                let col = &chunk[ci];
                data.extend_from_slice(&col.data);
                for &len in &col.lens {
                    if len < 0 {
                        nulls.append_null();
                        offsets.push(cur_off);
                    } else {
                        nulls.append_non_null();
                        cur_off += len;
                        offsets.push(cur_off);
                    }
                }
            }

            let values_buf = Buffer::from_vec(data);
            let offset_buf = OffsetBuffer::new(offsets.into());
            let null_buf = nulls.finish();
            let arr = StringArray::new(offset_buf, values_buf, null_buf);
            Arc::new(arr) as ArrayRef
        })
        .collect();

    Ok(RecordBatch::try_new(schema, arrays)?)
}

/// Write an Arrow `RecordBatch` to a Zstd-compressed Apache Parquet file.
pub fn write_parquet<P: AsRef<Path>>(
    batch: &RecordBatch,
    path: P,
) -> Result<(), ArrowExtractError> {
    let file = File::create(path)?;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(Default::default()))
        .build();
    let mut writer = ArrowWriter::try_new(file, batch.schema(), Some(props))?;
    writer.write(batch)?;
    writer.close()?;
    Ok(())
}

/// End-to-end HPC pipeline: memory-map an HL7 archive → SIMD parallel Arrow extraction → Parquet on disk.
/// Returns the number of rows written.
pub fn archive_to_parquet<P1: AsRef<Path>, P2: AsRef<Path>>(
    hl7_path: P1,
    parquet_path: P2,
    specs: &[ColumnSpec],
    mode: ParseMode,
) -> Result<usize, ArrowExtractError> {
    let archive = MmapArchive::open(hl7_path)?;
    let messages = archive.messages();
    let count = messages.len();
    let batch = extract_to_record_batch(&messages, specs, mode)?;
    write_parquet(&batch, parquet_path)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_array::Array;

    #[test]
    fn extracts_batch_to_arrow_and_parquet() {
        let m1: &[u8] = b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5\rPID|1||MRN1||DOE^JANE||19840719|F\r";
        let m2: &[u8] = b"MSH|^~\\&|A|B|C|D|20260102||ORU^R01|M2|P|2.5\rPID|1||MRN2||SMITH^JOHN||19790310|M\rOBX|1|NM|GLU||102\r";
        let msgs = vec![m1, m2];
        let specs = vec![
            ColumnSpec::named("control_id", "MSH.10").unwrap(),
            ColumnSpec::named("mrn", "PID.3.1").unwrap(),
            ColumnSpec::named("family_name", "PID.5.1").unwrap(),
            ColumnSpec::named("obx_val", "OBX[0].5").unwrap(),
        ];

        let batch = extract_to_record_batch(&msgs, &specs, ParseMode::Lenient).unwrap();
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.num_columns(), 4);

        let obx_col = batch
            .column(3)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert!(obx_col.is_null(0));
        assert_eq!(obx_col.value(1), "102");

        let tmp = std::env::temp_dir().join("hl7hippo_test_out.parquet");
        write_parquet(&batch, &tmp).unwrap();
        assert!(std::fs::metadata(&tmp).unwrap().len() > 0);
        let _ = std::fs::remove_file(&tmp);
    }

    #[cfg(feature = "lakehouse")]
    #[test]
    fn writes_json_ndjson_delta_iceberg_and_pg_ddl() {
        let m1: &[u8] = b"MSH|^~\\&|A|B|C|D|20260101||ORU^R01|M1|P|2.5\rPID|1||MRN1||DOE^JANE||19840719|F\rOBX|1|NM|RVU||1.5\r";
        let m2: &[u8] = b"MSH|^~\\&|A|B|C|D|20260102||ORU^R01|M2|P|2.5\rPID|1||MRN2||SMITH^JOHN||19790310|M\rOBX|1|NM|RVU||2.2\r";
        let msgs = vec![m1, m2];
        let specs = vec![
            ColumnSpec::named("control_id", "MSH.10").unwrap(),
            ColumnSpec::named("rvu", "OBX[0].5").unwrap(),
        ];
        let batch = extract_to_record_batch(&msgs, &specs, ParseMode::Lenient).unwrap();

        let base = std::env::temp_dir().join(format!("hl7hippo_sinks_{}", sinks::random_uuid_v4().unwrap()));
        std::fs::create_dir_all(&base).unwrap();

        // JSON & NDJSON
        let json_path = base.join("out.json");
        let ndjson_path = base.join("out.ndjson");
        write_json(&batch, &json_path).unwrap();
        write_ndjson(&batch, &ndjson_path).unwrap();
        let parsed_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed_json.as_array().unwrap().len(), 2);
        assert_eq!(std::fs::read_to_string(&ndjson_path).unwrap().lines().count(), 2);

        // Delta Lake (create + append)
        let delta_dir = base.join("delta_tbl");
        let c0 = write_delta(&batch, &delta_dir, WriteMode::Overwrite).unwrap();
        assert_eq!(c0.version, 0);
        let c1 = write_delta(&batch, &delta_dir, WriteMode::Append).unwrap();
        assert_eq!(c1.version, 1);
        assert!(delta_dir.join("_delta_log/00000000000000000000.json").exists());
        assert!(delta_dir.join("_delta_log/00000000000000000001.json").exists());

        // Apache Iceberg v2 (create + append)
        let ice_dir = base.join("iceberg_tbl");
        let ic0 = write_iceberg(&batch, &ice_dir, WriteMode::Overwrite).unwrap();
        assert_eq!(ic0.metadata_version, 1);
        let ic1 = write_iceberg(&batch, &ice_dir, WriteMode::Append).unwrap();
        assert_eq!(ic1.metadata_version, 2);
        assert!(ice_dir.join("metadata/v1.metadata.json").exists());
        assert!(ice_dir.join("metadata/v2.metadata.json").exists());
        assert_eq!(
            std::fs::read_to_string(ice_dir.join("metadata/version-hint.text")).unwrap().trim(),
            "2"
        );

        // PostgreSQL DDL
        let ddl = postgres_table_ddl(batch.schema().as_ref(), "silver.studies").unwrap();
        assert!(ddl.contains(r#"CREATE SCHEMA IF NOT EXISTS "silver""#));
        assert!(ddl.contains(r#"CREATE TABLE IF NOT EXISTS "silver"."studies""#));
        assert!(postgres_table_ddl(batch.schema().as_ref(), "bad; DROP TABLE x").is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(feature = "vault")]
    #[test]
    fn tokenized_split_sink_zero_phi_and_vault_batch() {
        use hl7hippo_vault::{InMemoryVault, TokenizationSchema};

        let m1: &[u8] = concat!(
            "MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260415103000||ORU^R01|S1|P|2.5.1\r",
            "PID|1||847291^^^HOSP^MR||SMITH^JOHN||19850412|M|||123 MAIN ST^^BOSTON^MA^02115^USA||407-555-1234|||||ACC1|123-45-6789\r",
            "PV1|1|O|RAD^01|||||||||||||||V1\r",
            "OBR|1|O1|A1|CT^CT HEAD\r",
            "OBX|1|NM|RVU||1.5\r",
        ).as_bytes();
        let m2: &[u8] = concat!(
            "MSH|^~\\&|RIS|HOSP|EHR|HOSP|20260416103000||ORU^R01|S2|P|2.5.1\r",
            "PID|1||847291^^^HOSP^MR||SMITH^JOHN||19850412|M|||123 MAIN ST^^BOSTON^MA^02115^USA||407-555-1234|||||ACC2|123-45-6789\r",
            "PV1|1|O|RAD^01|||||||||||||||V2\r",
            "OBR|1|O2|A2|XR^CHEST XR\r",
            "OBX|1|NM|RVU||0.4\r",
        ).as_bytes();

        let vault = InMemoryVault::generate().unwrap();
        let schema = TokenizationSchema::hl7_clinical_default();
        let specs = vec![
            ColumnSpec::named("study_id", "MSH.10").unwrap(),
            ColumnSpec::named("modality", "OBR.4.1").unwrap(),
            ColumnSpec::named("rvu", "OBX[0].5").unwrap(),
        ];

        let split = extract_tokenized_to_record_batch(
            &[m1, m2],
            "tenant_rad",
            &schema,
            &vault,
            &specs,
            ParseMode::Lenient,
        )
        .unwrap();

        assert_eq!(split.analytical_batch.num_rows(), 2);
        assert!(split.vault_batch.num_rows() >= 2);
        // Same patient across studies S1 and S2 gets the EXACT same patient_token!
        let pat_col = split
            .analytical_batch
            .column(1)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(pat_col.value(0), pat_col.value(1));
        assert!(pat_col.value(0).starts_with("pat_"));
    }
}
