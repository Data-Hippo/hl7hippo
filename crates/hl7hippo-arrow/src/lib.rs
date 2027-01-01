//! `hl7hippo-arrow`: Zero-allocation parallel HL7 v2 → Apache Arrow `RecordBatch` and Parquet writer.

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

/// Errors produced during Arrow / Parquet extraction.
#[derive(Debug)]
pub enum ArrowExtractError {
    Parse(ParseError),
    Arrow(ArrowError),
    Parquet(parquet::errors::ParquetError),
    Io(std::io::Error),
}

impl std::fmt::Display for ArrowExtractError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "HL7 parse error: {e}"),
            Self::Arrow(e) => write!(f, "Arrow error: {e}"),
            Self::Parquet(e) => write!(f, "Parquet error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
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
            // SAFETY: offsets are monotonically non-decreasing, start at 0, and end at `values_buf.len()`.
            let offset_buf = unsafe { OffsetBuffer::new_unchecked(offsets.into()) };
            let null_buf = nulls.finish();
            // SAFETY: every appended slice came from valid Rust `&str` (UTF-8).
            let arr = unsafe { StringArray::new_unchecked(offset_buf, values_buf, null_buf) };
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
}
