//! JSON, NDJSON, Delta Lake, Apache Iceberg v2, and PostgreSQL multi-destination sinks.

#[cfg(feature = "lakehouse")]
use std::fs::File;
#[cfg(feature = "lakehouse")]
use std::io::{BufWriter, Write};
#[cfg(feature = "lakehouse")]
use std::path::Path;

#[cfg(any(feature = "lakehouse", feature = "postgres"))]
use arrow_array::{Array, Int64Array, StringArray, UInt32Array, UInt64Array};
#[cfg(feature = "lakehouse")]
use arrow_array::RecordBatch;

#[cfg(feature = "lakehouse")]
use crate::ArrowExtractError;

/// Destination format for analytical or encrypted vault batches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkFormat {
    Parquet,
    Json,
    Ndjson,
    Delta,
    Iceberg,
    Postgres,
}

impl SinkFormat {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "parquet" | "pq" => Some(Self::Parquet),
            "json" => Some(Self::Json),
            "ndjson" | "jsonl" => Some(Self::Ndjson),
            "delta" | "deltalake" | "delta_lake" => Some(Self::Delta),
            "iceberg" | "apache_iceberg" => Some(Self::Iceberg),
            "postgres" | "postgresql" | "pg" => Some(Self::Postgres),
            _ => None,
        }
    }
}

/// Table write mode for Delta Lake and Apache Iceberg sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    Append,
    Overwrite,
}

/// Extract a cell value from a supported Arrow column as `Option<String>`.
#[cfg(feature = "postgres")]
pub(crate) fn cell_as_string(col: &dyn Array, row: usize) -> Option<String> {
    if col.is_null(row) {
        return None;
    }
    if let Some(a) = col.as_any().downcast_ref::<StringArray>() {
        return Some(a.value(row).to_string());
    }
    if let Some(a) = col.as_any().downcast_ref::<UInt32Array>() {
        return Some(a.value(row).to_string());
    }
    if let Some(a) = col.as_any().downcast_ref::<UInt64Array>() {
        return Some(a.value(row).to_string());
    }
    if let Some(a) = col.as_any().downcast_ref::<Int64Array>() {
        return Some(a.value(row).to_string());
    }
    None
}

#[cfg(feature = "lakehouse")]
fn write_json_cell<W: Write>(w: &mut W, col: &dyn Array, row: usize) -> Result<(), ArrowExtractError> {
    if col.is_null(row) {
        w.write_all(b"null")?;
        return Ok(());
    }
    if let Some(a) = col.as_any().downcast_ref::<StringArray>() {
        serde_json::to_writer(&mut *w, a.value(row))
            .map_err(|e| ArrowExtractError::Format(e.to_string()))?;
        return Ok(());
    }
    if let Some(a) = col.as_any().downcast_ref::<UInt32Array>() {
        write!(w, "{}", a.value(row))?;
        return Ok(());
    }
    if let Some(a) = col.as_any().downcast_ref::<UInt64Array>() {
        write!(w, "{}", a.value(row))?;
        return Ok(());
    }
    if let Some(a) = col.as_any().downcast_ref::<Int64Array>() {
        write!(w, "{}", a.value(row))?;
        return Ok(());
    }
    w.write_all(b"null")?;
    Ok(())
}

/// Write an Arrow `RecordBatch` as a JSON array (`[{...}, ...]`) to disk.
#[cfg(feature = "lakehouse")]
pub fn write_json<P: AsRef<Path>>(batch: &RecordBatch, path: P) -> Result<(), ArrowExtractError> {
    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(64 * 1024, file);
    let schema = batch.schema();
    let ncols = batch.num_columns();
    let nrows = batch.num_rows();
    let col_keys: Vec<String> = schema
        .fields()
        .iter()
        .map(|f| serde_json::to_string(f.name()).unwrap_or_else(|_| "\"\"".to_string()))
        .collect();

    w.write_all(b"[")?;
    for row in 0..nrows {
        if row > 0 {
            w.write_all(b",\n")?;
        } else {
            w.write_all(b"\n")?;
        }
        w.write_all(b"  {")?;
        for (ci, key) in col_keys.iter().enumerate().take(ncols) {
            if ci > 0 {
                w.write_all(b",")?;
            }
            w.write_all(key.as_bytes())?;
            w.write_all(b":")?;
            write_json_cell(&mut w, batch.column(ci).as_ref(), row)?;
        }
        w.write_all(b"}")?;
    }
    if nrows > 0 {
        w.write_all(b"\n")?;
    }
    w.write_all(b"]\n")?;
    w.flush()?;
    Ok(())
}

/// Write an Arrow `RecordBatch` as newline-delimited JSON (NDJSON / JSON Lines) to disk.
#[cfg(feature = "lakehouse")]
pub fn write_ndjson<P: AsRef<Path>>(batch: &RecordBatch, path: P) -> Result<(), ArrowExtractError> {
    let file = File::create(path)?;
    let mut w = BufWriter::with_capacity(64 * 1024, file);
    let schema = batch.schema();
    let ncols = batch.num_columns();
    let nrows = batch.num_rows();
    let col_keys: Vec<String> = schema
        .fields()
        .iter()
        .map(|f| serde_json::to_string(f.name()).unwrap_or_else(|_| "\"\"".to_string()))
        .collect();

    for row in 0..nrows {
        w.write_all(b"{")?;
        for (ci, key) in col_keys.iter().enumerate().take(ncols) {
            if ci > 0 {
                w.write_all(b",")?;
            }
            w.write_all(key.as_bytes())?;
            w.write_all(b":")?;
            write_json_cell(&mut w, batch.column(ci).as_ref(), row)?;
        }
        w.write_all(b"}\n")?;
    }
    w.flush()?;
    Ok(())
}

/// Generate a random UUID v4 string without extra dependencies.
#[cfg(feature = "lakehouse")]
pub(crate) fn random_uuid_v4() -> Result<String, ArrowExtractError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b)
        .map_err(|e| ArrowExtractError::Format(format!("CSPRNG error: {e}")))?;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

#[cfg(feature = "lakehouse")]
pub(crate) fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
