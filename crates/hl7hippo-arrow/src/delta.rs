//! Spec-compliant Delta Lake v1 Table Writer (`_delta_log/00000000000000000000.json` + Zstd Parquet).
//!
//! Produces standard Delta Lake tables directly readable by DuckDB (`delta_scan`),
//! Polars (`read_delta`), Databricks, Apache Spark, and `deltalake`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use arrow_array::{Array, Int64Array, RecordBatch, StringArray, UInt32Array, UInt64Array};
use arrow_schema::{DataType, Schema};
use serde_json::{Value, json};

use crate::sinks::{WriteMode, now_millis, random_uuid_v4};
use crate::{ArrowExtractError, write_parquet};

/// Metadata returned after committing a Delta Lake transaction.
#[derive(Debug, Clone)]
pub struct DeltaCommit {
    pub table_dir: PathBuf,
    pub version: u64,
    pub data_file: String,
    pub num_rows: usize,
    pub file_size_bytes: u64,
}

fn arrow_to_delta_type(dt: &DataType) -> &'static str {
    match dt {
        DataType::Utf8 | DataType::LargeUtf8 => "string",
        DataType::Int32 | DataType::UInt32 => "integer",
        DataType::Int64 | DataType::UInt64 => "long",
        DataType::Float32 => "float",
        DataType::Float64 => "double",
        DataType::Boolean => "boolean",
        _ => "string",
    }
}

fn delta_schema_string(schema: &Schema) -> String {
    let fields: Vec<Value> = schema
        .fields()
        .iter()
        .map(|f| {
            json!({
                "name": f.name(),
                "type": arrow_to_delta_type(f.data_type()),
                "nullable": f.is_nullable(),
                "metadata": {}
            })
        })
        .collect();
    json!({
        "type": "struct",
        "fields": fields
    })
    .to_string()
}

fn compute_delta_stats(batch: &RecordBatch) -> String {
    let schema = batch.schema();
    let nrows = batch.num_rows();
    let mut min_vals: BTreeMap<String, Value> = BTreeMap::new();
    let mut max_vals: BTreeMap<String, Value> = BTreeMap::new();
    let mut null_counts: BTreeMap<String, usize> = BTreeMap::new();

    for (ci, field) in schema.fields().iter().enumerate() {
        let col = batch.column(ci);
        null_counts.insert(field.name().clone(), col.null_count());

        if let Some(a) = col.as_any().downcast_ref::<StringArray>() {
            let mut mn: Option<&str> = None;
            let mut mx: Option<&str> = None;
            for r in 0..nrows {
                if !a.is_null(r) {
                    let v = a.value(r);
                    mn = Some(match mn {
                        Some(cur) if cur <= v => cur,
                        _ => v,
                    });
                    mx = Some(match mx {
                        Some(cur) if cur >= v => cur,
                        _ => v,
                    });
                }
            }
            if let Some(v) = mn {
                min_vals.insert(field.name().clone(), json!(v));
            }
            if let Some(v) = mx {
                max_vals.insert(field.name().clone(), json!(v));
            }
        } else if let Some(a) = col.as_any().downcast_ref::<Int64Array>() {
            let mut mn: Option<i64> = None;
            let mut mx: Option<i64> = None;
            for r in 0..nrows {
                if !a.is_null(r) {
                    let v = a.value(r);
                    mn = Some(mn.map_or(v, |c| c.min(v)));
                    mx = Some(mx.map_or(v, |c| c.max(v)));
                }
            }
            if let Some(v) = mn {
                min_vals.insert(field.name().clone(), json!(v));
            }
            if let Some(v) = mx {
                max_vals.insert(field.name().clone(), json!(v));
            }
        } else if let Some(a) = col.as_any().downcast_ref::<UInt64Array>() {
            let mut mn: Option<u64> = None;
            let mut mx: Option<u64> = None;
            for r in 0..nrows {
                if !a.is_null(r) {
                    let v = a.value(r);
                    mn = Some(mn.map_or(v, |c| c.min(v)));
                    mx = Some(mx.map_or(v, |c| c.max(v)));
                }
            }
            if let Some(v) = mn {
                min_vals.insert(field.name().clone(), json!(v));
            }
            if let Some(v) = mx {
                max_vals.insert(field.name().clone(), json!(v));
            }
        } else if let Some(a) = col.as_any().downcast_ref::<UInt32Array>() {
            let mut mn: Option<u32> = None;
            let mut mx: Option<u32> = None;
            for r in 0..nrows {
                if !a.is_null(r) {
                    let v = a.value(r);
                    mn = Some(mn.map_or(v, |c| c.min(v)));
                    mx = Some(mx.map_or(v, |c| c.max(v)));
                }
            }
            if let Some(v) = mn {
                min_vals.insert(field.name().clone(), json!(v));
            }
            if let Some(v) = mx {
                max_vals.insert(field.name().clone(), json!(v));
            }
        }
    }

    json!({
        "numRecords": nrows,
        "minValues": min_vals,
        "maxValues": max_vals,
        "nullCount": null_counts
    })
    .to_string()
}

fn find_latest_delta_version(log_dir: &Path) -> Result<(Option<u64>, Vec<String>), ArrowExtractError> {
    if !log_dir.exists() {
        return Ok((None, Vec::new()));
    }
    let mut versions: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(stem) = name.strip_suffix(".json") {
            if stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(v) = stem.parse::<u64>() {
                    versions.push((v, entry.path()));
                }
            }
        }
    }
    versions.sort_by_key(|(v, _)| *v);
    let latest = versions.last().map(|(v, _)| *v);

    // Track currently active files for Overwrite remove actions.
    let mut active: BTreeMap<String, bool> = BTreeMap::new();
    for (_, path) in &versions {
        let content = fs::read_to_string(path)?;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(line) {
                if let Some(p) = val.get("add").and_then(|a| a.get("path")).and_then(Value::as_str) {
                    active.insert(p.to_string(), true);
                }
                if let Some(p) = val
                    .get("remove")
                    .and_then(|r| r.get("path"))
                    .and_then(Value::as_str)
                {
                    active.remove(p);
                }
            }
        }
    }
    Ok((latest, active.into_keys().collect()))
}

/// Write an Arrow `RecordBatch` to a spec-compliant Delta Lake table directory.
pub fn write_delta<P: AsRef<Path>>(
    batch: &RecordBatch,
    table_dir: P,
    mode: WriteMode,
) -> Result<DeltaCommit, ArrowExtractError> {
    let table_dir = table_dir.as_ref().to_path_buf();
    let log_dir = table_dir.join("_delta_log");
    fs::create_dir_all(&log_dir)?;

    let (latest_ver, active_files) = find_latest_delta_version(&log_dir)?;
    let next_ver = latest_ver.map_or(0, |v| v + 1);
    let ts = now_millis();

    let file_uuid = random_uuid_v4()?;
    let data_file = format!("part-00000-{file_uuid}.zstd.parquet");
    let data_path = table_dir.join(&data_file);
    write_parquet(batch, &data_path)?;
    let file_size = fs::metadata(&data_path)?.len();

    let mut log_lines: Vec<String> = Vec::new();
    log_lines.push(
        json!({
            "commitInfo": {
                "timestamp": ts,
                "operation": if next_ver == 0 { "CREATE TABLE" } else { "WRITE" },
                "operationParameters": {
                    "mode": if mode == WriteMode::Overwrite { "Overwrite" } else { "Append" }
                },
                "isBlindAppend": mode == WriteMode::Append && next_ver > 0,
                "engineInfo": format!("hl7hippo-arrow/{}", env!("CARGO_PKG_VERSION"))
            }
        })
        .to_string(),
    );

    if next_ver == 0 {
        log_lines.push(
            json!({
                "protocol": {
                    "minReaderVersion": 1,
                    "minWriterVersion": 2
                }
            })
            .to_string(),
        );
        log_lines.push(
            json!({
                "metaData": {
                    "id": random_uuid_v4()?,
                    "format": { "provider": "parquet", "options": {} },
                    "schemaString": delta_schema_string(batch.schema().as_ref()),
                    "partitionColumns": [],
                    "configuration": {},
                    "createdTime": ts
                }
            })
            .to_string(),
        );
    } else if mode == WriteMode::Overwrite {
        for old_path in active_files {
            log_lines.push(
                json!({
                    "remove": {
                        "path": old_path,
                        "deletionTimestamp": ts,
                        "dataChange": true
                    }
                })
                .to_string(),
            );
        }
    }

    log_lines.push(
        json!({
            "add": {
                "path": data_file,
                "partitionValues": {},
                "size": file_size,
                "modificationTime": ts,
                "dataChange": true,
                "stats": compute_delta_stats(batch)
            }
        })
        .to_string(),
    );

    let commit_path = log_dir.join(format!("{next_ver:020}.json"));
    let mut commit_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&commit_path)?;
    for line in log_lines {
        commit_file.write_all(line.as_bytes())?;
        commit_file.write_all(b"\n")?;
    }
    commit_file.flush()?;

    Ok(DeltaCommit {
        table_dir,
        version: next_ver,
        data_file,
        num_rows: batch.num_rows(),
        file_size_bytes: file_size,
    })
}
