//! Spec-compliant Apache Iceberg Table Spec v2 Writer.
//!
//! Writes:
//! - Zstd Parquet data files with explicit `PARQUET:field_id` Iceberg column IDs
//! - Binary Apache Avro OCF `manifest` and `manifest-list` files matching Iceberg v2 schemas
//! - `metadata/v<n>.metadata.json` (`format-version: 2`) and `metadata/version-hint.text`
//!
//! Directly readable by DuckDB (`iceberg_scan`), Apache Spark, Trino, and PyIceberg.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arrow_array::RecordBatch;
use arrow_schema::{DataType, Field, Schema};
use serde_json::{Value, json};

use crate::sinks::{WriteMode, now_millis, random_uuid_v4};
use crate::{ArrowExtractError, write_parquet};

/// Metadata returned after committing an Apache Iceberg v2 snapshot.
#[derive(Debug, Clone)]
pub struct IcebergCommit {
    pub table_dir: PathBuf,
    pub metadata_version: u64,
    pub snapshot_id: i64,
    pub metadata_file: PathBuf,
    pub data_file: PathBuf,
    pub num_rows: usize,
    pub file_size_bytes: u64,
}

fn arrow_to_iceberg_type(dt: &DataType) -> &'static str {
    match dt {
        DataType::Utf8 | DataType::LargeUtf8 => "string",
        DataType::Int32 | DataType::UInt32 => "int",
        DataType::Int64 | DataType::UInt64 => "long",
        DataType::Float32 => "float",
        DataType::Float64 => "double",
        DataType::Boolean => "boolean",
        _ => "string",
    }
}

/// Attach `PARQUET:field_id` metadata (`"1"`, `"2"`, ...) to every Arrow field per Iceberg spec.
fn with_iceberg_field_ids(batch: &RecordBatch) -> Result<RecordBatch, ArrowExtractError> {
    let fields: Vec<Field> = batch
        .schema()
        .fields()
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let mut meta: HashMap<String, String> = f.metadata().clone();
            meta.insert("PARQUET:field_id".to_string(), (idx + 1).to_string());
            Field::new(f.name(), f.data_type().clone(), f.is_nullable()).with_metadata(meta)
        })
        .collect();
    let schema = Arc::new(Schema::new(fields));
    Ok(RecordBatch::try_new(schema, batch.columns().to_vec())?)
}

// ============================================================================
// Minimal Spec-Exact Apache Avro 1.11 Object Container File (OCF) Encoder
// ============================================================================

fn avro_zigzag_i64(buf: &mut Vec<u8>, v: i64) {
    let mut n = ((v << 1) ^ (v >> 63)) as u64;
    loop {
        let mut byte = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if n == 0 {
            break;
        }
    }
}

fn avro_zigzag_i32(buf: &mut Vec<u8>, v: i32) {
    avro_zigzag_i64(buf, i64::from(v));
}

fn avro_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    avro_zigzag_i64(buf, data.len() as i64);
    buf.extend_from_slice(data);
}

fn avro_str(buf: &mut Vec<u8>, s: &str) {
    avro_bytes(buf, s.as_bytes());
}

fn avro_union_some_i64(buf: &mut Vec<u8>, v: Option<i64>) {
    match v {
        None => avro_zigzag_i32(buf, 0),
        Some(x) => {
            avro_zigzag_i32(buf, 1);
            avro_zigzag_i64(buf, x);
        }
    }
}

/// Write an Avro Object Container File with `null` codec and Iceberg key-value metadata.
fn write_avro_ocf<P: AsRef<Path>>(
    path: P,
    schema_json: &str,
    extra_meta: &[(&str, &str)],
    records: &[Vec<u8>],
) -> Result<u64, ArrowExtractError> {
    let mut sync = [0u8; 16];
    getrandom::getrandom(&mut sync)
        .map_err(|e| ArrowExtractError::Format(format!("CSPRNG error: {e}")))?;

    let mut out = Vec::with_capacity(4096);
    // Magic: "Obj\x01"
    out.extend_from_slice(b"Obj\x01");
    // File metadata map: avro.schema, avro.codec + Iceberg required metadata keys
    avro_zigzag_i64(&mut out, (2 + extra_meta.len()) as i64);
    avro_str(&mut out, "avro.schema");
    avro_bytes(&mut out, schema_json.as_bytes());
    avro_str(&mut out, "avro.codec");
    avro_bytes(&mut out, b"null");
    for &(k, v) in extra_meta {
        avro_str(&mut out, k);
        avro_bytes(&mut out, v.as_bytes());
    }
    avro_zigzag_i64(&mut out, 0); // end of map
    out.extend_from_slice(&sync);

    if !records.is_empty() {
        let mut block = Vec::new();
        for rec in records {
            block.extend_from_slice(rec);
        }
        avro_zigzag_i64(&mut out, records.len() as i64);
        avro_zigzag_i64(&mut out, block.len() as i64);
        out.extend_from_slice(&block);
        out.extend_from_slice(&sync);
    }

    let mut f = File::create(path)?;
    f.write_all(&out)?;
    f.flush()?;
    Ok(out.len() as u64)
}

fn manifest_entry_avro_schema() -> String {
    json!({
        "type": "record",
        "name": "manifest_entry",
        "fields": [
            {"name": "status", "type": "int", "field-id": 0},
            {"name": "snapshot_id", "type": ["null", "long"], "default": null, "field-id": 1},
            {"name": "sequence_number", "type": ["null", "long"], "default": null, "field-id": 3},
            {"name": "file_sequence_number", "type": ["null", "long"], "default": null, "field-id": 4},
            {
                "name": "data_file",
                "field-id": 2,
                "type": {
                    "type": "record",
                    "name": "r2",
                    "fields": [
                        {"name": "content", "type": "int", "field-id": 134},
                        {"name": "file_path", "type": "string", "field-id": 100},
                        {"name": "file_format", "type": "string", "field-id": 101},
                        {
                            "name": "partition",
                            "field-id": 102,
                            "type": {"type": "record", "name": "r102", "fields": []}
                        },
                        {"name": "record_count", "type": "long", "field-id": 103},
                        {"name": "file_size_in_bytes", "type": "long", "field-id": 104}
                    ]
                }
            }
        ]
    })
    .to_string()
}

fn encode_manifest_entry(
    snapshot_id: i64,
    seq_no: i64,
    data_file_path: &str,
    record_count: i64,
    file_size: i64,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    avro_zigzag_i32(&mut b, 1); // status = ADDED (1)
    avro_union_some_i64(&mut b, Some(snapshot_id));
    avro_union_some_i64(&mut b, Some(seq_no));
    avro_union_some_i64(&mut b, Some(seq_no));
    // data_file record:
    avro_zigzag_i32(&mut b, 0); // content = DATA (0)
    avro_str(&mut b, data_file_path);
    avro_str(&mut b, "PARQUET");
    // partition (empty record -> 0 bytes)
    avro_zigzag_i64(&mut b, record_count);
    avro_zigzag_i64(&mut b, file_size);
    b
}

fn manifest_list_avro_schema() -> String {
    json!({
        "type": "record",
        "name": "manifest_file",
        "fields": [
            {"name": "manifest_path", "type": "string", "field-id": 500},
            {"name": "manifest_length", "type": "long", "field-id": 501},
            {"name": "partition_spec_id", "type": "int", "field-id": 502},
            {"name": "content", "type": "int", "field-id": 517},
            {"name": "sequence_number", "type": "long", "field-id": 515},
            {"name": "min_sequence_number", "type": "long", "field-id": 516},
            {"name": "added_snapshot_id", "type": "long", "field-id": 503},
            {"name": "added_files_count", "type": "int", "field-id": 504},
            {"name": "existing_files_count", "type": "int", "field-id": 505},
            {"name": "deleted_files_count", "type": "int", "field-id": 506},
            {"name": "added_rows_count", "type": "long", "field-id": 512},
            {"name": "existing_rows_count", "type": "long", "field-id": 513},
            {"name": "deleted_rows_count", "type": "long", "field-id": 514}
        ]
    })
    .to_string()
}

fn encode_manifest_list_entry(
    manifest_path: &str,
    manifest_len: i64,
    seq_no: i64,
    snapshot_id: i64,
    added_files: i32,
    added_rows: i64,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    avro_str(&mut b, manifest_path);
    avro_zigzag_i64(&mut b, manifest_len);
    avro_zigzag_i32(&mut b, 0); // partition_spec_id = 0
    avro_zigzag_i32(&mut b, 0); // content = DATA (0)
    avro_zigzag_i64(&mut b, seq_no);
    avro_zigzag_i64(&mut b, seq_no);
    avro_zigzag_i64(&mut b, snapshot_id);
    avro_zigzag_i32(&mut b, added_files);
    avro_zigzag_i32(&mut b, 0); // existing_files_count
    avro_zigzag_i32(&mut b, 0); // deleted_files_count
    avro_zigzag_i64(&mut b, added_rows);
    avro_zigzag_i64(&mut b, 0); // existing_rows_count
    avro_zigzag_i64(&mut b, 0); // deleted_rows_count
    b
}

/// Write an Arrow `RecordBatch` to a spec-compliant Apache Iceberg v2 table directory.
pub fn write_iceberg<P: AsRef<Path>>(
    batch: &RecordBatch,
    table_dir: P,
    mode: WriteMode,
) -> Result<IcebergCommit, ArrowExtractError> {
    let table_dir = table_dir.as_ref().to_path_buf();
    let data_dir = table_dir.join("data");
    let meta_dir = table_dir.join("metadata");
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&meta_dir)?;

    let abs_table = fs::canonicalize(&table_dir).unwrap_or_else(|_| table_dir.clone());
    let location = abs_table.to_string_lossy().to_string();

    // Check existing table state if appending
    let hint_path = meta_dir.join("version-hint.text");
    let (prev_ver, mut existing_meta): (u64, Option<Value>) = if hint_path.exists() {
        let ver_str = fs::read_to_string(&hint_path)?;
        let v: u64 = ver_str.trim().parse().unwrap_or(0);
        let mp = meta_dir.join(format!("v{v}.metadata.json"));
        let parsed = if mp.exists() {
            serde_json::from_str(&fs::read_to_string(&mp)?).ok()
        } else {
            None
        };
        (v, parsed)
    } else {
        (0, None)
    };

    let next_ver = prev_ver + 1;
    let ts = now_millis();
    let seq_no = existing_meta
        .as_ref()
        .and_then(|m| m.get("last-sequence-number"))
        .and_then(Value::as_i64)
        .unwrap_or(0)
        + 1;
    let snapshot_id = (ts.saturating_mul(1000)).saturating_add(seq_no);
    let parent_snapshot_id = if mode == WriteMode::Append {
        existing_meta
            .as_ref()
            .and_then(|m| m.get("current-snapshot-id"))
            .and_then(Value::as_i64)
    } else {
        None
    };

    // 1. Write Parquet data file with PARQUET:field_id Iceberg column IDs
    let tagged_batch = with_iceberg_field_ids(batch)?;
    let data_file_name = format!("{}.parquet", random_uuid_v4()?);
    let data_file_abs = abs_table.join("data").join(&data_file_name);
    write_parquet(&tagged_batch, &data_file_abs)?;
    let file_size = fs::metadata(&data_file_abs)?.len();

    let schema_fields: Vec<Value> = batch
        .schema()
        .fields()
        .iter()
        .enumerate()
        .map(|(i, f)| {
            json!({
                "id": i + 1,
                "name": f.name(),
                "required": !f.is_nullable(),
                "type": arrow_to_iceberg_type(f.data_type())
            })
        })
        .collect();
    let iceberg_schema_json = json!({
        "type": "struct",
        "schema-id": 0,
        "fields": schema_fields
    })
    .to_string();

    // 2. Write Avro manifest for this data file with Iceberg v2 header metadata
    let manifest_name = format!("snap-{snapshot_id}-m0.avro");
    let manifest_abs = abs_table.join("metadata").join(&manifest_name);
    let m_entry = encode_manifest_entry(
        snapshot_id,
        seq_no,
        &data_file_abs.to_string_lossy(),
        batch.num_rows() as i64,
        file_size as i64,
    );
    let manifest_meta = [
        ("schema", iceberg_schema_json.as_str()),
        ("schema-id", "0"),
        ("partition-spec", "[]"),
        ("partition-spec-id", "0"),
        ("format-version", "2"),
        ("content", "data"),
    ];
    let manifest_len = write_avro_ocf(
        &manifest_abs,
        &manifest_entry_avro_schema(),
        &manifest_meta,
        &[m_entry],
    )?;

    // 3. Collect prior manifests on Append, then write manifest-list Avro
    let mut manifest_list_records: Vec<Vec<u8>> = Vec::new();
    let mut total_files = 1i64;
    let mut total_records = batch.num_rows() as i64;

    if mode == WriteMode::Append {
        if let Some(ref em) = existing_meta {
            if let Some(snaps) = em.get("snapshots").and_then(Value::as_array) {
                for snap in snaps {
                    if let (Some(mp), Some(ml), Some(sq), Some(sid), Some(rows)) = (
                        snap.get("summary")
                            .and_then(|s| s.get("hl7hippo.manifest-path"))
                            .and_then(Value::as_str),
                        snap.get("summary")
                            .and_then(|s| s.get("hl7hippo.manifest-length"))
                            .and_then(Value::as_str)
                            .and_then(|x| x.parse::<i64>().ok()),
                        snap.get("sequence-number").and_then(Value::as_i64),
                        snap.get("snapshot-id").and_then(Value::as_i64),
                        snap.get("summary")
                            .and_then(|s| s.get("added-records"))
                            .and_then(Value::as_str)
                            .and_then(|x| x.parse::<i64>().ok()),
                    ) {
                        manifest_list_records.push(encode_manifest_list_entry(
                            mp, ml, sq, sid, 1, rows,
                        ));
                        total_files += 1;
                        total_records += rows;
                    }
                }
            }
        }
    }
    manifest_list_records.push(encode_manifest_list_entry(
        &manifest_abs.to_string_lossy(),
        manifest_len as i64,
        seq_no,
        snapshot_id,
        1,
        batch.num_rows() as i64,
    ));

    let manifest_list_name = format!("snap-{snapshot_id}-list.avro");
    let manifest_list_abs = abs_table.join("metadata").join(&manifest_list_name);
    let snap_id_str = snapshot_id.to_string();
    let seq_no_str = seq_no.to_string();
    let list_meta = [
        ("snapshot-id", snap_id_str.as_str()),
        ("sequence-number", seq_no_str.as_str()),
        ("format-version", "2"),
    ];
    let _ = write_avro_ocf(
        &manifest_list_abs,
        &manifest_list_avro_schema(),
        &list_meta,
        &manifest_list_records,
    )?;

    // 4. Write Iceberg v2 metadata JSON + version-hint.text
    let table_uuid = existing_meta
        .as_ref()
        .and_then(|m| m.get("table-uuid"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| random_uuid_v4().unwrap_or_else(|_| "00000000-0000-4000-8000-000000000000".into()));

    let last_col_id = schema_fields.len();

    let mut snap_obj = json!({
        "sequence-number": seq_no,
        "snapshot-id": snapshot_id,
        "timestamp-ms": ts,
        "summary": {
            "operation": if mode == WriteMode::Overwrite && prev_ver > 0 { "overwrite" } else { "append" },
            "added-data-files": "1",
            "added-records": batch.num_rows().to_string(),
            "added-files-size": file_size.to_string(),
            "total-data-files": total_files.to_string(),
            "total-records": total_records.to_string(),
            "hl7hippo.manifest-path": manifest_abs.to_string_lossy().to_string(),
            "hl7hippo.manifest-length": manifest_len.to_string()
        },
        "manifest-list": manifest_list_abs.to_string_lossy().to_string(),
        "schema-id": 0
    });
    if let Some(pid) = parent_snapshot_id {
        snap_obj["parent-snapshot-id"] = json!(pid);
    }

    let mut snapshots: Vec<Value> = if mode == WriteMode::Append {
        existing_meta
            .as_mut()
            .and_then(|m| m.get_mut("snapshots"))
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    snapshots.push(snap_obj);

    let mut snapshot_log: Vec<Value> = existing_meta
        .as_mut()
        .and_then(|m| m.get_mut("snapshot-log"))
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    snapshot_log.push(json!({
        "timestamp-ms": ts,
        "snapshot-id": snapshot_id
    }));

    let metadata_json = json!({
        "format-version": 2,
        "table-uuid": table_uuid,
        "location": location,
        "last-sequence-number": seq_no,
        "last-updated-ms": ts,
        "last-column-id": last_col_id,
        "current-schema-id": 0,
        "schemas": [
            {
                "type": "struct",
                "schema-id": 0,
                "fields": schema_fields
            }
        ],
        "default-spec-id": 0,
        "partition-specs": [
            {
                "spec-id": 0,
                "fields": []
            }
        ],
        "last-partition-id": 999,
        "default-sort-order-id": 0,
        "sort-orders": [
            {
                "order-id": 0,
                "fields": []
            }
        ],
        "properties": {
            "write.format.default": "parquet",
            "write.parquet.compression-codec": "zstd",
            "created-by": format!("hl7hippo-arrow/{}", env!("CARGO_PKG_VERSION"))
        },
        "current-snapshot-id": snapshot_id,
        "refs": {
            "main": {
                "snapshot-id": snapshot_id,
                "type": "branch"
            }
        },
        "snapshots": snapshots,
        "snapshot-log": snapshot_log,
        "metadata-log": []
    });

    let meta_file = meta_dir.join(format!("v{next_ver}.metadata.json"));
    fs::write(&meta_file, serde_json::to_string_pretty(&metadata_json).map_err(|e| ArrowExtractError::Format(e.to_string()))?)?;
    fs::write(&hint_path, format!("{next_ver}"))?;

    Ok(IcebergCommit {
        table_dir: abs_table,
        metadata_version: next_ver,
        snapshot_id,
        metadata_file: meta_file,
        data_file: data_file_abs,
        num_rows: batch.num_rows(),
        file_size_bytes: file_size,
    })
}
