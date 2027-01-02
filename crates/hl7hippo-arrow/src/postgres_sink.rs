//! PostgreSQL Destination Sink (DDL + High-Throughput `COPY ... FROM STDIN (FORMAT csv)`).

use arrow_schema::{DataType, Schema};

use crate::ArrowExtractError;

fn validate_pg_ident(ident: &str) -> Result<&str, ArrowExtractError> {
    if ident.is_empty() || ident.len() > 63 {
        return Err(ArrowExtractError::Format(format!(
            "invalid PostgreSQL identifier: `{ident}`"
        )));
    }
    let b = ident.as_bytes();
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_')
        || !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    {
        return Err(ArrowExtractError::Format(format!(
            "invalid PostgreSQL identifier characters: `{ident}`"
        )));
    }
    Ok(ident)
}

/// Format `"schema.table"` or `"table"` safely with quoted PostgreSQL identifiers.
pub fn format_pg_table_name(table_name: &str) -> Result<(Option<String>, String), ArrowExtractError> {
    if let Some((schema, table)) = table_name.split_once('.') {
        let s = validate_pg_ident(schema)?;
        let t = validate_pg_ident(table)?;
        Ok((Some(s.to_string()), format!(r#""{s}"."{t}""#)))
    } else {
        let t = validate_pg_ident(table_name)?;
        Ok((None, format!(r#""{t}""#)))
    }
}

fn arrow_to_pg_type(dt: &DataType) -> &'static str {
    match dt {
        DataType::Utf8 | DataType::LargeUtf8 => "TEXT",
        DataType::Int32 | DataType::UInt32 => "INTEGER",
        DataType::Int64 | DataType::UInt64 => "BIGINT",
        DataType::Float32 => "REAL",
        DataType::Float64 => "DOUBLE PRECISION",
        DataType::Boolean => "BOOLEAN",
        _ => "TEXT",
    }
}

/// Generate a safe `CREATE TABLE IF NOT EXISTS` PostgreSQL DDL statement matching an Arrow schema.
pub fn postgres_table_ddl(schema: &Schema, table_name: &str) -> Result<String, ArrowExtractError> {
    let (schema_opt, qualified) = format_pg_table_name(table_name)?;
    let mut ddl = String::new();
    if let Some(s) = schema_opt {
        ddl.push_str(&format!("CREATE SCHEMA IF NOT EXISTS \"{s}\";\n"));
    }
    ddl.push_str(&format!("CREATE TABLE IF NOT EXISTS {qualified} (\n"));
    for (i, field) in schema.fields().iter().enumerate() {
        let col = validate_pg_ident(field.name())?;
        let pg_ty = arrow_to_pg_type(field.data_type());
        let null_sql = if field.is_nullable() { "" } else { " NOT NULL" };
        let comma = if i + 1 < schema.fields().len() { "," } else { "" };
        ddl.push_str(&format!("    \"{col}\" {pg_ty}{null_sql}{comma}\n"));
    }
    ddl.push_str(");\n");
    Ok(ddl)
}

#[cfg(feature = "postgres")]
mod pg_sink_impl {
    use std::io::Write;

    use arrow_array::RecordBatch;
    use postgres::{Client, NoTls};

    use crate::ArrowExtractError;
    use crate::postgres_sink::{format_pg_table_name, postgres_table_ddl, validate_pg_ident};
    use crate::sinks::cell_as_string;

    fn write_csv_field<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
        if s.contains([',', '"', '\n', '\r']) {
            w.write_all(b"\"")?;
            for b in s.bytes() {
                if b == b'"' {
                    w.write_all(b"\"\"")?;
                } else {
                    w.write_all(&[b])?;
                }
            }
            w.write_all(b"\"")
        } else {
            w.write_all(s.as_bytes())
        }
    }

    /// Stream an Arrow `RecordBatch` directly into PostgreSQL via `COPY ... FROM STDIN (FORMAT csv)`.
    /// Returns the number of rows copied.
    pub fn write_postgres(
        batch: &RecordBatch,
        conn_url: &str,
        table_name: &str,
        create_table: bool,
    ) -> Result<usize, ArrowExtractError> {
        let (_, qualified) = format_pg_table_name(table_name)?;
        let schema = batch.schema();
        let mut quoted_cols = Vec::with_capacity(schema.fields().len());
        for f in schema.fields() {
            let c = validate_pg_ident(f.name())?;
            quoted_cols.push(format!("\"{c}\""));
        }

        let mut client = Client::connect(conn_url, NoTls)
            .map_err(|e| ArrowExtractError::Database(format!("PostgreSQL connect failed: {e}")))?;

        copy_batch_into_client(&mut client, batch, table_name, &qualified, &quoted_cols, create_table)
    }

    /// Stream an Arrow `RecordBatch` into PostgreSQL over hardened **Post-Quantum TLS 1.3**
    /// (`X25519MLKEM768` + mTLS + fail-closed policy attestation + SCRAM-SHA-256-PLUS channel binding).
    #[cfg(all(feature = "vault", feature = "postgres-tls"))]
    pub fn write_postgres_tls(
        batch: &RecordBatch,
        conn_url: &str,
        table_name: &str,
        create_table: bool,
        tls_cfg: hl7hippo_mllp::PqTlsClientConfig,
    ) -> Result<usize, ArrowExtractError> {
        let (_, qualified) = format_pg_table_name(table_name)?;
        let schema = batch.schema();
        let mut quoted_cols = Vec::with_capacity(schema.fields().len());
        for f in schema.fields() {
            let c = validate_pg_ident(f.name())?;
            quoted_cols.push(format!("\"{c}\""));
        }

        let mut pg_cfg: postgres::Config = conn_url
            .parse()
            .map_err(|e| ArrowExtractError::Format(format!("invalid PostgreSQL URL: {e}")))?;
        pg_cfg.ssl_mode(postgres::config::SslMode::Require);
        let tls = hl7hippo_vault::PqPostgresTls::new(tls_cfg);
        let mut client = pg_cfg
            .connect(tls)
            .map_err(|e| ArrowExtractError::Database(format!("PostgreSQL PQ-TLS connect failed: {e}")))?;

        copy_batch_into_client(&mut client, batch, table_name, &qualified, &quoted_cols, create_table)
    }

    fn copy_batch_into_client(
        client: &mut Client,
        batch: &RecordBatch,
        table_name: &str,
        qualified: &str,
        quoted_cols: &[String],
        create_table: bool,
    ) -> Result<usize, ArrowExtractError> {
        let schema = batch.schema();
        if create_table {
            let ddl = postgres_table_ddl(schema.as_ref(), table_name)?;
            client
                .batch_execute(&ddl)
                .map_err(|e| ArrowExtractError::Database(format!("PostgreSQL DDL failed: {e}")))?;
        }

        let copy_sql = format!(
            "COPY {qualified} ({}) FROM STDIN (FORMAT csv, NULL '\\N')",
            quoted_cols.join(", ")
        );
        let mut writer = client
            .copy_in(&copy_sql)
            .map_err(|e| ArrowExtractError::Database(format!("PostgreSQL COPY init failed: {e}")))?;

        let ncols = batch.num_columns();
        let nrows = batch.num_rows();
        let mut line = Vec::with_capacity(512);
        for row in 0..nrows {
            line.clear();
            for ci in 0..ncols {
                if ci > 0 {
                    line.push(b',');
                }
                match cell_as_string(batch.column(ci).as_ref(), row) {
                    Some(v) => write_csv_field(&mut line, &v)?,
                    None => line.extend_from_slice(b"\\N"),
                }
            }
            line.push(b'\n');
            writer.write_all(&line)?;
        }
        writer
            .finish()
            .map_err(|e| ArrowExtractError::Database(format!("PostgreSQL COPY finish failed: {e}")))?;
        Ok(nrows)
    }
}

#[cfg(feature = "postgres")]
pub use pg_sink_impl::write_postgres;
#[cfg(all(feature = "postgres", feature = "vault", feature = "postgres-tls"))]
pub use pg_sink_impl::write_postgres_tls;
