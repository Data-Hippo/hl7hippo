from typing import Any, Literal, Sequence

__version__: str

class Message:
    @property
    def segment_count(self) -> int: ...
    @property
    def message_type(self) -> str | None: ...
    @property
    def trigger_event(self) -> str | None: ...
    @property
    def control_id(self) -> str | None: ...
    @property
    def version(self) -> str | None: ...
    def get(self, path: str) -> str | None: ...
    def __getitem__(self, path: str) -> str: ...
    def __len__(self) -> int: ...
    def segment_ids(self) -> list[str]: ...
    def segment_fields(self, seg_id: str, occurrence: int = 0) -> list[str] | None: ...
    def segments(self, seg_id: str) -> list[list[str]]: ...
    def raw_bytes(self) -> bytes: ...
    def to_json(self) -> str: ...
    def to_fhir_json(self, version: Literal["R4", "R5"] = "R4") -> str: ...
    def ack(self, code: str = "AA", text: str | None = None) -> bytes: ...
    def redact(self, targets: Sequence[tuple[str, int]], replacement: str = "REDACTED") -> bytes: ...
    def safe_harbor(
        self,
        replacement: str = "[REDACTED]",
        reference_year: int = 2026,
        suppress_age_over_89: bool = True,
        preserve_year_only: bool = True,
        preserve_zip3: bool = True,
        redact_obx_narrative: bool = False,
        redact_nte: bool = True,
        pseudonym_key: bytes | None = None,
    ) -> bytes: ...

class Parser:
    def __init__(self, strict: bool = False) -> None: ...
    def parse(self, data: bytes | str) -> Message: ...
    def extract(self, data: bytes | str, paths: Sequence[str]) -> list[str | None]: ...
    def count_segments(self, data: bytes | str) -> int: ...
    def to_fhir_json(self, data: bytes | str, version: Literal["R4", "R5"] = "R4") -> str: ...

class Header:
    sending_app: str
    sending_facility: str
    receiving_app: str
    receiving_facility: str
    timestamp: str
    message_type: str
    trigger_event: str
    message_structure: str
    control_id: str
    processing_id: str
    version: str

class ArrowBatch:
    @property
    def num_rows(self) -> int: ...
    @property
    def num_columns(self) -> int: ...
    @property
    def column_names(self) -> list[str]: ...
    def __arrow_c_schema__(self) -> Any: ...
    def __arrow_c_array__(self, requested_schema: Any = None) -> tuple[Any, Any]: ...
    def __arrow_c_stream__(self, requested_schema: Any = None) -> Any: ...
    def to_pyarrow(self) -> Any: ...
    def to_polars(self) -> Any: ...
    def to_parquet(self, path: str) -> None: ...
    def to_json(self, path: str) -> None: ...
    def to_ndjson(self, path: str) -> None: ...
    def to_delta(self, table_dir: str, mode: Literal["append", "overwrite"] = "append") -> dict[str, Any]: ...
    def to_iceberg(self, table_dir: str, mode: Literal["append", "overwrite"] = "append") -> dict[str, Any]: ...
    def to_postgres(self, conn_url: str, table_name: str, create_table: bool = True) -> int: ...
    def to_postgres_tls(
        self,
        conn_url: str,
        table_name: str,
        tls_config: PqTlsClientConfig,
        create_table: bool = True,
    ) -> int: ...
    def postgres_ddl(self, table_name: str) -> str: ...
    def to_pydict(self) -> dict[str, list[str | int | None]]: ...

class TokenVault:
    def __init__(
        self,
        postgres_url: str | None = None,
        schema_name: str = "vault",
        init_schema: bool = True,
        tls_config: PqTlsClientConfig | None = None,
    ) -> None: ...
    def kek_public_key_json(self) -> str: ...
    def audit_verifying_key_json(self) -> str: ...
    def verify_receipt(self, receipt: dict[str, Any]) -> bool: ...
    def export_vault_batch(self, tenant_id: str) -> ArrowBatch: ...
    @staticmethod
    def postgres_ddl(schema_name: str = "vault") -> str: ...
    @staticmethod
    def governed_view_ddl(
        view_schema: str,
        view_name: str,
        analytical_schema: str,
        analytical_table: str,
        vault_schema: str = "vault",
        token_column: str = "patient_token",
    ) -> str: ...

class MllpDecoder:
    def __init__(self) -> None: ...
    def feed(self, chunk: bytes) -> list[bytes]: ...

class HeaderRouter:
    def __init__(self, default_destination: str | None = None) -> None: ...
    def add_rule(
        self,
        destination: str,
        message_type: str | None = None,
        trigger_event: str | None = None,
        sending_app: str | None = None,
        sending_facility: str | None = None,
        version_prefix: str | None = None,
    ) -> None: ...
    def route(self, data: bytes | str) -> str | None: ...

SecurityProfileName = Literal["cnsa2_strict", "pq_strict", "pq_hybrid"]

class PqTlsClientConfig:
    def __init__(
        self,
        root_ca_pem: bytes,
        profile: SecurityProfileName = "pq_strict",
        client_cert_pem: bytes | None = None,
        client_key_pem: bytes | None = None,
        pin_cert_sha256_hex: Sequence[str] | None = None,
    ) -> None: ...
    @property
    def profile(self) -> str: ...
    @property
    def has_client_auth(self) -> bool: ...

class PqTlsServerConfig:
    def __init__(
        self,
        server_cert_pem: bytes,
        server_key_pem: bytes,
        profile: SecurityProfileName = "pq_strict",
        client_ca_pem: bytes | None = None,
        require_client_auth: bool = True,
    ) -> None: ...
    @property
    def profile(self) -> str: ...
    @property
    def require_client_auth(self) -> bool: ...

class MllpTlsClient:
    def __init__(self, addr: str, server_name: str, tls_config: PqTlsClientConfig) -> None: ...
    def attestation(self) -> dict[str, Any]: ...
    def send_and_recv(self, payload: bytes | str) -> bytes: ...

class HttpsClient:
    def __init__(self, tls_config: PqTlsClientConfig) -> None: ...
    def post(
        self,
        addr: str,
        server_name: str,
        path: str,
        content_type: str,
        body: bytes | str,
    ) -> tuple[int, bytes, dict[str, Any]]: ...
    def post_hl7(
        self,
        addr: str,
        server_name: str,
        path: str,
        hl7: bytes | str,
    ) -> tuple[int, bytes, dict[str, Any]]: ...
    def post_fhir(
        self,
        addr: str,
        server_name: str,
        path: str,
        fhir_json: bytes | str,
    ) -> tuple[int, bytes, dict[str, Any]]: ...

class ReplayWindow:
    def __init__(self) -> None: ...
    @property
    def highest_seq(self) -> int: ...
    def check_and_record(self, seq_no: int) -> None: ...

class PqEndpoint:
    def __init__(self) -> None: ...
    def kem_public_key_json(self) -> str: ...
    def verifying_key_json(self) -> str: ...
    def seal(
        self,
        tenant_id: str,
        sender_id: str,
        recipient_id: str,
        seq_no: int,
        recipient_kem_public_key_json: str,
        payload: bytes | str,
        content_type: str = "application/hl7-v2",
        timestamp_epoch_ms: int = 0,
    ) -> str: ...
    def open(
        self,
        envelope_json: str,
        expected_tenant_id: str,
        expected_sender_id: str,
        expected_recipient_id: str,
        sender_verifying_key_json: str,
        replay_window: ReplayWindow | None = None,
    ) -> bytes: ...

def parse(data: bytes | str, strict: bool = False) -> Message: ...
def parse_header(data: bytes | str) -> Header: ...
def split_messages(data: bytes | str) -> list[bytes]: ...
def parse_batch_count(data: bytes | str, strict: bool = False) -> tuple[int, int]: ...
def extract_arrow(
    messages: bytes | str | Sequence[bytes | str],
    paths: Sequence[str],
    columns: Sequence[str] | None = None,
    strict: bool = False,
) -> ArrowBatch: ...
def file_to_parquet(
    hl7_path: str,
    parquet_path: str,
    paths: Sequence[str],
    columns: Sequence[str] | None = None,
    strict: bool = False,
) -> int: ...
def to_fhir_json(data: bytes | str, version: Literal["R4", "R5"] = "R4") -> str: ...
def batch_to_fhir_ndjson(data: bytes | str, version: Literal["R4", "R5"] = "R4") -> bytes: ...
def fhir_to_hl7(data: bytes | str) -> bytes: ...
def validate_fhir(data: bytes | str, version: Literal["R4", "R5"] = "R4") -> dict[str, Any]: ...
def safe_harbor(
    data: bytes | str,
    replacement: str = "[REDACTED]",
    reference_year: int = 2026,
    suppress_age_over_89: bool = True,
    preserve_year_only: bool = True,
    preserve_zip3: bool = True,
    redact_obx_narrative: bool = False,
    redact_nte: bool = True,
    pseudonym_key: bytes | None = None,
) -> bytes: ...
def safe_harbor_with_audit(
    data: bytes | str,
    replacement: str = "[REDACTED]",
    reference_year: int = 2026,
    suppress_age_over_89: bool = True,
    preserve_year_only: bool = True,
    preserve_zip3: bool = True,
    redact_obx_narrative: bool = False,
    redact_nte: bool = True,
    pseudonym_key: bytes | None = None,
) -> tuple[bytes, dict[str, int]]: ...
def batch_safe_harbor(
    data: bytes | str,
    replacement: str = "[REDACTED]",
    reference_year: int = 2026,
    suppress_age_over_89: bool = True,
    preserve_year_only: bool = True,
    preserve_zip3: bool = True,
    redact_obx_narrative: bool = False,
    redact_nte: bool = True,
    pseudonym_key: bytes | None = None,
    strict: bool = False,
) -> tuple[bytes, dict[str, int]]: ...
def mllp_frame(payload: bytes | str) -> bytes: ...
def simd_backend() -> str: ...
def tokenize(
    data: bytes | str,
    vault: TokenVault,
    tenant_id: str,
    granularity: Literal["entity", "field"] = "entity",
    safe_harbor: bool = True,
    reference_year: int = 2027,
    extra_fields: Sequence[tuple[str, str, str]] | None = None,
    strict: bool = False,
) -> tuple[bytes, dict[str, Any]]: ...
def detokenize(
    tokenized_data: bytes | str,
    vault: TokenVault,
    tenant_id: str,
    actor: str,
    purpose: str,
    granularity: Literal["entity", "field"] = "entity",
    extra_fields: Sequence[tuple[str, str, str]] | None = None,
    strict: bool = False,
) -> tuple[bytes, dict[str, Any]]: ...
def extract_tokenized(
    messages: bytes | str | Sequence[bytes | str],
    vault: TokenVault,
    tenant_id: str,
    paths: Sequence[str],
    columns: Sequence[str] | None = None,
    granularity: Literal["entity", "field"] = "entity",
    safe_harbor: bool = True,
    reference_year: int = 2027,
    extra_fields: Sequence[tuple[str, str, str]] | None = None,
    strict: bool = False,
) -> tuple[ArrowBatch, ArrowBatch, dict[str, Any]]: ...
