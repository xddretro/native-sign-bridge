from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditRecord:
    request_id: str
    command: str
    origin: str
    status: str
    error_code: str | None = None
    certificate_thumbprint: str | None = None
    payload_mode: str | None = None
    sha256_hex: str | None = None

    def to_json_line(self) -> str:
        entry: dict[str, Any] = {
            "timestampUtc": datetime.now(timezone.utc).isoformat(),
            "requestId": self.request_id,
            "command": self.command,
            "origin": self.origin,
            "status": self.status,
            "errorCode": self.error_code,
            "certificateThumbprint": self.certificate_thumbprint,
            "payloadMode": self.payload_mode,
            "sha256Hex": self.sha256_hex,
        }
        return json.dumps(entry, ensure_ascii=False)


class AuditLogger:
    def __init__(self, log_file_path: Path) -> None:
        self._log_file_path = log_file_path

    def record_event(self, record: AuditRecord) -> None:
        self._log_file_path.parent.mkdir(parents=True, exist_ok=True)
        serialized_line = record.to_json_line() + "\n"

        with self._log_file_path.open("a", encoding="utf-8") as log_file:
            log_file.write(serialized_line)