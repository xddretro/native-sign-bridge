from dataclasses import dataclass
from typing import Any


SUPPORTED_PROTOCOL_VERSION = "1.0"


@dataclass(frozen=True)
class ProtocolRequest:
    protocol_version: str
    request_id: str
    command: str
    origin: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class ProtocolResponse:
    request_id: str
    status: str
    result: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None

    def to_dictionary(self) -> dict[str, Any]:
        return {
            "protocolVersion": SUPPORTED_PROTOCOL_VERSION,
            "requestId": self.request_id,
            "status": self.status,
            "errorCode": self.error_code,
            "errorMessage": self.error_message,
            "result": self.result,
        }


def normalize_request_id(raw_request_id: Any) -> str:
    if isinstance(raw_request_id, str) and raw_request_id.strip():
        return raw_request_id.strip()

    return "unknown"


def _require_non_empty_string(raw_value: Any, field_name: str) -> str:
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError(f"Field '{field_name}' must be a non-empty string")

    return raw_value.strip()


def parse_protocol_request(raw_message: dict[str, Any]) -> ProtocolRequest:
    if not isinstance(raw_message, dict):
        raise ValueError("Message root must be a JSON object")

    protocol_version = _require_non_empty_string(
        raw_message.get("protocolVersion"),
        "protocolVersion",
    )

    if protocol_version != SUPPORTED_PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol version: {protocol_version}")

    request_id = _require_non_empty_string(raw_message.get("requestId"), "requestId")
    command = _require_non_empty_string(raw_message.get("command"), "command")
    origin = _require_non_empty_string(raw_message.get("origin"), "origin")
    payload = raw_message.get("payload", {})

    if not isinstance(payload, dict):
        raise ValueError("Field 'payload' must be a JSON object")

    return ProtocolRequest(
        protocol_version=protocol_version,
        request_id=request_id,
        command=command,
        origin=origin,
        payload=dict(payload),
    )


def create_success_response(
    request_id: str,
    result: dict[str, Any],
) -> ProtocolResponse:
    normalized_id = normalize_request_id(request_id)

    return ProtocolResponse(
        request_id=normalized_id,
        status="SUCCESS",
        result=dict(result),
    )


def create_error_response(
    request_id: str,
    error_code: str,
    error_message: str,
) -> ProtocolResponse:
    normalized_id = normalize_request_id(request_id)
    validated_code = _require_non_empty_string(error_code, "errorCode")
    validated_message = _require_non_empty_string(error_message, "errorMessage")

    return ProtocolResponse(
        request_id=normalized_id,
        status="ERROR",
        error_code=validated_code,
        error_message=validated_message,
    )