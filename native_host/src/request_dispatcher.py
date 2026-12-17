from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from native_host.src.audit_logger import AuditLogger, AuditRecord
from native_host.src.certificate_store import (
    CertificateNotFoundError,
    CertificateStore,
    ContainerAuthenticationError,
    UnlockedSigningCredentials,
)
from native_host.src.cms_service import (
    PayloadTooLargeError,
    resolve_target_bytes,
    sign_payload,
    verify_detached_cms_signature,
)
from native_host.src.confirmation_dialog import (
    ConfirmationDecision,
    SigningConfirmationContext,
    prompt_signing_confirmation,
)
from native_host.src.protocol_messages import (
    ProtocolRequest,
    ProtocolResponse,
    create_error_response,
    create_success_response,
    normalize_request_id,
    parse_protocol_request,
)


COMMAND_LIST_CERTIFICATES = "LIST_CERTIFICATES"
COMMAND_SIGN_PAYLOAD = "SIGN_PAYLOAD"
COMMAND_VERIFY_SIGNATURE = "VERIFY_SIGNATURE"

ERROR_INVALID_FORMAT = "INVALID_MESSAGE_FORMAT"
ERROR_PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
ERROR_CERTIFICATE_NOT_FOUND = "CERTIFICATE_NOT_FOUND"
ERROR_USER_CANCELLED = "USER_CANCELLED"
ERROR_AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
ERROR_SIGNING_FAILED = "SIGNING_ERROR"

ConfirmationCallback = Callable[[SigningConfirmationContext], ConfirmationDecision]


class _ProtocolCommandError(Exception):
    def __init__(self, error_code: str, error_message: str) -> None:
        super().__init__(error_message)
        self.error_code = error_code
        self.error_message = error_message


@dataclass
class _DispatchAuditState:
    request_id: str = "unknown"
    command: str = "UNKNOWN"
    origin: str = "unknown"
    certificate_thumbprint: str | None = None
    payload_mode: str | None = None
    sha256_hex: str | None = None


def _require_payload_string(payload: dict[str, Any], field_name: str) -> str:
    raw_value = payload.get(field_name)

    if not isinstance(raw_value, str) or not raw_value.strip():
        raise ValueError(f"Payload field '{field_name}' must be a non-empty string")

    return raw_value.strip()


def _extract_document_name(payload: dict[str, Any]) -> str:
    raw_name = payload.get("documentName")

    if isinstance(raw_name, str) and raw_name.strip():
        return raw_name.strip()[:120]

    return "unnamed_document"


def _map_exception_to_error(error: Exception) -> tuple[str, str]:
    if isinstance(error, _ProtocolCommandError):
        return error.error_code, error.error_message

    if isinstance(error, CertificateNotFoundError):
        return ERROR_CERTIFICATE_NOT_FOUND, str(error)

    if isinstance(error, ContainerAuthenticationError):
        return ERROR_AUTHENTICATION_FAILED, str(error)

    if isinstance(error, PayloadTooLargeError):
        return ERROR_PAYLOAD_TOO_LARGE, str(error)

    if isinstance(error, ValueError):
        return ERROR_INVALID_FORMAT, str(error)

    return ERROR_SIGNING_FAILED, "Internal native host error"


class RequestDispatcher:
    def __init__(
        self,
        certificate_store: CertificateStore,
        audit_logger: AuditLogger,
        confirmation_callback: ConfirmationCallback = prompt_signing_confirmation,
    ) -> None:
        self._certificate_store = certificate_store
        self._audit_logger = audit_logger
        self._confirmation_callback = confirmation_callback

    def dispatch_raw_message(self, raw_message: dict[str, Any]) -> ProtocolResponse:
        raw_id = raw_message.get("requestId") if isinstance(raw_message, dict) else None
        audit_state = _DispatchAuditState(request_id=normalize_request_id(raw_id))

        try:
            request = parse_protocol_request(raw_message)
            audit_state.request_id = request.request_id
            audit_state.command = request.command
            audit_state.origin = request.origin

            result_payload = self._route_command(request, audit_state)
            self._record_audit(audit_state, status="SUCCESS", error_code=None)
            return create_success_response(request.request_id, result_payload)
        except Exception as error:
            error_code, error_message = _map_exception_to_error(error)
            self._record_audit(audit_state, status="ERROR", error_code=error_code)
            return create_error_response(
                audit_state.request_id,
                error_code,
                error_message,
            )

    def _route_command(
        self,
        request: ProtocolRequest,
        audit_state: _DispatchAuditState,
    ) -> dict[str, Any]:
        if request.command == COMMAND_LIST_CERTIFICATES:
            summaries = self._certificate_store.list_certificates()
            return {"certificates": [item.to_dictionary() for item in summaries]}

        if request.command == COMMAND_SIGN_PAYLOAD:
            return self._handle_sign_payload(request, audit_state)

        if request.command == COMMAND_VERIFY_SIGNATURE:
            return self._handle_verify_signature(request, audit_state)

        raise ValueError(f"Unsupported command: {request.command}")

    def _handle_sign_payload(
        self,
        request: ProtocolRequest,
        audit_state: _DispatchAuditState,
    ) -> dict[str, Any]:
        thumbprint = _require_payload_string(request.payload, "thumbprint")
        payload_mode = _require_payload_string(request.payload, "payloadMode")
        raw_data = _require_payload_string(request.payload, "data")
        document_name = _extract_document_name(request.payload)

        audit_state.payload_mode = payload_mode
        certificate = self._certificate_store.find_certificate(thumbprint)
        audit_state.certificate_thumbprint = certificate.thumbprint

        if not certificate.is_valid_now:
            raise _ProtocolCommandError(
                ERROR_SIGNING_FAILED,
                "Selected certificate is expired or not yet valid",
            )

        target_bytes, sha256_hex = resolve_target_bytes(payload_mode, raw_data)
        audit_state.sha256_hex = sha256_hex

        confirmation_context = SigningConfirmationContext(
            origin=request.origin,
            document_name=document_name,
            payload_mode=payload_mode,
            target_bytes=target_bytes,
            sha256_hex=sha256_hex,
            certificate=certificate,
        )
        decision = self._confirmation_callback(confirmation_context)

        if not decision.is_confirmed:
            raise _ProtocolCommandError(
                ERROR_USER_CANCELLED,
                "Signing operation was cancelled by user",
            )

        credentials = self._unlock_credentials(
            certificate.thumbprint,
            decision.pin_code or "",
        )
        return self._execute_cms_signing(credentials, payload_mode, raw_data)

    def _unlock_credentials(
        self,
        thumbprint: str,
        pin_code: str,
    ) -> UnlockedSigningCredentials:
        try:
            return self._certificate_store.unlock_credentials(thumbprint, pin_code)
        except (CertificateNotFoundError, ContainerAuthenticationError):
            raise
        except Exception as error:
            raise _ProtocolCommandError(
                ERROR_SIGNING_FAILED,
                f"Failed to load PKCS12 credentials: {error}",
            ) from error

    def _execute_cms_signing(
        self,
        credentials: UnlockedSigningCredentials,
        payload_mode: str,
        raw_data: str,
    ) -> dict[str, Any]:
        try:
            signature_result = sign_payload(credentials, payload_mode, raw_data)
        except Exception as error:
            raise _ProtocolCommandError(
                ERROR_SIGNING_FAILED,
                f"CMS signature generation failed: {error}",
            ) from error

        return signature_result.to_dictionary()

    def _handle_verify_signature(
        self,
        request: ProtocolRequest,
        audit_state: _DispatchAuditState,
    ) -> dict[str, Any]:
        payload_mode = _require_payload_string(request.payload, "payloadMode")
        raw_data = _require_payload_string(request.payload, "data")
        signature_base64 = _require_payload_string(request.payload, "signatureBase64")

        audit_state.payload_mode = payload_mode
        target_bytes, sha256_hex = resolve_target_bytes(payload_mode, raw_data)
        audit_state.sha256_hex = sha256_hex

        trusted_authorities = self._certificate_store.load_trusted_ca_certificates()
        verification = verify_detached_cms_signature(
            target_bytes,
            signature_base64,
            trusted_authorities,
        )
        audit_state.certificate_thumbprint = verification.signer_thumbprint
        return verification.to_dictionary()

    def _record_audit(
        self,
        audit_state: _DispatchAuditState,
        status: str,
        error_code: str | None,
    ) -> None:
        self._audit_logger.record_event(
            AuditRecord(
                request_id=audit_state.request_id,
                command=audit_state.command,
                origin=audit_state.origin,
                status=status,
                error_code=error_code,
                certificate_thumbprint=audit_state.certificate_thumbprint,
                payload_mode=audit_state.payload_mode,
                sha256_hex=audit_state.sha256_hex,
            )
        )