from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from native_host.src.audit_logger import AuditLogger, AuditRecord
from native_host.src.certificate_store import CertificateStore
from native_host.src.protocol_messages import create_error_response
from native_host.src.request_dispatcher import RequestDispatcher
from native_host.src.stdio_transport import (
    NativeMessageTransport,
    create_standard_stream_transport,
)


def _handle_transport_error(
    transport: NativeMessageTransport,
    audit_logger: AuditLogger,
    transport_error: Exception,
) -> None:
    audit_logger.record_event(
        AuditRecord(
            request_id="unknown",
            command="TRANSPORT_READ",
            origin="unknown",
            status="ERROR",
            error_code="INVALID_MESSAGE_FORMAT",
        )
    )

    if isinstance(transport_error, ValueError):
        error_response = create_error_response(
            "unknown",
            "INVALID_MESSAGE_FORMAT",
            str(transport_error),
        )
        transport.write_message(error_response.to_dictionary())


def run_host_loop(
    transport: NativeMessageTransport,
    dispatcher: RequestDispatcher,
    audit_logger: AuditLogger,
) -> None:
    while True:
        try:
            raw_message = transport.read_message()
        except (EOFError, ValueError) as transport_error:
            _handle_transport_error(transport, audit_logger, transport_error)
            break

        if raw_message is None:
            break

        response = dispatcher.dispatch_raw_message(raw_message)
        transport.write_message(response.to_dictionary())


def main() -> None:
    certificates_directory = PROJECT_ROOT / "certificates"
    audit_log_path = PROJECT_ROOT / "logs" / "operations.log"

    certificate_store = CertificateStore(certificates_directory)
    audit_logger = AuditLogger(audit_log_path)
    dispatcher = RequestDispatcher(certificate_store, audit_logger)
    transport = create_standard_stream_transport()

    run_host_loop(transport, dispatcher, audit_logger)


if __name__ == "__main__":
    main()