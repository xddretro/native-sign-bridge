import json
import os
import struct
from sys import stdin, stdout
from typing import Any, BinaryIO


LENGTH_PREFIX_BYTES = 4
DEFAULT_MAX_INCOMING_BYTES = 2_097_152
MAX_OUTGOING_BYTES = 1_048_576


def configure_binary_standard_streams() -> None:
    if os.name != "nt":
        return

    import msvcrt

    msvcrt.setmode(stdin.fileno(), os.O_BINARY)
    msvcrt.setmode(stdout.fileno(), os.O_BINARY)


def read_exact_bytes(input_stream: BinaryIO, byte_count: int) -> bytes:
    collected = bytearray()

    while len(collected) < byte_count:
        chunk = input_stream.read(byte_count - len(collected))

        if not chunk:
            raise EOFError("Unexpected end of stream while reading native message")

        collected.extend(chunk)

    return bytes(collected)


def decode_json_message(payload_bytes: bytes) -> dict[str, Any]:
    try:
        parsed_message = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("Invalid UTF-8 JSON in native message") from error

    if not isinstance(parsed_message, dict):
        raise ValueError("Native message root must be a JSON object")

    return parsed_message


class NativeMessageTransport:
    def __init__(
        self,
        input_stream: BinaryIO,
        output_stream: BinaryIO,
        max_incoming_bytes: int = DEFAULT_MAX_INCOMING_BYTES,
    ) -> None:
        self._input_stream = input_stream
        self._output_stream = output_stream
        self._max_incoming_bytes = max_incoming_bytes

    def read_message(self) -> dict[str, Any] | None:
        first_chunk = self._input_stream.read(LENGTH_PREFIX_BYTES)

        if not first_chunk:
            return None

        if len(first_chunk) < LENGTH_PREFIX_BYTES:
            remaining = read_exact_bytes(
                self._input_stream,
                LENGTH_PREFIX_BYTES - len(first_chunk),
            )
            header_bytes = first_chunk + remaining
        else:
            header_bytes = first_chunk

        message_length = struct.unpack("=I", header_bytes)[0]

        if message_length <= 0 or message_length > self._max_incoming_bytes:
            raise ValueError(f"Invalid incoming message length: {message_length}")

        payload_bytes = read_exact_bytes(self._input_stream, message_length)

        return decode_json_message(payload_bytes)

    def write_message(self, message: dict[str, Any]) -> None:
        if not isinstance(message, dict):
            raise ValueError("Outgoing message must be a dictionary")

        encoded_payload = json.dumps(message, ensure_ascii=False).encode("utf-8")
        payload_length = len(encoded_payload)

        if payload_length <= 0 or payload_length > MAX_OUTGOING_BYTES:
            raise ValueError("Outgoing message exceeds 1 MB Native Messaging limit")

        length_header = struct.pack("=I", payload_length)
        self._output_stream.write(length_header + encoded_payload)
        self._output_stream.flush()


def create_standard_stream_transport() -> NativeMessageTransport:
    configure_binary_standard_streams()

    return NativeMessageTransport(stdin.buffer, stdout.buffer)