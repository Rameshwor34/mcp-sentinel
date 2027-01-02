"""Shared size and JSON limits for local policy check input."""

from codecs import BOM_UTF8

from .enterprise_protocol import decode_json

MAX_BYTES = 1024 * 1024


def parse_cases(raw: bytes) -> list:
    if len(raw) > MAX_BYTES:
        raise ValueError("Fixtures exceed 1 MiB")
    cases = decode_json(raw.removeprefix(BOM_UTF8))
    if not isinstance(cases, list) or not 1 <= len(cases) <= 500:
        raise ValueError("Expected 1 to 500 cases")
    return cases
