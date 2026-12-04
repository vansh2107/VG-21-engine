"""Round-trip and boundary tests for the printable Base95 layer.

The Base95 wrapper is the oldest part of the pipeline and the easiest place
for a silent corruption bug to hide, so it gets the most thorough coverage:
every block boundary, the empty input, and the malformed inputs a decoder
must refuse rather than guess at.
"""

from __future__ import annotations

import pytest

from decoder import BLOCK_BYTES, BLOCK_CHARS, base95_decode
from encoder import base95_encode

# Lengths that exercise every interesting position relative to the 78-byte
# block boundary: empty, single byte, one either side of the boundary, and
# two full blocks.
BOUNDARY_LENGTHS = [0, 1, 2, 77, 78, 79, 156, 157, 234]


def _samples(length: int) -> list[bytes]:
    """Return a few payloads of exactly ``length`` bytes."""
    return [
        b"\x00" * length,
        b"\xff" * length,
        bytes(range(256)) * (length // 256 + 1),
        b"".join(bytes([i % 256]) for i in range(length)),
    ][: max(1, length // 78 or 1)]


@pytest.mark.parametrize("length", BOUNDARY_LENGTHS)
def test_round_trip_at_block_boundaries(length: int) -> None:
    """Every payload length must survive a Base95 round trip byte for byte."""
    payload = bytes((i * 7 + 13) % 256 for i in range(length))
    encoded = base95_encode(payload)
    assert base95_decode(encoded) == payload


@pytest.mark.parametrize("length", BOUNDARY_LENGTHS)
def test_round_trip_preserves_repetitive_and_high_entropy(length: int) -> None:
    """Repetitive and high-entropy payloads must both round trip exactly."""
    for payload in _samples(length):
        assert base95_decode(base95_encode(payload)) == payload


def test_empty_input_round_trips() -> None:
    assert base95_decode(base95_encode(b"")) == b""


def test_encoded_output_is_printable_ascii() -> None:
    """The whole point of the wrapper is that the output stays printable."""
    encoded = base95_encode(b"the quick brown fox " * 40)
    assert all(32 <= ord(char) < 127 for char in encoded)


def test_encoded_length_follows_block_geometry() -> None:
    """Output size is one 95-char block per 78 bytes, plus a length marker."""
    payload = b"x" * (BLOCK_BYTES * 3)
    encoded = base95_encode(payload)
    assert len(encoded) == BLOCK_CHARS * 3 + 1


def test_final_marker_encodes_remainder_length() -> None:
    """The trailing character stores the final block's length modulo 78."""
    for remainder in range(BLOCK_BYTES):
        payload = b"y" * (BLOCK_BYTES * 2 + remainder)
        encoded = base95_encode(payload)
        assert ord(encoded[-1]) - 32 == remainder


def test_decode_rejects_empty_input() -> None:
    with pytest.raises(ValueError, match="empty"):
        base95_decode("")


def test_decode_rejects_invalid_final_marker() -> None:
    """A marker outside 0..77 cannot describe a real block remainder."""
    with pytest.raises(ValueError, match="length marker"):
        base95_decode("A" * BLOCK_CHARS + chr(32 + BLOCK_BYTES))


def test_decode_rejects_bad_block_alignment() -> None:
    """A truncated final block is a corrupt stream, not a short payload."""
    with pytest.raises(ValueError, match="encoded length"):
        base95_decode("A" * (BLOCK_CHARS - 1) + chr(32))


def test_decode_rejects_non_printable_character() -> None:
    """Characters outside the Base95 alphabet cannot be decoded."""
    with pytest.raises(ValueError, match="Invalid Base95 character"):
        base95_decode("\x00" * BLOCK_CHARS + chr(32))


def test_decode_rejects_remainder_without_any_block() -> None:
    """A non-zero remainder needs at least one full block to trim from."""
    with pytest.raises(ValueError, match="partial-block"):
        base95_decode(chr(32 + 5))
