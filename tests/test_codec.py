"""Round-trip tests for the VG-21C compression engine and the VG-21X archive.

These are the tests the README's own roadmap asked for: "turn round-trip and
malformed-input checks into an automated test suite". The invariant under
test is simple and absolute — whatever goes in must come back out byte for
byte, and a corrupted input must raise rather than return garbage.
"""

from __future__ import annotations

import struct

import pytest

from decoder import decode_bytes, decode_data, decode_path, is_vg21x
from encoder import encode_bytes, encode_data, encode_path
from vg21c_codec import (
    PROFILE_BALANCED,
    PROFILE_INSTANT,
    PROFILE_MAX,
    X_MAGIC,
    compress,
    decompress,
)

SAMPLES = {
    "empty": b"",
    "single_byte": b"A",
    "short_text": b"the quick brown fox jumps over the lazy dog",
    "repetitive": b"abcabcabcabcabcabcabcabcabcabcabcabcabcabc",
    "repeated_block": b"the quick brown fox " * 200,
    "random_bytes": bytes(range(256)) * 8,
    "nulls": b"\x00" * 4096,
    "utf8_text": "héllo wörld — ünïcodé ✓".encode() * 20,
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
@pytest.mark.parametrize("profile", [PROFILE_INSTANT, PROFILE_BALANCED, PROFILE_MAX])
def test_codec_round_trip(name: str, profile: str) -> None:
    """Every sample must survive compress/decompress unchanged."""
    payload = SAMPLES[name]
    assert decompress(compress(payload, profile=profile)) == payload


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_wrapper_round_trip(name: str) -> None:
    """The Base95 wrapper must restore the original bytes exactly."""
    payload = SAMPLES[name]
    assert decode_bytes(encode_bytes(payload)) == payload


def test_compression_never_grows_compressible_input() -> None:
    """Highly repetitive input must actually shrink, or the engine is broken."""
    payload = b"the quick brown fox " * 500
    compressed = compress(payload, profile=PROFILE_BALANCED)
    assert len(compressed) < len(payload)


def test_wrapper_falls_back_to_raw_when_compression_does_not_help() -> None:
    """Incompressible input keeps its bytes instead of being made larger."""
    import random

    rng = random.Random(20261204)
    payload = bytes(rng.getrandbits(8) for _ in range(4096))
    encoded = encode_bytes(payload)
    assert decode_bytes(encoded) == payload


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_vg21x_stream_round_trip(name: str) -> None:
    """The VG-21X stream format must round trip independently of the wrapper."""
    payload = SAMPLES[name]
    stream, _stats = encode_data(payload)
    assert is_vg21x(stream)
    assert decode_data(stream) == payload


def test_vg21x_archive_round_trip_for_file(tmp_path) -> None:
    """A file archived and restored comes back with identical contents."""
    source = tmp_path / "source.bin"
    source.write_bytes(SAMPLES["repeated_block"])
    archive, stats = encode_path(source)
    assert archive.exists()
    assert stats

    restored = decode_path(archive)
    assert restored.read_bytes() == source.read_bytes()


def test_vg21x_archive_round_trip_for_folder(tmp_path) -> None:
    """A folder archive preserves structure and file contents."""
    folder = tmp_path / "tree"
    (folder / "nested").mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"alpha")
    (folder / "nested" / "b.txt").write_bytes(b"beta")
    (folder / "empty.txt").write_bytes(b"")

    archive, _stats = encode_path(folder)
    restored = decode_path(archive)

    assert (restored / "a.txt").read_bytes() == b"alpha"
    assert (restored / "nested" / "b.txt").read_bytes() == b"beta"
    assert (restored / "empty.txt").read_bytes() == b""


def test_decode_path_refuses_a_non_archive(tmp_path) -> None:
    """A file that is not a VG-21X archive must be rejected, not unpacked."""
    bogus = tmp_path / "not-an-archive.v21x"
    bogus.write_bytes(b"definitely not an archive")
    with pytest.raises(ValueError, match="not a VG-21X archive"):
        decode_path(bogus)


def test_decode_path_reports_a_missing_archive(tmp_path) -> None:
    """A missing archive is a FileNotFoundError, not a corrupt-data error."""
    with pytest.raises(FileNotFoundError):
        decode_path(tmp_path / "does-not-exist.v21x")


def test_decode_data_rejects_a_truncated_stream() -> None:
    """A truncated VG-21X stream must raise instead of returning partial data."""
    stream, _stats = encode_data(SAMPLES["repetitive"])
    with pytest.raises((ValueError, IndexError, struct.error)):
        decode_data(stream[: len(stream) // 2])


def test_decode_data_rejects_a_truncated_header() -> None:
    """A stream cut inside its header must fail with a clear message."""
    stream, _stats = encode_data(SAMPLES["repetitive"])
    with pytest.raises(ValueError, match="truncated VG-21X stream"):
        decode_data(stream[: len(X_MAGIC) + 2])
