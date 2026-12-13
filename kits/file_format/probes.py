import math
import re
import struct
import zlib
from pathlib import Path
from typing import Any


def _get_bytes(artifact_paths: list[str], index: int = 0) -> bytes:
    if not artifact_paths:
        raise ValueError("No target artifacts provided")
    idx = min(index, len(artifact_paths) - 1)
    return Path(artifact_paths[idx]).read_bytes()


def hex_view(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    data = _get_bytes(artifact_paths, params.get("artifact_index", 0))
    offset = params.get("offset", 0)
    length = params.get("length", 128)
    chunk = data[offset : offset + length]
    lines = []
    for i in range(0, len(chunk), 16):
        row = chunk[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in row)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append({"offset": f"0x{offset + i:04x}", "hex": hex_part, "ascii": ascii_part})
    return {
        "offset": offset,
        "length": len(chunk),
        "total_size": len(data),
        "lines": lines,
    }


def _shannon_entropy(chunk: bytes) -> float:
    if not chunk:
        return 0.0
    counts = [0] * 256
    for b in chunk:
        counts[b] += 1
    total = len(chunk)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return round(ent, 4)


def entropy_map(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    data = _get_bytes(artifact_paths, params.get("artifact_index", 0))
    chunk_size = params.get("chunk_size", 64)
    chunks = []
    for i in range(0, len(data), chunk_size):
        slice_bytes = data[i : i + chunk_size]
        chunks.append({"offset": i, "size": len(slice_bytes), "entropy": _shannon_entropy(slice_bytes)})
    mean_ent = round(sum(c["entropy"] for c in chunks) / len(chunks), 4) if chunks else 0.0
    return {"chunk_size": chunk_size, "mean_entropy": mean_ent, "chunks": chunks}


def string_extraction(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    data = _get_bytes(artifact_paths, params.get("artifact_index", 0))
    min_len = params.get("min_length", 4)
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    strings = [{"offset": m.start(), "value": m.group().decode("ascii", errors="replace")} for m in pattern.finditer(data)]
    return {"count": len(strings), "strings": strings[:100]}


def diff_samples(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    if not artifact_paths:
        raise ValueError("No target artifacts provided")
    samples = [Path(p).read_bytes() for p in artifact_paths]
    max_bytes = params.get("max_bytes", 64)
    min_len = min(min(len(s) for s in samples), max_bytes)
    constant_offsets = []
    variable_offsets = []
    for i in range(min_len):
        vals = {s[i] for s in samples}
        if len(vals) == 1:
            constant_offsets.append(i)
        else:
            variable_offsets.append(i)
    prefix_hex = samples[0][:min(16, min_len)].hex()
    return {
        "sample_count": len(samples),
        "constant_offsets": constant_offsets,
        "variable_offsets": variable_offsets,
        "prefix_hex": prefix_hex,
    }


def structure_template(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    if not artifact_paths:
        raise ValueError("No target artifacts provided")
    header_size = params.get("header_size", 8)
    has_crc32 = params.get("has_crc32", True)

    parsed_samples = []
    all_valid = True

    for p in artifact_paths:
        data = Path(p).read_bytes()
        crc_ok = True
        body_end = len(data)
        if has_crc32 and len(data) >= header_size + 4:
            expected_crc = struct.unpack(">I", data[-4:])[0]
            actual_crc = zlib.crc32(data[:-4]) & 0xFFFFFFFF
            crc_ok = expected_crc == actual_crc
            body_end = len(data) - 4

        header = data[:header_size]
        magic = header[:4].decode("ascii", errors="replace") if len(header) >= 4 else ""
        version = struct.unpack(">H", header[4:6])[0] if len(header) >= 6 else 0
        record_count = struct.unpack(">H", header[6:8])[0] if len(header) >= 8 else 0

        pos = header_size
        records = []
        valid_records = True
        while pos + 2 <= body_end and len(records) < max(record_count, 1000):
            rec_len = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            if pos + rec_len > body_end:
                valid_records = False
                break
            payload = data[pos : pos + rec_len]
            pos += rec_len
            records.append({"length": rec_len, "preview": payload[:32].decode("utf-8", errors="replace")})

        sample_valid = crc_ok and valid_records and (pos == body_end)
        if not sample_valid:
            all_valid = False
        parsed_samples.append(
            {
                "file": Path(p).name,
                "size": len(data),
                "magic": magic,
                "version": version,
                "record_count": len(records),
                "crc_ok": crc_ok,
                "valid": sample_valid,
            }
        )

    fields = [
        {"name": "magic", "offset": "0x00", "size": 4, "type": "char[4]"},
        {"name": "version", "offset": "0x04", "size": 2, "type": "uint16_be"},
        {"name": "record_count", "offset": "0x06", "size": 2, "type": "uint16_be"},
        {"name": "records", "offset": f"0x{header_size:02x}", "size": "variable", "type": "length_prefixed_record[]"},
    ]
    if has_crc32:
        fields.append({"name": "crc32", "offset": "EOF-4", "size": 4, "type": "uint32_be"})

    parser_stub = '''import struct, zlib

def parse_format(data: bytes) -> dict:
    magic = data[0:4].decode("ascii", errors="replace")
    version, record_count = struct.unpack(">HH", data[4:8])
    body_end = len(data) - 4
    expected_crc = struct.unpack(">I", data[body_end:])[0]
    if (zlib.crc32(data[:body_end]) & 0xFFFFFFFF) != expected_crc:
        raise ValueError("CRC32 mismatch")
    pos = 8
    records = []
    for _ in range(record_count):
        (rec_len,) = struct.unpack(">H", data[pos:pos+2])
        pos += 2
        records.append(data[pos:pos+rec_len])
        pos += rec_len
    return {"magic": magic, "version": version, "records": records}
'''
    return {
        "parsed_samples": parsed_samples,
        "all_valid": all_valid,
        "fields": fields,
        "parser_stub": parser_stub,
    }


def mutation_test(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    data = bytearray(_get_bytes(artifact_paths, 0))
    offset = min(params.get("offset", 0), max(0, len(data) - 1))
    mask = params.get("xor_mask", 255)
    orig = data[offset]
    mutated = orig ^ mask
    orig_crc = zlib.crc32(bytes(data[:-4])) & 0xFFFFFFFF if len(data) > 4 else 0
    data[offset] = mutated
    new_crc = zlib.crc32(bytes(data[:-4])) & 0xFFFFFFFF if len(data) > 4 else 0
    return {
        "offset": offset,
        "original_byte": orig,
        "mutated_byte": mutated,
        "crc_changed": orig_crc != new_crc,
    }
