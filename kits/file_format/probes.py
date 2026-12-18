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


def _build_parser_stub(endianness: str, fields: list[dict[str, Any]], checksum: dict[str, Any]) -> str:
    ep = ">" if endianness == "big" else "<"
    lines = [
        "import struct, zlib",
        "",
        "def parse_format(data: bytes) -> dict:",
        "    pos = 0",
        "    out = {}",
    ]
    cs_type = checksum.get("type", "none")
    cs_seed = int(checksum.get("seed", 0))
    cs_start = int(checksum.get("range_start", 0))
    cs_end = int(checksum.get("range_end", -4))

    if cs_type != "none":
        lines.append(f"    end_idx = len(data) + ({cs_end}) if {cs_end} < 0 else {cs_end}")
        if cs_type == "crc32":
            lines.append(f"    expected_cs = struct.unpack('{ep}I', data[end_idx:end_idx+4])[0]")
            lines.append(f"    actual_cs = zlib.crc32(data[{cs_start}:end_idx], {cs_seed}) & 0xFFFFFFFF")
        else:
            lines.append(f"    expected_cs = struct.unpack('{ep}I', data[end_idx:end_idx+4])[0]")
            lines.append(f"    actual_cs = zlib.adler32(data[{cs_start}:end_idx], {cs_seed}) & 0xFFFFFFFF")
        lines.append("    if actual_cs != expected_cs:")
        lines.append("        raise ValueError(f'Checksum mismatch: {actual_cs:#x} != {expected_cs:#x}')")
        lines.append("    body_end = end_idx")
    else:
        lines.append("    body_end = len(data)")

    for fld in fields:
        name = fld["name"]
        ftype = fld["type"]
        if ftype == "char":
            sz = int(fld.get("size", 4))
            lines.append(f"    out['{name}'] = data[pos:pos+{sz}].decode('ascii', errors='replace')")
            lines.append(f"    pos += {sz}")
        elif ftype == "bytes":
            sz = int(fld.get("size", 4))
            lines.append(f"    out['{name}'] = data[pos:pos+{sz}].hex()")
            lines.append(f"    pos += {sz}")
        elif ftype == "uint8":
            lines.append(f"    out['{name}'] = data[pos]")
            lines.append("    pos += 1")
        elif ftype == "uint16":
            lines.append(f"    out['{name}'] = struct.unpack('{ep}H', data[pos:pos+2])[0]")
            lines.append("    pos += 2")
        elif ftype == "uint32":
            lines.append(f"    out['{name}'] = struct.unpack('{ep}I', data[pos:pos+4])[0]")
            lines.append("    pos += 4")
        elif ftype == "length_prefixed_records":
            lw = int(fld.get("length_width", 2))
            fmt = {1: "B", 2: "H", 4: "I"}[lw]
            cf = fld.get("count_field")
            lines.append(f"    records = []")
            if cf:
                lines.append(f"    for _ in range(out.get('{cf}', 0)):")
            else:
                lines.append("    while pos < body_end:")
            lines.append(f"        rec_len = struct.unpack('{ep}{fmt}', data[pos:pos+{lw}])[0]")
            lines.append(f"        pos += {lw}")
            lines.append("        if pos + rec_len > body_end: raise ValueError('Record exceeds bounds')")
            lines.append("        records.append(data[pos:pos+rec_len].decode('utf-8', errors='replace'))")
            lines.append("        pos += rec_len")
            lines.append(f"    out['{name}'] = records")

    lines.append("    if pos != body_end: raise ValueError(f'Trailing unparsed bytes: {body_end - pos}')")
    lines.append("    return out")
    return "\n".join(lines) + "\n"


def structure_template(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    if not artifact_paths:
        raise ValueError("No target artifacts provided")
    endianness = params.get("endianness", "big")
    fields_spec = params.get("fields")
    if not fields_spec:
        fields_spec = [
            {"name": "magic", "type": "char", "size": 4},
            {"name": "version", "type": "uint16"},
            {"name": "record_count", "type": "uint16"},
            {"name": "records", "type": "length_prefixed_records", "length_width": 2, "count_field": "record_count"},
        ]
    checksum_spec = params.get("checksum")
    if not checksum_spec:
        checksum_spec = {"type": "crc32" if params.get("has_crc32", True) else "none", "seed": 0, "range_start": 0, "range_end": -4}

    parser_stub = _build_parser_stub(endianness, fields_spec, checksum_spec)
    ns: dict[str, Any] = {}
    exec(compile(parser_stub, "<generated_parser>", "exec"), ns)
    parse_fn = ns["parse_format"]

    parsed_samples = []
    all_valid = True
    for p in artifact_paths:
        data = Path(p).read_bytes()
        try:
            parsed = parse_fn(data)
            parsed_samples.append({"file": Path(p).name, "size": len(data), "valid": True, "parsed": parsed})
        except Exception as exc:
            all_valid = False
            parsed_samples.append({"file": Path(p).name, "size": len(data), "valid": False, "error": str(exc)})

    field_table = []
    offset_cursor = 0
    for fld in fields_spec:
        ftype = fld["type"]
        sz_map = {"uint8": 1, "uint16": 2, "uint32": 4}
        sz: Any = fld.get("size", sz_map.get(ftype, "variable"))
        field_table.append(
            {
                "name": fld["name"],
                "offset": f"0x{offset_cursor:02x}" if isinstance(offset_cursor, int) else "variable",
                "size": sz,
                "type": f"{ftype} ({endianness})" if ftype in ("uint16", "uint32", "length_prefixed_records") else ftype,
            }
        )
        if isinstance(sz, int) and isinstance(offset_cursor, int):
            offset_cursor += sz
        else:
            offset_cursor = "variable"
    if checksum_spec.get("type", "none") != "none":
        field_table.append({"name": checksum_spec["type"], "offset": "EOF-4", "size": 4, "type": f"uint32_{endianness[0]}e"})

    ksy_lines = [
        "meta:",
        "  id: inferred_format",
        f"  endian: {'be' if endianness == 'big' else 'le'}",
        "seq:",
    ]
    for fld in fields_spec:
        ftype = fld["type"]
        name = fld["name"]
        if ftype in ("char", "bytes"):
            ksy_lines.append(f"  - id: {name}")
            if ftype == "char":
                ksy_lines.append("    type: str")
                ksy_lines.append("    encoding: ASCII")
            ksy_lines.append(f"    size: {int(fld.get('size', 4))}")
        elif ftype == "uint8":
            ksy_lines.append(f"  - id: {name}")
            ksy_lines.append("    type: u1")
        elif ftype == "uint16":
            ksy_lines.append(f"  - id: {name}")
            ksy_lines.append("    type: u2")
        elif ftype == "uint32":
            ksy_lines.append(f"  - id: {name}")
            ksy_lines.append("    type: u4")
        elif ftype == "length_prefixed_records":
            ksy_lines.append(f"  - id: {name}")
            ksy_lines.append("    type: record")
            ksy_lines.append("    repeat: eos")

    return {
        "parsed_samples": parsed_samples,
        "all_valid": all_valid,
        "fields": field_table,
        "parser_stub": parser_stub,
        "kaitai_ksy": "\n".join(ksy_lines) + "\n",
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
