import json
import os
import struct
import zlib
from pathlib import Path

os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.probes.scope_proxy import ScopeEnforcingProxy  # noqa: E402
from app.probes.sdk import KitRegistry, build_container_command, execute_probe  # noqa: E402


def test_container_sandbox_command_hardening():
    reg = KitRegistry()
    _, probe = reg.get_probe("file_format__hex_view")
    cmd = build_container_command("file_format", probe, [__file__])
    joined = " ".join(cmd)
    assert "--network=none" in joined
    assert "--read-only" in joined
    assert "--user 1000:1000" in joined
    assert "--security-opt seccomp=" in joined
    assert ":ro" in joined


def test_scope_proxy_allows_and_logs_blocks():
    proxy = ScopeEnforcingProxy(["api.allowed.test"])
    ok, _ = proxy.is_allowed("https://api.allowed.test/v1/items")
    assert ok is True
    ok2, err = proxy.is_allowed("https://evil.outside.test/secret")
    assert ok2 is False
    assert "Blocked" in err
    assert len(proxy.blocked_log) == 1
    assert proxy.blocked_log[0]["host"] == "evil.outside.test"


def test_file_kit_agent_defined_template_and_execution(tmp_path):
    # Little-endian format: magic(2B 'MZ') + version(uint8) + count(uint16_le) + records(len_width=1) + adler32(le)
    rec1 = b"alpha"
    rec2 = b"beta"
    body = b"MZ" + struct.pack("<BH", 3, 2) + struct.pack("<B", len(rec1)) + rec1 + struct.pack("<B", len(rec2)) + rec2
    cs = zlib.adler32(body, 7) & 0xFFFFFFFF
    sample = body + struct.pack("<I", cs)
    p = tmp_path / "custom_le.bin"
    p.write_bytes(sample)

    reg = KitRegistry()
    res = execute_probe(
        reg,
        "file_format__structure_template",
        {
            "endianness": "little",
            "fields": [
                {"name": "magic", "type": "char", "size": 2},
                {"name": "version", "type": "uint8"},
                {"name": "count", "type": "uint16"},
                {"name": "records", "type": "length_prefixed_records", "length_width": 1, "count_field": "count"},
            ],
            "checksum": {"type": "adler32", "seed": 7, "range_start": 0, "range_end": -4},
        },
        [str(p)],
    )
    assert res.exit_code == 0
    assert res.output["all_valid"] is True
    assert res.output["parsed_samples"][0]["parsed"]["records"] == ["alpha", "beta"]

    # Corrupt a byte -> all_valid must be False
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"XX" + sample[2:])
    res_bad = execute_probe(
        reg,
        "file_format__structure_template",
        {
            "endianness": "little",
            "fields": [
                {"name": "magic", "type": "char", "size": 2},
                {"name": "version", "type": "uint8"},
                {"name": "count", "type": "uint16"},
                {"name": "records", "type": "length_prefixed_records", "length_width": 1, "count_field": "count"},
            ],
            "checksum": {"type": "adler32", "seed": 7, "range_start": 0, "range_end": -4},
        },
        [str(bad)],
    )
    assert res_bad.output["all_valid"] is False


def test_web_kit_mitmproxy_and_path_param_merging(tmp_path):
    flows = [
        {"request": {"method": "GET", "scheme": "https", "host": "api.test", "path": "/users/10"}, "response": {"status_code": 200, "content": '{"id":10,"name":"a"}'}},
        {"request": {"method": "GET", "scheme": "https", "host": "api.test", "path": "/users/25"}, "response": {"status_code": 200, "content": '{"id":25,"email":"b@x"}'}},
    ]
    f = tmp_path / "mitm.json"
    f.write_text(json.dumps(flows), encoding="utf-8")

    reg = KitRegistry()
    imp = execute_probe(reg, "web_api__mitmproxy_import", {}, [str(f)])
    assert imp.exit_code == 0
    assert imp.output["endpoints"][0]["path"] == "/users/{id}"

    schema = execute_probe(reg, "web_api__schema_inference", {"title": "Merged API"}, [str(f)])
    assert schema.exit_code == 0
    paths = schema.output["spec"]["paths"]
    assert "/users/{id}" in paths
    props = paths["/users/{id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
    assert "name" in props and "email" in props  # merged across both calls!
