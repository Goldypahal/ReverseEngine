import json
import re
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
INT_RE = re.compile(r"^\d+$")


def _normalize_path(path: str) -> tuple[str, list[dict[str, Any]]]:
    """Infer path parameters like /users/42 -> /users/{id} (FR-22, FR-71)."""
    parts = [p for p in path.split("/") if p]
    norm_parts = []
    params = []
    for p in parts:
        if UUID_RE.match(p):
            norm_parts.append("{uuid}")
            params.append({"name": "uuid", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}})
        elif INT_RE.match(p):
            norm_parts.append("{id}")
            params.append({"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}})
        else:
            norm_parts.append(p)
    return "/" + "/".join(norm_parts), params


def _mitm_flow_to_har_entry(flow: dict[str, Any]) -> dict[str, Any]:
    req = flow.get("request", {})
    resp = flow.get("response", {})
    scheme = req.get("scheme", "https")
    host = req.get("pretty_host") or req.get("host", "localhost")
    port = req.get("port")
    path = req.get("path", "/")
    netloc = f"{host}:{port}" if port and port not in (80, 443) else host
    url = req.get("url") or f"{scheme}://{netloc}{path}"
    req_headers = [{"name": k, "value": v} for k, v in req.get("headers", [])] if isinstance(req.get("headers"), list) else []
    return {
        "request": {
            "method": req.get("method", "GET"),
            "url": url,
            "headers": req_headers,
            "postData": {"text": req.get("content", "") or req.get("text", "")},
        },
        "response": {
            "status": resp.get("status_code", resp.get("status", 200)),
            "content": {"text": resp.get("content", "") or resp.get("text", "")},
        },
    }


def _load_har_entries(artifact_paths: list[str], index: int = 0) -> list[dict[str, Any]]:
    if not artifact_paths:
        raise ValueError("No traffic artifact provided")
    idx = min(index, len(artifact_paths) - 1)
    text = Path(artifact_paths[idx]).read_text(encoding="utf-8").strip()
    try:
        raw = json.loads(text)
        if isinstance(raw, dict) and "log" in raw:
            return raw["log"].get("entries", [])
        if isinstance(raw, list):
            return [_mitm_flow_to_har_entry(f) for f in raw]
        if isinstance(raw, dict) and "request" in raw:
            return [_mitm_flow_to_har_entry(raw)]
    except json.JSONDecodeError:
        # NDJSON mitmproxy flows
        entries = []
        for line in text.splitlines():
            if line.strip():
                entries.append(_mitm_flow_to_har_entry(json.loads(line)))
        return entries
    return []


def har_import(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    entries = _load_har_entries(artifact_paths, params.get("artifact_index", 0))
    hosts = set()
    endpoints = []
    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        url = req.get("url", "")
        parsed = urlparse(url)
        if parsed.hostname:
            hosts.add(parsed.hostname)
        norm_path, _ = _normalize_path(parsed.path or "/")
        endpoints.append(
            {
                "method": req.get("method", "GET"),
                "path": norm_path,
                "raw_path": parsed.path or "/",
                "host": parsed.hostname or "",
                "status": resp.get("status", 0),
            }
        )
    return {"entry_count": len(entries), "hosts": sorted(hosts), "endpoints": endpoints}


def mitmproxy_import(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    return har_import(params, artifact_paths)


def endpoint_inventory(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    entries = _load_har_entries(artifact_paths, 0)
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    auth_schemes = set()

    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        method = req.get("method", "GET")
        norm_path, _ = _normalize_path(urlparse(req.get("url", "")).path or "/")
        for h in req.get("headers", []):
            if h.get("name", "").lower() == "authorization":
                val = h.get("value", "")
                scheme = val.split(" ")[0] if " " in val else "Custom"
                auth_schemes.add(scheme)
        key = (method, norm_path)
        if key not in grouped:
            grouped[key] = {"method": method, "path": norm_path, "count": 0, "statuses": set()}
        grouped[key]["count"] += 1
        grouped[key]["statuses"].add(resp.get("status", 0))

    inventory = [
        {
            "method": v["method"],
            "path": v["path"],
            "count": v["count"],
            "statuses": sorted(v["statuses"]),
        }
        for v in grouped.values()
    ]
    return {
        "unique_endpoints": len(inventory),
        "auth_schemes": sorted(auth_schemes),
        "inventory": inventory,
    }


def _infer_json_schema(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return {
            "type": "object",
            "properties": {k: _infer_json_schema(v) for k, v in obj.items()},
        }
    if isinstance(obj, list):
        item_schema = _infer_json_schema(obj[0]) if obj else {"type": "string"}
        return {"type": "array", "items": item_schema}
    if isinstance(obj, bool):
        return {"type": "boolean"}
    if isinstance(obj, int):
        return {"type": "integer"}
    if isinstance(obj, float):
        return {"type": "number"}
    return {"type": "string"}


def _merge_schemas(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    if a.get("type") == "object" and b.get("type") == "object":
        merged_props = dict(a.get("properties", {}))
        for k, v in b.get("properties", {}).items():
            merged_props[k] = _merge_schemas(merged_props[k], v) if k in merged_props else v
        return {"type": "object", "properties": merged_props}
    return a or b


def schema_inference(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    entries = _load_har_entries(artifact_paths, 0)
    paths: dict[str, dict[str, Any]] = {}
    servers = set()

    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        url = req.get("url", "")
        parsed = urlparse(url)
        if parsed.scheme and parsed.netloc:
            servers.add(f"{parsed.scheme}://{parsed.netloc}")
        norm_path, path_params = _normalize_path(parsed.path or "/")
        method = req.get("method", "GET").lower()
        status_str = str(resp.get("status", 200))

        path_item = paths.setdefault(norm_path, {})
        op: dict[str, Any] = path_item.setdefault(
            method,
            {
                "summary": f"{method.upper()} {norm_path}",
                "responses": {},
                **({"parameters": path_params} if path_params else {}),
            },
        )
        post_text = req.get("postData", {}).get("text")
        if post_text:
            try:
                body_json = json.loads(post_text)
                new_schema = _infer_json_schema(body_json)
                existing = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema")
                op["requestBody"] = {
                    "content": {"application/json": {"schema": _merge_schemas(existing, new_schema) if existing else new_schema}}
                }
            except Exception:
                pass
        resp_entry = op["responses"].setdefault(status_str, {"description": f"HTTP {status_str}"})
        resp_text = resp.get("content", {}).get("text")
        if resp_text:
            try:
                resp_json = json.loads(resp_text)
                new_rschema = _infer_json_schema(resp_json)
                existing_r = resp_entry.get("content", {}).get("application/json", {}).get("schema")
                resp_entry["content"] = {
                    "application/json": {"schema": _merge_schemas(existing_r, new_rschema) if existing_r else new_rschema}
                }
            except Exception:
                pass

    spec = {
        "openapi": "3.0.3",
        "info": {"title": params.get("title", "Inferred API"), "version": params.get("version", "1.0.0")},
        "servers": [{"url": s} for s in sorted(servers)],
        "paths": paths,
    }
    return {"openapi": "3.0.3", "endpoint_count": len(paths), "spec": spec}


def request_replay(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    url = params["url"]
    method = params.get("method", "GET").upper()
    headers = params.get("headers", {})
    body = params.get("body", "")
    rps = max(0.1, float(params.get("rate_limit_rps", 2.0)))
    time.sleep(1.0 / rps)

    with httpx.Client(timeout=10.0) as client:
        resp = client.request(method, url, headers=headers, content=body if body else None)
        if resp.status_code == 429:
            retry_after = min(5, int(resp.headers.get("Retry-After", "1")))
            time.sleep(retry_after)
            resp = client.request(method, url, headers=headers, content=body if body else None)
        return {
            "url": url,
            "method": method,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body_preview": resp.text[:500],
            "rate_limited": resp.status_code == 429,
        }


def parameter_fuzz(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    url = params["url"]
    param_name = params["param_name"]
    values = params.get("values", [])
    rps = max(0.1, float(params.get("rate_limit_rps", 2.0)))
    results = []
    with httpx.Client(timeout=10.0) as client:
        for val in values[:10]:
            time.sleep(1.0 / rps)
            resp = client.get(url, params={param_name: val})
            results.append({"value": val, "status_code": resp.status_code, "length": len(resp.text)})
            if resp.status_code == 429:
                retry_after = min(5, int(resp.headers.get("Retry-After", "1")))
                time.sleep(retry_after)
                break
    return {"url": url, "tested": len(results), "results": results}
