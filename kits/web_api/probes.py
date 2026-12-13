import json
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx


def _load_har_entries(artifact_paths: list[str], index: int = 0) -> list[dict[str, Any]]:
    if not artifact_paths:
        raise ValueError("No HAR artifact provided")
    idx = min(index, len(artifact_paths) - 1)
    raw = json.loads(Path(artifact_paths[idx]).read_text(encoding="utf-8"))
    return raw.get("log", {}).get("entries", [])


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
        endpoints.append(
            {
                "method": req.get("method", "GET"),
                "path": parsed.path or "/",
                "host": parsed.hostname or "",
                "status": resp.get("status", 0),
            }
        )
    return {"entry_count": len(entries), "hosts": sorted(hosts), "endpoints": endpoints}


def endpoint_inventory(params: dict[str, Any], artifact_paths: list[str]) -> dict[str, Any]:
    entries = _load_har_entries(artifact_paths, 0)
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    auth_schemes = set()

    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        method = req.get("method", "GET")
        path = urlparse(req.get("url", "")).path or "/"
        for h in req.get("headers", []):
            if h.get("name", "").lower() == "authorization":
                val = h.get("value", "")
                scheme = val.split(" ")[0] if " " in val else "Custom"
                auth_schemes.add(scheme)
        key = (method, path)
        if key not in grouped:
            grouped[key] = {"method": method, "path": path, "count": 0, "statuses": set()}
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
        path = parsed.path or "/"
        method = req.get("method", "GET").lower()
        status_str = str(resp.get("status", 200))

        path_item = paths.setdefault(path, {})
        op: dict[str, Any] = {
            "summary": f"{method.upper()} {path}",
            "responses": {
                status_str: {
                    "description": f"HTTP {status_str}",
                }
            },
        }
        post_text = req.get("postData", {}).get("text")
        if post_text:
            try:
                body_json = json.loads(post_text)
                op["requestBody"] = {
                    "content": {"application/json": {"schema": _infer_json_schema(body_json)}}
                }
            except Exception:
                pass
        resp_text = resp.get("content", {}).get("text")
        if resp_text:
            try:
                resp_json = json.loads(resp_text)
                op["responses"][status_str]["content"] = {
                    "application/json": {"schema": _infer_json_schema(resp_json)}
                }
            except Exception:
                pass
        path_item[method] = op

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
        return {
            "url": url,
            "method": method,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body_preview": resp.text[:500],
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
                break
    return {"url": url, "tested": len(results), "results": results}
