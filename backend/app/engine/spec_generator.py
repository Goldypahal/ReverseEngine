import json
from typing import Any
import markdown as md_lib


def generate_living_spec_markdown(
    investigation: dict[str, Any],
    findings: list[dict[str, Any]],
    probe_runs: list[dict[str, Any]],
) -> str:
    """Generate the Living Spec in Markdown from confirmed and open findings (FR-70, FR-71, FR-74)."""
    confirmed = [f for f in findings if f.get("human_verdict") == "confirmed" or (f.get("human_verdict") == "none" and f.get("confidence", 0) >= 0.7)]
    open_qs = [f for f in findings if f not in confirmed and f.get("human_verdict") != "rejected"]

    lines = [
        f"# Living Specification: {investigation.get('title', 'Untitled')}",
        "",
        f"- **Investigation ID:** `{investigation.get('id')}`",
        f"- **Target Type:** `{investigation.get('target_type')}`",
        f"- **Goal:** {investigation.get('goal')}",
        f"- **Permission Basis:** `{investigation.get('permission_basis')}`",
        "",
        "## Confirmed Findings",
        "",
    ]

    if not confirmed:
        lines.append("_No confirmed findings yet._")
    else:
        for idx, f in enumerate(confirmed, 1):
            ev = ", ".join(f"`{e}`" for e in f.get("evidence_for", [])) or "_none_"
            lines.append(f"{idx}. **{f.get('statement')}** (Confidence: `{f.get('confidence', 0):.2f}`, Verdict: `{f.get('human_verdict', 'none')}`)")
            lines.append(f"   - Supporting Evidence: {ev}")

    lines.extend(["", "## Open Questions & Low-Confidence Claims", ""])
    if not open_qs:
        lines.append("_None._")
    else:
        for idx, f in enumerate(open_qs, 1):
            lines.append(f"{idx}. [OPEN QUESTION] {f.get('statement')} (Confidence: `{f.get('confidence', 0):.2f}`)")

    # Domain kit outputs (FR-71)
    for pr in probe_runs:
        out = pr.get("output_preview") or {}
        if pr.get("probe") == "structure_template" and isinstance(out, dict):
            fields = out.get("fields", [])
            stub = out.get("parser_stub", "")
            if fields:
                lines.extend(["", "## Inferred Binary Format Field Table", "", "| Field | Offset | Size | Type |", "|---|---|---|---|"])
                for fld in fields:
                    lines.append(f"| `{fld.get('name')}` | `{fld.get('offset')}` | `{fld.get('size')}` | `{fld.get('type')}` |")
            if stub:
                lines.extend(["", "### Generated Parser Stub (Python)", "", "```python", stub.strip(), "```"])
            ksy = out.get("kaitai_ksy", "")
            if ksy:
                lines.extend(["", "### Kaitai Struct Definition (.ksy)", "", "```yaml", ksy.strip(), "```"])
        elif pr.get("probe") == "schema_inference" and isinstance(out, dict) and out.get("spec"):
            lines.extend(["", "## Inferred OpenAPI 3.0 Specification", "", "```json", json.dumps(out["spec"], indent=2), "```"])

    return "\n".join(lines) + "\n"


def render_spec_html(md_text: str, title: str = "Living Specification") -> str:
    body = md_lib.markdown(md_text, extensions=["tables", "fenced_code"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{title}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; color: #1e293b; }}
    pre {{ background: #f1f5f9; padding: 1rem; border-radius: 6px; overflow-x: auto; }}
    code {{ font-family: ui-monospace, monospace; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem 0.75rem; text-align: left; }}
    th {{ background: #f8fafc; }}
  </style>
</head>
<body>
{body}
</body>
</html>"""


def render_minimal_pdf(md_text: str) -> bytes:
    """Generate a valid multi-page PDF document from the Living Spec."""
    all_lines = [
        line[:92].replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        for line in md_text.splitlines()
    ] or ["Living Specification"]
    lines_per_page = 46
    pages = [all_lines[i : i + lines_per_page] for i in range(0, len(all_lines), lines_per_page)]

    # Object 1: Catalog, Object 2: Pages, Object 3: Font, then pairs of (Page, Content)
    num_pages = len(pages)
    page_ids = [4 + i * 2 for i in range(num_pages)]
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)

    objects: list[bytes] = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{kids_str}] /Count {num_pages} >> endobj\n".encode("ascii"),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    for i, page_lines in enumerate(pages):
        pid = 4 + i * 2
        cid = pid + 1
        text_ops = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
        for j, ln in enumerate(page_lines):
            text_ops.append(f"({ln}) Tj" if j == 0 else f"T* ({ln}) Tj")
        text_ops.append("ET")
        stream_data = "\n".join(text_ops).encode("latin-1", errors="replace")
        objects.append(
            f"{pid} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {cid} 0 R /Resources << /Font << /F1 3 0 R >> >> >> endobj\n".encode("ascii")
        )
        objects.append(
            f"{cid} 0 obj << /Length {len(stream_data)} >> stream\n".encode("ascii") + stream_data + b"\nendstream endobj\n"
        )

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)
