# rule_142_ws_upload_download.py
from fastapi import FastAPI
from pydantic import BaseModel
from typing import List, Dict, Optional, Any
import re

app = FastAPI(title="Rule 142 — Replace WS_UPLOAD/WS_DOWNLOAD", version="1.0")

# ---------------------------------------------------------------------------
# Models (same structure/style as your services)
# ---------------------------------------------------------------------------
class Finding(BaseModel):
    pgm_name: Optional[str] = None
    inc_name: Optional[str] = None
    type: Optional[str] = None
    name: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    issue_type: Optional[str] = None
    severity: Optional[str] = None
    line: Optional[int] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None

class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = ""
    start_line: Optional[int] = 0
    end_line: Optional[int] = 0
    code: Optional[str] = ""
    # results key is added dynamically: rule142_findings

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def line_of_offset(text: str, off: int) -> int:
    """Return 1-based line number for a 0-based character offset."""
    return text.count("\n", 0, off) + 1

def snippet_at(text: str, start: int, end: int) -> str:
    """Return a short context snippet with escaped newlines for JSON safety."""
    s = max(0, start - 60)
    e = min(len(text), end + 60)
    return text[s:e].replace("\n", "\\n")

# ---------------------------------------------------------------------------
# Detection (statement-scoped, multi-line safe)
# ---------------------------------------------------------------------------
# Capture ONE ABAP "CALL FUNCTION ... ." statement at a time.
STMT_RE = re.compile(r"(?is)\bCALL\s+FUNCTION\b[^.]*\.", re.DOTALL)

# Extract the function name inside the statement (handles 'NAME' or "NAME")
FN_NAME_RE = re.compile(r"(?i)\bCALL\s+FUNCTION\s+(?:'|\"|)\s*(?P<fname>[A-Z0-9_]+)\s*(?:'|\"|)", re.DOTALL)

# Obsolete, non-Unicode FMs to flag per Rule 142
OBSOLETE_FMS = {"WS_UPLOAD", "WS_DOWNLOAD", "UPLOAD", "DOWNLOAD"}

def scan_unit(unit: Unit) -> Dict[str, Any]:
    src = unit.code or ""
    findings: List[Dict[str, Any]] = []

    for m in STMT_RE.finditer(src):
        stmt  = m.group(0)
        start = m.start()
        end   = m.end()

        # Try to extract the FM name
        name_match = FN_NAME_RE.search(stmt)
        if not name_match:
            continue

        fm = name_match.group("fname").upper()

        if fm in OBSOLETE_FMS:
            # Build a concrete suggestion depending on direction
            if "UPLOAD" in fm:
                suggestion = (
                    "Replace with Unicode-compliant APIs:\n"
                    "  CALL FUNCTION 'GUI_UPLOAD'\n"
                    "    EXPORTING\n"
                    "      filename = <path>\n"
                    "      filetype = 'ASC'\n"
                    "      encoding = 'UTF-8'\n"
                    "    TABLES\n"
                    "      data_tab = <itab>.\n"
                    "Or use CL_GUI_FRONTEND_SERVICES=>GUI_UPLOAD for OO style."
                )
            else:  # DOWNLOAD
                suggestion = (
                    "Replace with Unicode-compliant APIs:\n"
                    "  CALL FUNCTION 'GUI_DOWNLOAD'\n"
                    "    EXPORTING\n"
                    "      filename = <path>\n"
                    "      filetype = 'ASC'\n"
                    "      encoding = 'UTF-8'\n"
                    "    TABLES\n"
                    "      data_tab = <itab>.\n"
                    "Or use CL_GUI_FRONTEND_SERVICES=>GUI_DOWNLOAD for OO style."
                )

            findings.append({
                "pgm_name": unit.pgm_name,
                "inc_name": unit.inc_name,
                "type": unit.type,
                "name": unit.name,
                "start_line": unit.start_line,
                "end_line": unit.end_line,
                "issue_type": "ObsoleteUploadDownload",
                "severity": "warning",
                "line": line_of_offset(src, start),
                "message": f"Obsolete function module '{fm}' detected (non-Unicode).",
                "suggestion": suggestion,
                "snippet": snippet_at(src, start, end),
            })

    obj = unit.model_dump()
    obj["rule142_findings"] = findings
    return obj

# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------
@app.post("/remediate-array")
async def scan_rule(units: List[Unit]):
    results = []
    for u in units:
        res = scan_unit(u)
        if res.get("rule142_findings"):
            results.append(res)
    return results

@app.get("/health")
async def health():
    return {"ok": True, "rule": 142}
