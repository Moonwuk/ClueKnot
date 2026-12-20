"""Build suggested changes as text for local review. No files are modified."""

from __future__ import annotations

import re
from typing import Any

from .remediation_catalog import TEMPLATES


def detect_language(code_context: str) -> str:
    """Heuristic language detection from a code snippet."""

    if not code_context:
        return ""
    code = code_context.strip()
    # Python
    if re.search(r"\bdef\s+\w+\s*\(|\bimport\s+\w+|\bfrom\s+\w+\s+import\b", code):
        return "python"
    # Java
    if re.search(r"\bpublic\s+(class|static|void)\b|\bSystem\.out\b|\.java\b", code):
        return "java"
    # JavaScript / Node
    if re.search(r"\bconst\s+\w+\s*=|\brequire\s*\(|=>\s*{|module\.exports\b", code):
        return "javascript"
    # PHP
    if re.search(r"<\?php|\$\w+\s*=|->|::", code):
        return "php"
    # C#
    if re.search(r"\busing\s+System|namespace\s+\w+|public\s+(class|void)\b.*\{", code):
        return "csharp"
    # Go
    if re.search(r"\bpackage\s+main\b|\bfunc\s+\w+\s*\(|\bimport\s+\(", code):
        return "go"
    return ""


_PATCH_RULES: dict[str, dict[str, dict[str, str]]] = {
    "sqli": {
        "python": {
            # cursor.execute(f"... {var} ...") → cursor.execute("... ?", (var,))
            "pattern": r'(\w+)\.execute\s*\(\s*(f["\'])(.*?\{(\w+)\}.*?)["\']\s*\)',
            "replacement": r'\1.execute("... ?...", (\4,))',
            "comment": "# Use parameterized queries — never concatenate user input into SQL",
        },
        "java": {
            "pattern": r'(\w+)\.executeQuery\s*\(\s*"([^"]*?)"\s*\+\s*(\w+)',
            "replacement": r'PreparedStatement ps = conn.prepareStatement("$2?");\nps.set{Type}(1, $3);\nResultSet rs = ps.executeQuery();',
            "comment": "// Use PreparedStatement with parameterized queries",
        },
        "javascript": {
            "pattern": r'(\w+)\.query\s*\(\s*(`[^`]*?\$\{(\w+)\}[^`]*?`)\s*\)',
            "replacement": r'$1.query("... $1 ...", [$2])',
            "comment": "// Use parameterized queries — never template-literal-interpolate user input",
        },
        "php": {
            "pattern": r'(\$\w+)->query\s*\(\s*"([^"]*?)"\s*\.\s*(\$\w+)',
            "replacement": r'$stmt = $1->prepare("$2:id");\n$stmt->execute([":id" => $3]);',
            "comment": "// Use PDO prepared statements with parameterized queries",
        },
    },
    "xss": {
        "python": {
            "pattern": r'\|\s*safe\b',
            "replacement": r'| escape',
            "comment": "# Remove |safe — let Jinja2 auto-escape untrusted data",
        },
        "javascript": {
            "pattern": r'dangerouslySetInnerHTML\s*=\s*\{\{\s*(\w+)\s*\}\}',
            "replacement": r'{/* Use textContent or a sanitization library (DOMPurify) */}\n{/* dangerouslySetInnerHTML removed */}',
            "comment": "// Do not use dangerouslySetInnerHTML with untrusted data",
        },
    },
    "ssrf": {
        "python": {
            "pattern": r'requests\.get\s*\(\s*(\w+)\s*\)',
            "replacement": r'# Validate URL against allowlist before fetching\n_url = _validate_ssrf_url(\1)\nrequests\.get(_url)',
            "comment": "# Validate URL against an allowlist — block internal/metadata IPs",
        },
    },
    "idor": {
        "python": {
            "pattern": r'return\s+await\s+\w+\.get_otp\b',
            "replacement": r'# Verify object-level authorization\n_obj = await db.get_object(obj_id)\nif _obj is None or _obj.user_id != current_user.id:\n    raise HTTPException(404)\nreturn _obj',
            "comment": "# Check that the requesting user owns or is authorized for this object",
        },
    },
    "cmdi": {
        "python": {
            "pattern": r'os\.system\s*\(\s*(f["\'][^"\']*\{(\w+)\}[^"\']*["\'])\s*\)',
            "replacement": r'import subprocess\nsubprocess.run(["cmd", "arg", \2], check=True, shell=False)',
            "comment": "# Use subprocess with list args (shell=False) — never os.system with user input",
        },
    },
}


def generate_code_patch(
    vuln_type: str,
    language: str,
    code_context: str,
    finding: dict[str, Any],
) -> str:
    """Generate a heuristic code patch for the given vuln type + language."""

    rules = _PATCH_RULES.get(vuln_type, {}).get(language)
    if not rules:
        # Try a generic patch comment
        return _generic_patch_comment(vuln_type, language, finding)

    pattern = rules["pattern"]
    replacement = rules["replacement"]
    comment = rules.get("comment", "")

    if not re.search(pattern, code_context):
        # Pattern not found — return a generic suggestion
        return _generic_patch_comment(vuln_type, language, finding)

    # Build a unified-diff-style output
    patched = re.sub(pattern, replacement, code_context)

    lines_old = code_context.splitlines(keepends=True)
    lines_new = patched.splitlines(keepends=True)

    diff_lines: list[str] = [
        f"--- {finding.get('target', 'unknown')} (original)",
        f"+++ {finding.get('target', 'unknown')} (patched)",
    ]

    if comment:
        diff_lines.append("@@ suggested fix @@")
        diff_lines.append(f"+ {comment}")

    # Simple line-by-line diff
    import difflib
    diff = difflib.unified_diff(
        lines_old, lines_new,
        fromfile=f"{finding.get('target', 'original')}",
        tofile=f"{finding.get('target', 'patched')}",
        lineterm="",
    )
    diff_lines.extend(diff)
    return "\n".join(diff_lines)


def _generic_patch_comment(
    vuln_type: str,
    language: str,
    finding: dict[str, Any],
) -> str:
    """Generate a generic patch comment when no specific rule matches."""

    remediation = TEMPLATES.get(vuln_type, "")
    if not remediation:
        return f"// No specific patch rule for vuln type '{vuln_type}'. See the remediation text for guidance."

    # Extract the first code block from the remediation template
    code_blocks = re.findall(r"```(?:\w+)?\n(.*?)```", remediation, re.DOTALL)
    if code_blocks:
        return (
            f"// Suggested fix for {vuln_type} ({language or 'unknown language'}):\n"
            f"// See the remediation guidance below — the specific pattern in your\n"
            f"// code needs to be adapted manually.\n"
            f"//\n"
            f"// Example secure pattern:\n"
            + "\n".join(f"// {line}" for line in code_blocks[0].strip().splitlines())
        )
    return f"// See the remediation text for {vuln_type} guidance."
