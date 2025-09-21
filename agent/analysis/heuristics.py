import re
from typing import List, Dict, Any

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"]?[A-Za-z0-9/_\-]{8,}['\"]?"),
    re.compile(r"(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*['\"][A-Z0-9]{16,}['\"]"),
    re.compile(r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['\"][A-Za-z0-9/+=]{32,}['\"]"),
]
PY_EVAL_OR_EXEC = re.compile(r"(?<![A-Za-z0-9_])(?:eval|exec)\s*\(")
STRING_LITERAL = re.compile(r"([\"']).*?(?<!\\)\1")

def analyze_patch_heuristics(filename: str, patch: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not patch:
        return findings

    is_py = filename.endswith(".py")
    is_js = filename.endswith((".js", ".jsx", ".ts", ".tsx"))
    is_sh = filename.endswith((".sh", ".bash"))
    is_docker = filename.lower().endswith("dockerfile") or filename.endswith(".dockerfile")
    is_yaml = filename.endswith((".yml", ".yaml", ".json"))

    for i, line in enumerate(patch.splitlines(), start=1):
        if not line.startswith('+') or line.startswith('+++'):
            continue
        code = line[1:]

        for pat in SECRET_PATTERNS:
            if pat.search(code):
                findings.append({"severity": "blocker","rule": "hardcoded-secret","message": "Possible hardcoded secret","file": filename,"line_hint": i})
                break

        if re.search(r"(?i)\b(TODO|FIXME)\b", code):
            findings.append({"severity": "minor","rule": "todo-left","message": "TODO/FIXME present in code","file": filename,"line_hint": i})

        if is_py:
            stripped = code.lstrip()
            if not stripped.startswith('#'):
                unquoted = STRING_LITERAL.sub("", code)
                if PY_EVAL_OR_EXEC.search(unquoted):
                    findings.append({"severity": "major","rule": "eval-exec","message": "Use of eval/exec is dangerous","file": filename,"line_hint": i})
            if re.search(r"^\s*except\s*:\s*$", code):
                findings.append({"severity": "minor","rule": "broad-except","message": "Broad except without specifying exception","file": filename,"line_hint": i})

        if is_js:
            if re.search(r"(?<![=!])==(?![=])", code):
                findings.append({"severity": "nit","rule": "js-strict-eq","message": "Use strict equality (===) in JS/TS","file": filename,"line_hint": i})
            if "document.write(" in code or re.search(r"\.innerHTML\s*=", code):
                findings.append({"severity": "major","rule": "dom-sink","message": "Potential XSS sink (document.write/innerHTML)","file": filename,"line_hint": i})
            if re.search(r"\beval\s*\(", code):
                findings.append({"severity": "major","rule": "js-eval","message": "Avoid eval() in JS/TS","file": filename,"line_hint": i})

        if is_sh:
            if "curl" in code and re.search(r"\|\s*(sh|bash)\b", code):
                findings.append({"severity": "major","rule": "curl-pipe-sh","message": "Avoid piping curl to shell","file": filename,"line_hint": i})
            if code.strip().startswith("sudo ") and "-n" not in code:
                findings.append({"severity": "minor","rule": "sudo-interactive","message": "Non-noninteractive sudo may hang in CI","file": filename,"line_hint": i})

        if is_docker:
            if re.search(r"^\s*FROM\s+\S+:latest\s*$", code, re.IGNORECASE):
                findings.append({"severity": "minor","rule": "docker-latest","message": "Avoid :latest tag","file": filename,"line_hint": i})

        if is_yaml:
            if re.search(r"(?i)\bimage:\s*\S+:latest\b", code):
                findings.append({"severity": "minor","rule": "image-latest","message": "Avoid latest tag for images","file": filename,"line_hint": i})

        if "SELECT" in code.upper() and "+" in code:
            findings.append({"severity": "major","rule": "sql-concat","message": "Possible SQL concat; prefer parameterized queries","file": filename,"line_hint": i})

    return findings
