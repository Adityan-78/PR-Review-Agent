import os, re, json, subprocess, tempfile, shutil
from typing import List, Dict, Any
_LINE_RE = re.compile(r'^(.*?):(\d+):(\d+):\s*([A-Z]\d+)\s+(.*)$')
def _parse_flake8_output(text: str, tempdir: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line: continue
        m = _LINE_RE.match(line)
        if not m: continue
        path, line_s, _col_s, code, msg = m.groups()
        try: file_rel = os.path.relpath(path, tempdir)
        except ValueError: file_rel = os.path.basename(path)
        findings.append({"severity":"minor","rule":f"flake8-{code}","message":msg,"file":file_rel.replace("\\","/"),"line":int(line_s)})
    return findings
def _parse_bandit_output(json_text: str, tempdir: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not json_text.strip(): return findings
    try: report = json.loads(json_text)
    except json.JSONDecodeError: return findings
    sev_map = {"low":"minor","medium":"major","high":"blocker"}
    for res in report.get("results", []):
        filename = res.get("filename", "")
        try: file_rel = os.path.relpath(filename, tempdir)
        except ValueError: file_rel = os.path.basename(filename)
        severity = sev_map.get((res.get("issue_severity") or "MEDIUM").lower(), "major")
        findings.append({"severity":severity,"rule":f"bandit-{res.get('test_id')}","message":res.get("issue_text"),
                         "file":file_rel.replace("\\","/"),"line":res.get("line_number")})
    return findings
def run_python_linters(file_contents: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not file_contents: return findings
    tempdir = tempfile.mkdtemp(prefix="review_py_", dir=os.getcwd())
    try:
        for path, content in file_contents.items():
            abspath = os.path.join(tempdir, path); os.makedirs(os.path.dirname(abspath), exist_ok=True)
            with open(abspath, "w", encoding="utf-8") as f: f.write(content)
        try:
            p = subprocess.run(["flake8", tempdir, "--exit-zero"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
            findings.extend(_parse_flake8_output(p.stdout or "", tempdir))
        except FileNotFoundError: pass
        try:
            p = subprocess.run(["bandit", "-r", tempdir, "-f", "json", "-q"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
            findings.extend(_parse_bandit_output(p.stdout or "", tempdir))
        except FileNotFoundError: pass
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)
    return findings
