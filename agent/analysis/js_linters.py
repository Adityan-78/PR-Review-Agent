import os, subprocess, tempfile, shutil, json
from typing import List, Dict, Any
def run_eslint_on_files(file_contents: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not file_contents: return findings
    tempdir = tempfile.mkdtemp(prefix="review_js_", dir=os.getcwd())
    try:
        paths = []
        for path, content in file_contents.items():
            abspath = os.path.join(tempdir, path); os.makedirs(os.path.dirname(abspath), exist_ok=True)
            with open(abspath, "w", encoding="utf-8") as f: f.write(content)
            paths.append(abspath)
        try:
            p = subprocess.run(["eslint", "-f", "json", *paths], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
        except FileNotFoundError:
            return findings
        try: report = json.loads(p.stdout or "[]")
        except json.JSONDecodeError: return findings
        sev_map = {2: "major", 1: "minor"}
        for file_item in report:
            rel = os.path.relpath(file_item.get("filePath", ""), tempdir).replace("\\", "/")
            for m in file_item.get("messages", []):
                findings.append({"severity":sev_map.get(m.get("severity",1),"minor"),
                                 "rule": f"eslint-{(m.get('ruleId') or 'rule')}",
                                 "message":m.get("message") or "ESLint issue",
                                 "file":rel, "line":m.get("line")})
        return findings
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)
