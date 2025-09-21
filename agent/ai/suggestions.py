from typing import Dict, Any, Optional, List
import os

TEMPLATES = {
    "eval-exec": "Avoid eval/exec; parse simple literals with `ast.literal_eval` or design a safe parser.",
    "broad-except": "Catch specific exceptions (e.g., `except ValueError`), log details, avoid bare except.",
    "js-strict-eq": "Use `===` / `!==` to avoid type coercion bugs.",
    "dom-sink": "Avoid `document.write`/`innerHTML`. Prefer `textContent` or sanitized templating.",
    "curl-pipe-sh": "Avoid piping curl to shell; download, verify checksum/signature, then run explicitly.",
    "docker-latest": "Pin base images to a specific version instead of `:latest`.",
    "image-latest": "Pin image tags instead of `:latest` for stability.",
    "sql-concat": "Use parameterized queries to avoid SQL injection.",
    "hardcoded-secret": "Remove secrets from code; use environment/store and rotate the key.",
}

def simple_tip(rule: str) -> str:
    return TEMPLATES.get(rule, "Refactor for clarity, add tests, and ensure lint/security checks pass.")

def _gemini_suggest(findings: List[Dict[str, Any]], file_snippets: Dict[str, str], key: str, model_name: str) -> Dict[int, str]:
    import google.generativeai as genai
    genai.configure(api_key=key)
    model = genai.GenerativeModel(model_name or "gemini-1.5-flash")
    out: Dict[int, str] = {}
    for i, f in enumerate(findings):
        snippet = file_snippets.get(f.get("file",""), "")[:2000]
        prompt = (
            "You are a senior code reviewer. Be concise and actionable.\n"
            f"Finding: {f.get('rule')} — {f.get('message')}\n"
            f"File: {f.get('file')}\n"
            f"Line: {f.get('line') or f.get('line_hint')}\n"
            "Snippet:\n"
            f"{snippet}\n\n"
            "Provide: (1) a short fix suggestion, and (2) a tiny example patch."
        )
        try:
            resp = model.generate_content(prompt)
            text = (getattr(resp, "text", None) or "").strip()
            if text:
                out[i] = text
        except Exception:
            pass
    return out

def llm_suggestions(findings: List[Dict[str, Any]], file_snippets: Dict[str, str], override_key: Optional[str]=None) -> Dict[int, str]:
    gemini_key = override_key or os.getenv("GEMINI_API_KEY")
    if gemini_key:
        return _gemini_suggest(findings, file_snippets, gemini_key, os.getenv("GEMINI_MODEL", "gemini-1.5-flash"))
    return {}
