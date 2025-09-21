# server.py — PR Review Agent — Supreme (Gemini + OAuth + One-Click CI via actions/checkout)
# -*- coding: utf-8 -*-

from fastapi import FastAPI, Form, Request, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from starlette.middleware.sessions import SessionMiddleware
from typing import List, Dict, Any, Optional

from agent.utils import load_env
from agent.providers.github_provider import GitHubProvider
from agent.providers.gitlab_provider import GitLabProvider
from agent.analysis.heuristics import analyze_patch_heuristics
from agent.analysis.python_linters import run_python_linters
from agent.analysis.js_linters import run_eslint_on_files
from agent.analysis.diffmap import map_patch_line_to_newfile_line
from agent.reporting.scoring import compute_score
from agent.reporting.comments import summarize_findings
from agent.ai.suggestions import simple_tip, llm_suggestions

import re, html, time, os, secrets, requests
from collections import defaultdict, deque
from datetime import date
from requests import HTTPError

app = FastAPI(title="PR Review Agent — Supreme (Gemini + OAuth)")
ENV = load_env()

# --------------------------- Sessions (OAuth state & token) ---------------------------
app.add_middleware(
    SessionMiddleware,
    secret_key=os.getenv("SESSION_SECRET", "dev-secret-change-me"),
    same_site="lax",
    https_only=False,  # True in production behind HTTPS
)

# --------------------------- Rate limiting (BYOK LLM) ---------------------------
ip_buckets = defaultdict(deque)  # per-IP timestamps of AI calls in last 60s
ai_usage = {"day": date.today().isoformat(), "count": 0}

def _consume_allowance(ip: str, requested: int) -> int:
    now = time.time()
    dq = ip_buckets[ip]
    cutoff = now - 60
    while dq and dq[0] < cutoff:
        dq.popleft()
    per_minute = int(ENV.get("AI_RATE_PER_MINUTE", 10))
    allowed_now = max(0, per_minute - len(dq))
    n = min(requested, allowed_now)

    today = date.today().isoformat()
    if ai_usage["day"] != today:
        ai_usage["day"] = today
        ai_usage["count"] = 0
    remaining_today = max(0, int(ENV.get("AI_DAILY_CAP", 200)) - ai_usage["count"])
    n = min(n, remaining_today)

    for _ in range(n):
        dq.append(now)
    ai_usage["count"] += n
    return n

# --------------------------- OAuth helpers ---------------------------
def _set_oauth_state(request: Request) -> str:
    st = secrets.token_urlsafe(16)
    request.session["oauth_state"] = st
    return st

def _get_oauth_token(request: Request) -> Optional[str]:
    return request.session.get("gh_oauth_token")

def _set_oauth_token(request: Request, token: str, user: Dict[str, Any]):
    request.session["gh_oauth_token"] = token
    request.session["gh_user"] = {"login": user.get("login"), "avatar_url": user.get("avatar_url")}

def _clear_oauth(request: Request):
    for k in ("gh_oauth_token", "gh_user", "oauth_state"):
        request.session.pop(k, None)

# --------------------------- Tutorial modal (ASCII-safe) ---------------------------
TUTORIAL_HTML = """
<div id="tutorial-backdrop" class="backdrop" style="display:none;"></div>
<div id="tutorial-modal" class="modal" style="display:none;">
  <div class="modal-card">
    <div class="modal-header">
      <div class="modal-title">Getting Started &#8212; PR Review Agent</div>
      <button id="tutorial-close" aria-label="Close" title="Close">&times;</button>
    </div>
    <div class="modal-body">
      <ol class="steps">
        <li>
          <b>Sign in with GitHub</b> (top-right).
          <div class="muted">If you plan to install CI, grant the <code>workflow</code> scope so we can write files under <code>.github/workflows/</code>.</div>
        </li>

        <li>
          <b>Install CI (one click)</b>
          <ol>
            <li>Enter your repo as <code>OWNER/REPO</code> (example: <code>octo-org/hello-world</code>) and click <b>Install CI</b>.</li>
            <li>We create branch <code>pr-review-agent-setup</code> and open a PR titled "Install PR Review Agent CI". A link appears here &rarr; <b>click it</b>.</li>
            <li>On GitHub, review files to be added:
              <ul>
                <li><code>.github/workflows/pr-review.yml</code> (workflow that runs on every PR)</li>
                <li><code>.pr-review.yml</code> (optional configuration)</li>
              </ul>
            </li>
            <li><b>Merge that PR</b> into your default branch (usually <code>main</code>). This turns automation on for future PRs.</li>
          </ol>
          <div class="muted">Example: PR link looks like <code>https://github.com/octo-org/hello-world/pull/42</code>. Open it and click <b>Merge</b>.</div>
        </li>

        <li>
          <b>See results on each PR</b>
          <ul>
            <li><b>Conversation</b> tab: agent summary comment (if enabled)</li>
            <li><b>Checks</b> tab: "PR Review" job status</li>
            <li><b>Actions</b> tab: full logs</li>
          </ul>
        </li>

        <li>
          <b>Manual analyze from this UI (optional)</b>
          <ol>
            <li>Paste a PR URL like <code>https://github.com/OWNER/REPO/pull/123</code> and click <b>Analyze</b>.</li>
            <li>Options:
              <ul>
                <li><b>Post summary</b> (top-level comment)</li>
                <li><b>Inline comments</b> (GitHub line comments)</li>
                <li><b>AI suggestions</b> (enter your Gemini key; rate-limited)</li>
              </ul>
            </li>
          </ol>
        </li>

        <li>
          <b>Permissions & forks</b>
          <ul>
            <li>Workflow job permissions we set: <code>contents: read</code>, <code>pull-requests: write</code>.</li>
            <li>If comments do not appear: check Settings &rarr; Actions &rarr; General &rarr; Workflow permissions.</li>
            <li>Fork PRs may have restricted tokens (GitHub limitation).</li>
          </ul>
        </li>

        <li>
          <b>Secrets (optional)</b>
          <ul>
            <li><code>GEMINI_API_KEY</code> for LLM suggestions in CI.</li>
            <li><code>AGENT_PAT</code> if your agent repo is private (PAT with <code>repo</code> scope).</li>
          </ul>
        </li>

        <li>
          <b>Troubleshooting</b>
          <ul>
            <li>"No jobs were run" &rarr; the CI PR must be <b>merged</b> to main.</li>
            <li>Workflow did not start &rarr; check the PR "Checks" tab and repo "Actions" tab (enable if disabled).</li>
            <li>Cannot post comments &rarr; verify job permissions or fork policies.</li>
            <li>Private agent clone failed &rarr; add <code>AGENT_PAT</code> secret or make agent repo public.</li>
          </ul>
        </li>

        <li>
          <b>CI vs CD</b>
          <div class="muted">CI here means: analyze every PR automatically. For CD (deployment), add a separate workflow that runs on <code>push</code> to <code>main</code> to publish your site/app.</div>
        </li>
      </ol>

      <p class="muted"><b>Beginner tip:</b> After clicking <b>Install CI</b>, you must open the link we show, then click <b>Merge</b> into <code>main</code>. That single merge enables automatic reviews for all future PRs.</p>
    </div>
  </div>
</div>
"""

# --------------------------- UI template ---------------------------
def page(request: Request, **kwargs) -> str:
    def g(k, default=""):
        return html.escape(str(kwargs.get(k, default)))
    user = request.session.get("gh_user")
    if user:
        auth_html = f"<div class='muted'>Signed in as <b>{html.escape(user.get('login',''))}</b> • <a href='/logout'>Logout</a></div>"
    else:
        auth_html = (
            "<form method='get' action='/login' class='row'>"
            "<label class='muted'><input type='checkbox' name='private'/> Private repos</label>"
            "<button type='submit'>Sign in with GitHub</button>"
            "</form>"
        )

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8"/>
  <title>PR Review Agent — Supreme</title>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <style>
    :root {{
      --bg: #0b0f1a; --panel: #111827; --card: #0f172a; --muted: #9aa4b2; --text: #e5e7eb;
      --pri: #8b5cf6; --pri2: #a78bfa; --accent: #7c3aed;
      --danger: #f87171; --ok: #34d399; --warn: #fbbf24;
      --border: rgba(255,255,255,.08); --border-strong: rgba(168,85,247,.25);
      --shadow: 0 12px 28px rgba(0,0,0,.45); --radius: 16px; --ring: 0 0 0 3px rgba(139,92,246,.35);
    }}
    @media (prefers-color-scheme: light) {{
      :root {{
        --bg: #f6f7fb; --panel: #ffffff; --card: #ffffff; --muted: #5e6a7a; --text: #0f172a;
        --pri: #7c3aed; --pri2: #8b5cf6; --accent: #6d28d9;
        --danger: #dc2626; --ok: #16a34a; --warn: #d97706;
        --border: rgba(2,6,23,.10); --border-strong: rgba(124,58,237,.20); --shadow: 0 12px 28px rgba(2,6,23,.08);
      }}
    }}
    * {{ box-sizing: border-box; }} html, body {{ height: 100%; }}
    body {{
      margin: 0; color: var(--text);
      background: radial-gradient(1200px 600px at 20% -10%, rgba(124,58,237,.08), transparent 60%),
                  radial-gradient(900px 500px at 110% 10%, rgba(139,92,246,.08), transparent 60%),
                  var(--bg);
      font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Arial; letter-spacing: .1px;
    }}
    a {{ color: var(--pri); text-decoration: none; }} a:hover {{ text-decoration: underline; }}
    header {{
      padding: 22px; display:flex; gap:12px; justify-content:space-between; align-items:center;
      position: sticky; top: 0; background: linear-gradient(180deg, rgba(124,58,237,.12), transparent), var(--panel);
      border-bottom: 1px solid var(--border); box-shadow: var(--shadow); z-index: 10; backdrop-filter: blur(6px);
    }}
    .logo {{ font-weight: 900; font-size: 20px; letter-spacing:.3px; }}
    .header-actions {{ display:flex; gap:10px; align-items:center; }}
    .ghost {{ background: transparent; border:1px solid var(--border); color: var(--text); border-radius: 12px; padding: 8px 12px; cursor:pointer; }}
    .ghost:hover {{ border-color: var(--border-strong); }}
    .container {{ max-width: 1200px; margin: 22px auto; padding: 0 22px; }}
    .grid {{ display: grid; grid-template-columns: 1.2fr .8fr; gap: 22px; }}
    @media (max-width: 980px) {{ .grid {{ grid-template-columns: 1fr; }} }}
    .panel, .card {{
      background: linear-gradient(180deg, rgba(124,58,237,.06), transparent 30%), var(--panel);
      border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow);
      transition: transform .18s ease, border-color .18s ease, box-shadow .18s ease;
    }}
    .panel:hover, .card:hover {{ transform: translateY(-2px); border-color: var(--border-strong);
      box-shadow: 0 18px 40px rgba(124,58,237,.15), var(--shadow); }}
    .section {{ padding: 18px; }} .title {{ margin: 0 0 8px; font-weight: 800; font-size: 16px; letter-spacing:.2px; }}
    .muted {{ color: var(--muted); font-size: 13px; }} .row {{ display:flex; gap:10px; align-items:center; flex-wrap: wrap; }}
    .space {{ height: 14px; }}
    input[type=text], input[type=password] {{
      width:100%; background: #0b1222; color: var(--text); border:1px solid var(--border); border-radius: 12px;
      padding: 10px 12px; outline: none; transition: box-shadow .18s ease, border-color .18s ease; caret-color: var(--pri2);
    }}
    @media (prefers-color-scheme: light) {{ input[type=text], input[type=password] {{ background:#ffffff; }} }}
    input[type=text]:focus, input[type=password]:focus {{ border-color: var(--pri); box-shadow: var(--ring); background: inherit; }}
    ::placeholder {{ color: var(--muted); opacity: .95; }}
    button {{
      background: linear-gradient(135deg, var(--pri), var(--accent)); color: #fff; border: none; border-radius: 12px; padding: 10px 14px; cursor:pointer;
      box-shadow: 0 6px 16px rgba(124,58,237,.35); transition: transform .15s ease, box-shadow .15s ease, filter .15s ease;
    }}
    button:hover {{ transform: translateY(-1px); box-shadow: 0 10px 26px rgba(124,58,237,.45); filter: brightness(1.03); }}
    button:active {{ transform: translateY(0); box-shadow: 0 4px 12px rgba(124,58,237,.35); filter: brightness(.98); }}
    button:focus-visible {{ outline: none; box-shadow: var(--ring); }}
    table {{ width:100%; border-collapse: collapse; }} th, td {{ padding: 10px; border-bottom: 1px solid var(--border); font-size: 13px; }}
    th {{ text-align:left; color: var(--muted); }}
    .score {{ font-weight: 800; }} .ok {{ color: var(--ok); }} .bad {{ color: var(--danger); }}
    .pill {{ padding: 3px 8px; border-radius: 999px; font-size: 12px; border:1px solid var(--border); display:inline-block; font-weight: 700; }}
    .sev-blocker {{ background: rgba(248,113,113,.18); color:#fecaca; }}
    .sev-major {{ background: rgba(245,158,11,.14); color:#fcd34d; }}
    .sev-minor {{ background: rgba(139,92,246,.18); color:#c4b5fd; }}
    .sev-nit {{ background: rgba(255,255,255,.08); color:#e5e7eb; }}
    footer {{ color: var(--muted); padding: 22px 6px; text-align:center; font-size:12px; }}
    .note {{ font-size: 12px; color: var(--muted); }}

    /* Tutorial modal */
    .backdrop {{ position: fixed; inset: 0; background: rgba(0,0,0,.55); backdrop-filter: blur(2px); z-index: 50; }}
    .modal {{ position: fixed; inset: 0; display:flex; align-items:center; justify-content:center; z-index: 60; }}
    .modal-card {{ background: var(--panel); border:1px solid var(--border); border-radius: 16px; box-shadow: var(--shadow);
                   max-width: 900px; width: calc(100% - 32px); max-height: 85vh; overflow:auto; }}
    .modal-header {{ display:flex; align-items:center; justify-content:space-between; padding: 14px 16px; border-bottom: 1px solid var(--border);
                     background: linear-gradient(180deg, rgba(124,58,237,.08), transparent); }}
    .modal-title {{ font-weight: 800; }}
    .modal-body {{ padding: 14px 16px; }}
    .steps {{ margin: 0 0 0 18px; }}
    #tutorial-close {{ background: transparent; border: none; color: var(--text); font-size: 22px; cursor:pointer; }}
  </style>
</head>
<body>
  <header>
    <div class="logo">PR Review Agent — Supreme</div>
    <div class="header-actions">
      <button class="ghost" id="open-tutorial" type="button">Tutorial</button>
      <div>{auth_html}</div>
    </div>
  </header>

  <div class="container">
    <div class="grid">
      <div class="panel">
        <div class="section">
          <div class="title">Analyze a PR</div>
          <div class="muted">Paste a GitHub PR or GitLab MR URL. Optionally post summary/inline comments and enable AI suggestions.</div>
          <div class="space"></div>
          <form method="post" action="/">
            <input type="text" name="pr_url" placeholder="https://github.com/OWNER/REPO/pull/123" value="{g('pr_url')}"/>
            <div class="space"></div>
            <div class="actions row">
              <label class="muted"><input type="checkbox" name="post" {g('post_checked')}/> Post summary</label>
              <label class="muted"><input type="checkbox" name="inline" {g('inline_checked')}/> Inline comments (GitHub)</label>
              <label class="muted"><input type="checkbox" name="ai" {g('ai_checked')}/> AI suggestions</label>
              <button type="submit">Analyze</button>
            </div>
            <div class="space"></div>
            <input type="password" name="ai_key" placeholder="Optional: Gemini API key (BYOK)"/>
            <div class="note">Keys are not stored and never shown back. Server rate limit: {ENV.get('AI_RATE_PER_MINUTE',10)}/min per IP • Daily cap: {ENV.get('AI_DAILY_CAP',200)} suggestions.</div>
          </form>
          <div class="space"></div>
          {kwargs.get('result_html','')}
        </div>
      </div>

      <div class="panel">
        <div class="section">
          <div class="title">Search GitHub Repos</div>
          <div class="muted">Signed-in users can search across their access (and private if authorized). Try <code>user:OWNER</code> or keywords.</div>
          <div class="space"></div>
          <form method="post" action="/search">
            <input type="text" name="repo_q" placeholder="e.g. user:octocat or fastapi" value="{g('repo_q')}"/>
            <div class="space"></div>
            <button type="submit">Search</button>
          </form>
          <div class="space"></div>
          {kwargs.get('repos_html','')}
        </div>
      </div>
    </div>

    <div class="space"></div>

    <div class="card">
      <div class="section">
        <div class="title">PRs</div>
        {kwargs.get('prs_html','')}
      </div>
    </div>

    <div class="space"></div>

    <div class="card">
      <div class="section">
        <div class="title">One-Click CI Install (GitHub)</div>
        <div class="muted">Creates a branch, adds a workflow + optional <code>.pr-review.yml</code>, and opens a setup PR — uses your signed-in permissions.</div>
        <div class="space"></div>
        <form method="post" action="/install_action">
          <div class="row">
            <input type="text" name="repo" placeholder="OWNER/REPO (e.g., your repo)" value="{g('repo_install')}"/>
            <label class="muted"><input type="checkbox" name="with_config" {g('with_config_checked')}/> include .pr-review.yml</label>
            <label class="muted"><input type="checkbox" name="with_pages" {g('with_pages_checked')}/> add deploy.yml (GitHub Pages)</label>
            <button type="submit">Install CI</button>
          </div>
        </form>
        <div class="space"></div>
        {kwargs.get('install_html','')}
      </div>
    </div>

    <footer>© PR Review Agent — Supreme • Gemini • OAuth • BYOK • Rate-limited</footer>
  </div>

  {TUTORIAL_HTML}

  <script>
    (function() {{
      const modal = document.getElementById('tutorial-modal');
      const backdrop = document.getElementById('tutorial-backdrop');
      const openBtn = document.getElementById('open-tutorial');
      const closeBtn = document.getElementById('tutorial-close');
      function show() {{ modal.style.display = 'flex'; backdrop.style.display = 'block'; }}
      function hide() {{ modal.style.display = 'none'; backdrop.style.display = 'none'; }}
      if (openBtn) openBtn.addEventListener('click', show);
      if (closeBtn) closeBtn.addEventListener('click', hide);
      if (backdrop) backdrop.addEventListener('click', hide);
      document.addEventListener('keydown', (e) => {{ if (e.key === 'Escape') hide(); }});
    }})();
  </script>
</body>
</html>"""

# --------------------------- Helpers ---------------------------
GITHUB_RE = re.compile(r"https?://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/pull/(?P<number>\d+)")
GITLAB_RE = re.compile(r"https?://(?P<host>[^/]*gitlab[^/]+)/(?P<proj>.+)/-/merge_requests/(?P<iid>\d+)")

def table_html(findings: List[Dict[str, Any]], score: int, suggestions: Dict[int, str]) -> str:
    if not findings:
        return f'<div class="score ok">✅ No issues found. Score: <span class="ok">{score}/100</span></div>'
    rows = []
    sev_to_class = {"blocker":"sev-blocker","major":"sev-major","minor":"sev-minor","nit":"sev-nit"}
    for idx, f in enumerate(findings):
        sev = f.get("severity","minor")
        sug = suggestions.get(idx) or simple_tip(f.get("rule",""))
        rows.append(
            f"<tr>"
            f"<td><span class='pill {sev_to_class.get(sev,'')}'>{sev}</span></td>"
            f"<td>{html.escape(str(f.get('rule','')))}</td>"
            f"<td>{html.escape(str(f.get('file','')))}</td>"
            f"<td>{html.escape(str(f.get('line', f.get('line_hint','-'))))}</td>"
            f"<td>{html.escape(f.get('message',''))}<div class='muted'>💡 {html.escape(sug)}</div></td>"
            f"</tr>"
        )
    return f"""
      <div class="score {'ok' if score>=90 else 'bad'}">Score: <b>{score}/100</b></div>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Line</th><th>Message & Suggestions</th></tr></thead>
        <tbody>{''.join(rows)}</tbody>
      </table>
    """

# --------------------------- Routes ---------------------------
@app.get("/health", response_class=PlainTextResponse)
def health():
    return PlainTextResponse("ok")

@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return page(request)

@app.post("/", response_class=HTMLResponse)
def analyze(
    request: Request,
    pr_url: str = Form(""),
    post: Optional[str] = Form(None),
    inline: Optional[str] = Form(None),
    ai: Optional[str] = Form(None),
    ai_key: Optional[str] = Form(None),
):
    pr_url = (pr_url or "").strip()
    post_b = bool(post); inline_b = bool(inline); ai_b = bool(ai)

    mg = GITHUB_RE.match(pr_url)
    if mg:
        owner, repo, number = mg.group("owner"), mg.group("repo"), int(mg.group("number"))
        token = _get_oauth_token(request) or ENV.get("GITHUB_TOKEN", "")
        if not token:
            return page(request, pr_url=pr_url, result_html="<div class='bad'>Please sign in with GitHub or add a server token in .env.</div>")

        gh = GitHubProvider(repo=f"{owner}/{repo}", token=token, api_base=ENV.get("DEFAULT_GITHUB_HOST","https://api.github.com"))
        pr = gh.get_pr(number); head_ref = pr["head"]["sha"]
        changed = gh.get_changed_files(number)

        findings: List[Dict[str, Any]] = []
        file_py: Dict[str, str] = {}; file_js: Dict[str, str] = {}
        file_snips: Dict[str, str] = {}
        patch_maps = {}

        for f in changed:
            fname, patch = f["filename"], f.get("patch") or ""
            findings.extend(analyze_patch_heuristics(fname, patch))
            if patch:
                patch_maps[fname] = map_patch_line_to_newfile_line(patch)
            if fname.endswith(".py"):
                c = gh.get_file_content_at_ref(fname, ref=head_ref)
                if c:
                    file_py[fname] = c
                    file_snips[fname] = c[:2000]
            if fname.endswith((".js", ".jsx", ".ts", ".tsx")):
                c = gh.get_file_content_at_ref(fname, ref=head_ref)
                if c:
                    file_js[fname] = c
                    file_snips[fname] = c[:2000]

        findings.extend(run_python_linters(file_py))
        findings.extend(run_eslint_on_files(file_js))
        score = compute_score(findings)

        suggestions: Dict[int, str] = {}
        if ai_b:
            ip = request.client.host or "0.0.0.0"
            max_items = min(len(findings), int(ENV.get("AI_MAX_FINDINGS", 8)))
            allowed = _consume_allowance(ip, max_items)
            if allowed > 0:
                idxs = list(range(len(findings)))[:allowed]
                loc = llm_suggestions([findings[i] for i in idxs], file_snips, override_key=ai_key)
                for j, text in loc.items():
                    suggestions[idxs[j]] = text

        result_html = table_html(findings, score, suggestions)

        if post_b:
            gh.post_summary_comment(number, summarize_findings(findings, score))

        if inline_b and findings:
            inline_comments = []
            for f in findings:
                fname = f.get("file"); hint = f.get("line") or f.get("line_hint")
                if not fname or not hint:
                    continue
                mapping = patch_maps.get(fname) or {}
                try:
                    hint_i = int(hint)
                except Exception:
                    continue
                line_in_new = mapping.get(hint_i)
                if not line_in_new:
                    continue
                body = f"[{f.get('severity')}] {f.get('rule')}: {f.get('message')}"
                inline_comments.append({"path": fname, "line": int(line_in_new), "side": "RIGHT", "body": body})
            if inline_comments:
                gh.create_review_with_comments(number, head_ref, inline_comments[:40], body="Automated inline comments.")

        return page(
            request,
            pr_url=pr_url,
            post_checked=("checked" if post_b else ""),
            inline_checked=("checked" if inline_b else ""),
            ai_checked=("checked" if ai_b else ""),
            result_html=result_html
        )

    mg = GITLAB_RE.match(pr_url)
    if mg:
        host, proj, iid = mg.group("host"), mg.group("proj"), int(mg.group("iid"))
        gl = GitLabProvider(project_id=proj, token=ENV.get("GITLAB_TOKEN",""), host=f"https://{host}")
        changed = gl.get_changed_files(iid)
        findings: List[Dict[str, Any]] = []
        for f in changed:
            fname, patch = f["filename"], f.get("patch") or ""
            findings.extend(analyze_patch_heuristics(fname, patch))
        score = compute_score(findings)
        if post_b:
            gl.post_summary_comment(iid, summarize_findings(findings, score))
        result_html = table_html(findings, score, {})
        return page(request, pr_url=pr_url, post_checked=("checked" if post_b else ""), result_html=result_html)

    return page(request, pr_url=pr_url, result_html='<div class="bad">Unrecognized URL. Use a GitHub PR like <code>https://github.com/OWNER/REPO/pull/123</code> or a GitLab MR.</div>')

@app.post("/search", response_class=HTMLResponse)
def search(request: Request, repo_q: str = Form("")):
    token = _get_oauth_token(request) or ENV.get("GITHUB_TOKEN","")
    repo_q = (repo_q or "").strip()
    if not repo_q:
        return page(request, repo_q=repo_q, repos_html="<div class='muted'>Enter a query like <code>user:OWNER</code> or keywords.</div>")
    if not token:
        return page(request, repo_q=repo_q, repos_html="<div class='bad'>Please sign in with GitHub first.</div>")
    data = GitHubProvider.search_repos(token, ENV.get("DEFAULT_GITHUB_HOST","https://api.github.com"), repo_q)
    items = data.get("items", [])[:10]
    rows = []
    for it in items:
        full = it.get("full_name")
        html_url = it.get("html_url")
        rows.append(
            "<tr>"
            f"<td><a target='_blank' href='{html.escape(html_url)}'>{html.escape(full)}</a></td>"
            f"<td><form method='post' action='/list_prs'><input type='hidden' name='repo' value='{html.escape(full)}'/>"
            f"<button type='submit'>List PRs</button></form></td>"
            f"<td><form method='post' action='/install_action'><input type='hidden' name='repo' value='{html.escape(full)}'/>"
            f"<label class='muted'><input type='checkbox' name='with_config' checked/> .pr-review.yml</label> "
            f"<label class='muted'><input type='checkbox' name='with_pages'/> deploy.yml</label> "
            f"<button type='submit'>Install CI</button></form></td>"
            "</tr>"
        )
    table = "<table><thead><tr><th>Repository</th><th>PRs</th><th>One-Click CI</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    return page(request, repo_q=repo_q, repos_html=table)

@app.post("/list_prs", response_class=HTMLResponse)
def list_prs(request: Request, repo: str = Form("")):
    repo = (repo or "").strip()
    token = _get_oauth_token(request) or ENV.get("GITHUB_TOKEN","")
    if not token:
        return page(request, prs_html="<div class='bad'>Please sign in with GitHub first.</div>")
    gh = GitHubProvider(repo=repo, token=token, api_base=ENV.get("DEFAULT_GITHUB_HOST","https://api.github.com"))
    prs = gh.list_open_pulls()
    rows = []
    for pr in prs:
        url = pr.get("html_url"); num = pr.get("number"); title = pr.get("title","")
        pr_url = f"https://github.com/{repo}/pull/{num}"
        rows.append(
            "<tr>"
            f"<td>#{num}</td><td>{html.escape(title)}</td>"
            f"<td><a target='_blank' href='{html.escape(url)}'>open</a></td>"
            f"<td><form method='post' action='/'><input type='hidden' name='pr_url' value='{html.escape(pr_url)}'/>"
            f"<label class='muted'><input type='checkbox' name='ai'/> AI</label> "
            f"<label class='muted'><input type='checkbox' name='inline'/> Inline</label> "
            f"<label class='muted'><input type='checkbox' name='post' checked/> Comment</label> "
            f"<button type='submit'>Analyze</button></form></td>"
            "</tr>"
        )
    table = "<table><thead><tr><th>PR</th><th>Title</th><th>Link</th><th>Analyze</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    return page(request, prs_html=table)

@app.post("/install_action", response_class=HTMLResponse)
def install_action(
    request: Request,
    repo: str = Form(""),
    with_config: Optional[str] = Form(None),
    with_pages: Optional[str] = Form(None),
):
    """
    Creates branch 'pr-review-agent-setup', writes workflows and opens a setup PR.
    CI runs on pull_request (opened/reopened/synchronize/ready_for_review).
    Optional: add deploy.yml (GitHub Pages) which runs on push to main.
    Requires OAuth with scope: public_repo,workflow (or repo,workflow for private).
    """
    repo = (repo or "").strip()
    token = _get_oauth_token(request) or ENV.get("GITHUB_TOKEN","")
    if not token:
        return page(request, repo_install=repo, install_html="<div class='bad'>Please sign in with GitHub first.</div>")
    gh = GitHubProvider(repo=repo, token=token, api_base=ENV.get("DEFAULT_GITHUB_HOST","https://api.github.com"))

    # 1) default branch
    try:
        base = gh.get_default_branch()
        head_sha = gh.get_branch_head_sha(base)
    except Exception as e:
        msg = f"<div class='bad'>Could not read repository/branch. Check repo name and your access. Details: {html.escape(str(e))}</div>"
        return page(request, repo_install=repo, install_html=msg)

    # 2) create or reuse setup branch
    branch = "pr-review-agent-setup"
    try:
        gh.create_branch(branch, head_sha)
    except HTTPError as e:
        if e.response is None or e.response.status_code != 422:
            code = getattr(e.response, "status_code", "?")
            try:
                detail = e.response.json().get("message","")
            except Exception:
                detail = (e.response.text or "")[:300]
            msg = (f"<div class='bad'>Could not create branch (HTTP {code}). {html.escape(detail or str(e))}</div>")
            return page(request, repo_install=repo, install_html=msg)
    except Exception as e:
        msg = f"<div class='bad'>Branch creation failed. Ensure you have write access. Details: {html.escape(str(e))}</div>"
        return page(request, repo_install=repo, install_html=msg)

    # 3) verify branch exists
    try:
        gh.get_branch_head_sha(branch)
    except Exception:
        msg = "<div class='bad'>Setup branch was not created. This usually means missing write access.</div>"
        return page(request, repo_install=repo, install_html=msg)

    # 4) write files
    agent_repo_full = (os.getenv("AGENT_REPO_FULL", "").strip() or "Adityan-78/pr-review-agent-supreme")
    agent_ref = os.getenv("AGENT_REPO_REF", "main").strip() or "main"
    if "/" not in agent_repo_full:
        return page(request, repo_install=repo, install_html="<div class='bad'>Invalid AGENT_REPO_FULL. Expected OWNER/REPO.</div>")

    # Robust CI: always clones latest agent via git (public or private), includes debug + concurrency
    workflow_yml = f"""name: PR Review
on:
  pull_request:
    types: [opened, reopened, synchronize, ready_for_review]
  workflow_dispatch: {{}}

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: pr-review-${{{{ github.repository }}}}-${{{{ github.event.pull_request.number || github.run_id }}}}
  cancel-in-progress: true

jobs:
  review:
    runs-on: ubuntu-latest

    defaults:
      run:
        shell: bash

    steps:
      - name: Debug context
        run: |
          echo "event=${{{{ github.event_name }}}}"
          echo "repo=${{{{ github.repository }}}}"
          echo "pr=${{{{ github.event.pull_request.number }}}}"

      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Fetch agent source
        env:
          AGENT_REPO: "{agent_repo_full}"
          AGENT_REF: "{agent_ref}"
          AGENT_PAT: ${{{{ secrets.AGENT_PAT }}}}
        run: |
          set -euo pipefail
          if [ -n "${{AGENT_PAT:-}}" ]; then
            echo "Cloning private agent with PAT"
            git -c credential.helper= -c credential.useHttpPath=false \
              clone --depth 1 --branch "$AGENT_REF" "https://${{AGENT_PAT}}@github.com/${{AGENT_REPO}}" agent_src
          else
            echo "Cloning public agent"
            git clone --depth 1 --branch "$AGENT_REF" "https://github.com/${{AGENT_REPO}}" agent_src
          fi
          echo "PYTHONPATH=$GITHUB_WORKSPACE/agent_src" >> "$GITHUB_ENV"

      - name: Install deps
        run: |
          set -euo pipefail
          python -m pip install --upgrade pip
          if [ -f agent_src/requirements.txt ]; then pip install -r agent_src/requirements.txt; fi
          pip install flake8 bandit pyyaml

      - name: Run agent
        env:
          GITHUB_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
          GEMINI_API_KEY: ${{{{ secrets.GEMINI_API_KEY }}}}  # optional
        run: |
          set -euo pipefail
          python -m agent.cli analyze --provider github --repo "${{{{ github.repository }}}}" --pr "${{{{ github.event.pull_request.number }}}}"
"""

    # Optional: simple, generic GitHub Pages CD (uploads ./dist, ./build, or repo root)
    deploy_yml = """name: Deploy to GitHub Pages
on:
  push:
    branches: [main]
  workflow_dispatch: {}
permissions:
  contents: read
  pages: write
  id-token: write
concurrency:
  group: pages-${{ github.repository }}
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Pick output folder
        id: prep
        run: |
          set -euo pipefail
          if [ -d dist ]; then echo "out=dist" >> $GITHUB_OUTPUT; elif [ -d build ]; then echo "out=build" >> $GITHUB_OUTPUT; else echo "out=." >> $GITHUB_OUTPUT; fi
      - uses: actions/upload-pages-artifact@v3
        with:
          path: ${{ steps.prep.outputs.out }}
  deploy:
    needs: build
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - id: deployment
        uses: actions/deploy-pages@v4
"""

    config_yml = """min_score: 80
rules:
  python: { enable: true }
  javascript: { enable: true }
  shell: { enable: true }
  dockerfile: { enable: true }
  yaml_json: { enable: true }
  secrets: { enable: true }
"""

    try:
        gh.put_file(".github/workflows/pr-review.yml", workflow_yml, "Add PR Review workflow", branch)
        if with_config:
            gh.put_file(".pr-review.yml", config_yml, "Add default .pr-review.yml", branch)
        if with_pages:
            gh.put_file(".github/workflows/deploy.yml", deploy_yml, "Add GitHub Pages deploy workflow", branch)
    except HTTPError as e:
        code = getattr(e.response, "status_code", "?")
        try:
            detail = e.response.json().get("message","")
        except Exception:
            detail = (getattr(e.response, "text", "") or "")[:300]
        msg = (f"<div class='bad'>Could not write files (HTTP {code}). Likely missing 'workflow' scope or branch missing. "
               f"GitHub says: {html.escape(detail or str(e))}</div>")
        return page(
            request,
            repo_install=repo,
            with_config_checked=("checked" if with_config else ""),
            with_pages_checked=("checked" if with_pages else ""),
            install_html=msg
        )
    except Exception as e:
        msg = f"<div class='bad'>Could not write files. Details: {html.escape(str(e))}</div>"
        return page(
            request,
            repo_install=repo,
            with_config_checked=("checked" if with_config else ""),
            with_pages_checked=("checked" if with_pages else ""),
            install_html=msg
        )

    # 5) open PR
    try:
        pr = gh.create_pull(head_branch=branch, base_branch=base, title="Install PR Review Agent CI", body="Adds workflow and default config.")
        link = pr.get("html_url","")
        return page(
            request,
            repo_install=repo,
            with_config_checked=("checked" if with_config else ""),
            with_pages_checked=("checked" if with_pages else ""),
            install_html=f"<div>Opened setup PR: <a target='_blank' href='{html.escape(link)}'>{html.escape(link)}</a></div>"
        )
    except Exception as e:
        msg = f"<div class='bad'>Created branch and files, but failed to open PR. Create it manually from branch <code>{branch}</code>. Details: {html.escape(str(e))}</div>"
        return page(
            request,
            repo_install=repo,
            with_config_checked=("checked" if with_config else ""),
            with_pages_checked=("checked" if with_pages else ""),
            install_html=msg
        )

# --------------------------- OAuth routes ---------------------------
@app.get("/login", response_class=HTMLResponse)
def login(request: Request, private: Optional[str] = None):
    client_id = os.getenv("GITHUB_OAUTH_CLIENT_ID")
    redirect_uri = os.getenv("OAUTH_REDIRECT", f"{os.getenv('APP_BASE_URL','http://127.0.0.1:8000')}/oauth/callback")
    if not client_id:
        raise HTTPException(500, "OAuth not configured (missing GITHUB_OAUTH_CLIENT_ID)")
    scope = "repo,workflow" if private else "public_repo,workflow"
    state = _set_oauth_state(request)
    url = ("https://github.com/login/oauth/authorize"
           f"?client_id={client_id}&redirect_uri={redirect_uri}&scope={scope}&state={state}&allow_signup=true")
    return HTMLResponse(f"<script>location.href={repr(url)};</script>")

@app.get("/oauth/callback", response_class=HTMLResponse)
def oauth_callback(request: Request, code: str, state: str):
    if state != request.session.get("oauth_state"):
        raise HTTPException(400, "State mismatch")
    client_id = os.getenv("GITHUB_OAUTH_CLIENT_ID")
    client_secret = os.getenv("GITHUB_OAUTH_CLIENT_SECRET")
    redirect_uri = os.getenv("OAUTH_REDIRECT", f"{os.getenv('APP_BASE_URL','http://127.0.0.1:8000')}/oauth/callback")
    token_resp = requests.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json"},
        json={"client_id": client_id, "client_secret": client_secret, "code": code, "redirect_uri": redirect_uri, "state": state},
        timeout=30,
    )
    token_resp.raise_for_status()
    tok = token_resp.json().get("access_token")
    if not tok:
        raise HTTPException(400, "No access_token in OAuth response")
    user_resp = requests.get("https://api.github.com/user", headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json"}, timeout=30)
    user_resp.raise_for_status()
    _set_oauth_token(request, tok, user_resp.json())
    return HTMLResponse("<script>location.href='/'</script>")

@app.get("/logout", response_class=HTMLResponse)
def logout(request: Request):
    _clear_oauth(request)
    return HTMLResponse("<script>location.href='/'</script>")
