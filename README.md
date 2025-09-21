# PR Review Agent — Supreme (Gemini + OAuth + BYOK) — *Light UI*

Features:
- OAuth login with GitHub (no token pasting)
- Search repos → list PRs → analyze (summary + **inline comments**)
- AI suggestions (Gemini) — BYOK, never sent to browser
- Server rate limit (per-IP/min) + daily AI cap
- One-Click CI installer (creates branch, adds workflow + optional `.pr-review.yml`, opens PR)
- GitLab (summary only)

## Quick Start (Windows)
```bat
python -m venv .venv
.\.venv\Scriptsctivate
pip install -r requirements.txt
copy .env.example .env
notepad .env
uvicorn server:app --host 127.0.0.1 --port 8000
```
Open http://localhost:8000

## .env example
```
# Optional server token (fallback if user not signed in)
GITHUB_TOKEN=

# GitHub OAuth
GITHUB_OAUTH_CLIENT_ID=
GITHUB_OAUTH_CLIENT_SECRET=
APP_BASE_URL=http://localhost:8000
OAUTH_REDIRECT=http://localhost:8000/oauth/callback
SESSION_SECRET=change-me-please

# Gemini (optional default)
GEMINI_API_KEY=
GEMINI_MODEL=gemini-1.5-flash

# GitLab (optional)
GITLAB_TOKEN=
DEFAULT_GITHUB_HOST=https://api.github.com
DEFAULT_GITLAB_HOST=https://gitlab.com

# Limits
AI_RATE_PER_MINUTE=10
AI_DAILY_CAP=200
AI_MAX_FINDINGS=8
```
