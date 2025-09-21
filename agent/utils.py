import os, yaml
from dotenv import load_dotenv
from rich.console import Console

console = Console()

def load_env():
    load_dotenv()
    return {
        "GITHUB_TOKEN": os.getenv("GITHUB_TOKEN"),
        "GITLAB_TOKEN": os.getenv("GITLAB_TOKEN"),
        "DEFAULT_GITHUB_HOST": os.getenv("DEFAULT_GITHUB_HOST", "https://api.github.com"),
        "DEFAULT_GITLAB_HOST": os.getenv("DEFAULT_GITLAB_HOST", "https://gitlab.com"),
        "GEMINI_API_KEY": os.getenv("GEMINI_API_KEY"),
        "GEMINI_MODEL": os.getenv("GEMINI_MODEL", "gemini-1.5-flash"),
        "AI_RATE_PER_MINUTE": int(os.getenv("AI_RATE_PER_MINUTE", "10")),
        "AI_DAILY_CAP": int(os.getenv("AI_DAILY_CAP", "200")),
        "AI_MAX_FINDINGS": int(os.getenv("AI_MAX_FINDINGS", "8")),
    }

def load_repo_config() -> dict:
    path = os.path.join(os.getcwd(), ".pr-review.yml")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception:
            return {}
    return {}
