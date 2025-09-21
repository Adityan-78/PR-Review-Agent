import argparse
from typing import Dict
from agent.utils import load_env, console
from agent.providers.github_provider import GitHubProvider
from agent.analysis.heuristics import analyze_patch_heuristics
from agent.analysis.python_linters import run_python_linters
from agent.analysis.js_linters import run_eslint_on_files
from agent.reporting.scoring import compute_score
from agent.reporting.comments import summarize_findings

def main():
    parser = argparse.ArgumentParser(description="PR Review Agent CLI")
    sub = parser.add_subparsers(dest="cmd")

    p_an = sub.add_parser("analyze", help="Analyze a PR and (optionally) comment")
    p_an.add_argument("--provider", choices=["github"], required=True)
    p_an.add_argument("--repo")
    p_an.add_argument("--pr", type=int)
    p_an.add_argument("--min-score", type=int, default=0)
    p_an.add_argument("--dry-run", action="store_true")

    args = parser.parse_args()
    env = load_env()

    if args.cmd == "analyze":
        token = env["GITHUB_TOKEN"]
        if not (token and args.repo and args.pr):
            raise SystemExit("Missing GITHUB_TOKEN, --repo, or --pr")
        gh = GitHubProvider(repo=args.repo, token=token, api_base=env["DEFAULT_GITHUB_HOST"])
        pr = gh.get_pr(args.pr); head_ref = pr["head"]["sha"]
        changed = gh.get_changed_files(args.pr)

        findings = []
        file_py: Dict[str, str] = {}; file_js: Dict[str, str] = {}
        for f in changed:
            fname, patch = f["filename"], f.get("patch") or ""
            findings.extend(analyze_patch_heuristics(fname, patch))
            if fname.endswith(".py"):
                c = gh.get_file_content_at_ref(fname, ref=head_ref)
                if c: file_py[fname] = c
            if fname.endswith((".js", ".jsx", ".ts", ".tsx")):
                c = gh.get_file_content_at_ref(fname, ref=head_ref)
                if c: file_js[fname] = c

        findings.extend(run_python_linters(file_py))
        findings.extend(run_eslint_on_files(file_js))

        score = compute_score(findings)
        body = summarize_findings(findings, score)

        console.rule("[bold green]PR Review Agent (GitHub)")
        console.print(body)

        if not args.dry_run:
            gh.post_summary_comment(args.pr, body)

        if args.min_score and score < args.min_score:
            raise SystemExit(f"Score {score} < min-score {args.min_score}")

if __name__ == "__main__":
    main()
