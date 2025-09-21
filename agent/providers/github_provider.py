import base64, requests
from typing import List, Dict, Any, Optional

class GitHubProvider:
    def __init__(self, repo: str, token: str, api_base: str = "https://api.github.com"):
        self.repo = repo  # owner/name
        self.token = token
        self.api_base = api_base.rstrip("/")

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json"}

    def get_repo(self) -> Dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}"
        r = requests.get(url, headers=self._headers(), timeout=30); r.raise_for_status()
        return r.json()

    def get_pr(self, number: int) -> Dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}/pulls/{number}"
        r = requests.get(url, headers=self._headers(), timeout=30); r.raise_for_status()
        return r.json()

    def get_changed_files(self, number: int) -> List[Dict[str, Any]]:
        url = f"{self.api_base}/repos/{self.repo}/pulls/{number}/files"
        files, page = [], 1
        while True:
            r = requests.get(url, headers=self._headers(), params={"page": page, "per_page": 100}, timeout=30)
            r.raise_for_status()
            batch = r.json(); files.extend(batch)
            if len(batch) < 100: break
            page += 1
        return [{
            "filename": f.get("filename"),
            "status": f.get("status"),
            "patch": f.get("patch"),
            "raw_url": f.get("raw_url"),
        } for f in files]

    def get_file_content_at_ref(self, path: str, ref: Optional[str]) -> str:
        if not ref: ref = "HEAD"
        url = f"{self.api_base}/repos/{self.repo}/contents/{path}"
        r = requests.get(url, headers=self._headers(), params={"ref": ref}, timeout=30)
        if r.status_code == 404: return ""
        r.raise_for_status()
        data = r.json()
        if isinstance(data, dict) and data.get("encoding") == "base64":
            return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
        return ""

    def post_summary_comment(self, number: int, body: str) -> None:
        url = f"{self.api_base}/repos/{self.repo}/issues/{number}/comments"
        r = requests.post(url, headers=self._headers(), json={"body": body}, timeout=30)
        r.raise_for_status()

    def create_review_with_comments(self, pr_number: int, commit_id: str, comments: List[Dict[str, Any]], body: str = "") -> Dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}/pulls/{pr_number}/reviews"
        payload = {
            "event": "COMMENT",
            "body": body or "Automated review comments from PR Review Agent.",
            "comments": comments,
            "commit_id": commit_id
        }
        r = requests.post(url, headers=self._headers(), json=payload, timeout=30)
        r.raise_for_status()
        return r.json()

    @staticmethod
    def search_repos(token: str, api_base: str, query: str) -> Dict[str, Any]:
        url = f"{api_base.rstrip('/')}/search/repositories"
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
        r = requests.get(url, headers=headers, params={"q": query, "per_page": 10}, timeout=30)
        r.raise_for_status()
        return r.json()

    def list_open_pulls(self, per_page: int = 20) -> List[Dict[str, Any]]:
        url = f"{self.api_base}/repos/{self.repo}/pulls"
        r = requests.get(url, headers=self._headers(), params={"state": "open", "per_page": per_page}, timeout=30)
        r.raise_for_status()
        return r.json()

    def get_default_branch(self) -> str:
        return self.get_repo().get("default_branch", "main")

    def get_branch_head_sha(self, branch: str) -> str:
        url = f"{self.api_base}/repos/{self.repo}/git/refs/heads/{branch}"
        r = requests.get(url, headers=self._headers(), timeout=30); r.raise_for_status()
        return r.json()["object"]["sha"]

    def create_branch(self, new_branch: str, from_sha: str) -> None:
        url = f"{self.api_base}/repos/{self.repo}/git/refs"
        payload = {"ref": f"refs/heads/{new_branch}", "sha": from_sha}
        r = requests.post(url, headers=self._headers(), json=payload, timeout=30)
        r.raise_for_status()

    def put_file(self, path: str, content_str: str, message: str, branch: str) -> None:
        # Upsert (create or update) file on a branch
        url = f"{self.api_base}/repos/{self.repo}/contents/{path}"
        import base64 as b64
        headers = self._headers()
        payload = {
            "message": message,
            "content": b64.b64encode(content_str.encode("utf-8")).decode("ascii"),
            "branch": branch,
        }
        r = requests.put(url, headers=headers, json=payload, timeout=30)
        if r.status_code in (200, 201):
            return
        if r.status_code == 422:
            # File exists → fetch sha and update
            r2 = requests.get(url, headers=headers, params={"ref": branch}, timeout=30)
            if r2.ok and isinstance(r2.json(), dict) and r2.json().get("sha"):
                payload["sha"] = r2.json()["sha"]
                r3 = requests.put(url, headers=headers, json=payload, timeout=30)
                r3.raise_for_status()
                return
        r.raise_for_status()

    def create_pull(self, head_branch: str, base_branch: str, title: str, body: str) -> Dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}/pulls"
        payload = {"title": title, "head": head_branch, "base": base_branch, "body": body}
        r = requests.post(url, headers=self._headers(), json=payload, timeout=30)
        r.raise_for_status()
        return r.json()
