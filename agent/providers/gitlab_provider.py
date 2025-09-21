import requests
from typing import List, Dict, Any

class GitLabProvider:
    def __init__(self, project_id: str, token: str, host: str = "https://gitlab.com"):
        self.project_id = project_id
        self.token = token
        self.host = host.rstrip("/")

    def _headers(self):
        return {"PRIVATE-TOKEN": self.token}

    def get_changed_files(self, iid: int) -> List[Dict,]:
        url = f"{self.host}/api/v4/projects/{self.project_id}/merge_requests/{iid}/changes"
        r = requests.get(url, headers=self._headers(), timeout=30); r.raise_for_status()
        data = r.json()
        files = []
        for ch in data.get("changes", []):
            files.append({
                "filename": ch.get("new_path") or ch.get("old_path"),
                "status": "added" if ch.get("new_file") else ("removed" if ch.get("deleted_file") else "modified"),
                "patch": ch.get("diff"),
            })
        return files

    def post_summary_comment(self, iid: int, body: str) -> None:
        url = f"{self.host}/api/v4/projects/{self.project_id}/merge_requests/{iid}/notes"
        r = requests.post(url, headers=self._headers(), data={"body": body}, timeout=30); r.raise_for_status()
