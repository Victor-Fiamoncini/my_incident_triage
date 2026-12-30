"""GitHub REST adapter for the `CodeHost` port, authenticated with a fine-grained PAT."""

from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

import httpx

from .code_host import BranchAlreadyExists, PullRequest, RefNotFound

API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
RATE_LIMITED = frozenset({403, 429})
REGULAR_FILE_MODES = frozenset({"100644", "100755"})


class GitHubError(Exception):
    """GitHub answered a request with an unexpected status, or with a tree that cannot be committed to."""


class GitHubCodeHost:
    def __init__(
        self, *, token: str, transport: httpx.BaseTransport | None = None, timeout_seconds: float = 30.0
    ) -> None:
        self._client = httpx.Client(
            base_url=API_URL,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "incident-triage",
            },
            transport=transport,
            timeout=timeout_seconds,
        )

    def get_default_branch(self, repository: str) -> str:
        return str(self._get_json(f"/repos/{repository}")["default_branch"])

    def get_tree(self, repository: str, ref: str) -> list[str]:
        # The commits endpoint resolves a branch, a tag or a commit SHA alike.
        commit = self._get_json(f"/repos/{repository}/commits/{quote(ref, safe='/')}")
        tree_sha = commit["commit"]["tree"]["sha"]
        tree = self._get_json(f"/repos/{repository}/git/trees/{tree_sha}", params={"recursive": "1"})
        return sorted(entry["path"] for entry in tree["tree"] if entry["type"] == "blob")

    def read_file(self, repository: str, ref: str, path: str) -> str | None:
        response = self._client.get(
            f"/repos/{repository}/contents/{quote(path, safe='/')}",
            params={"ref": ref},
            headers={"Accept": "application/vnd.github.raw+json"},
        )
        if response.status_code == 404:
            return None
        _raise_for_status(response)
        return response.content.decode("utf-8", errors="replace")

    def search_code(self, repository: str, query: str) -> list[str]:
        response = self._client.get("/search/code", params={"q": f"{query} repo:{repository}"})
        if response.status_code in RATE_LIMITED:
            return []  # Code search is a last resort: a rate limit must not fail the Investigation.
        _raise_for_status(response)
        return [item["path"] for item in response.json()["items"]]

    def open_issue(self, repository: str, title: str, body: str) -> str:
        return str(self._send_json("POST", f"/repos/{repository}/issues", {"title": title, "body": body})["html_url"])

    def create_branch(self, repository: str, branch: str, ref: str) -> None:
        # Only a branch will do: a Pull Request cannot be based on a tag or a commit SHA.
        response = self._client.get(f"/repos/{repository}/git/ref/heads/{quote(ref, safe='/')}")
        if response.status_code == 404:
            raise RefNotFound("The Ref is not a branch of the repository.")
        _raise_for_status(response)
        head = response.json()["object"]["sha"]
        created = self._client.post(f"/repos/{repository}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": head})
        if created.status_code == 422 and created.json().get("message") == "Reference already exists":
            raise BranchAlreadyExists("The branch already exists.")
        _raise_for_status(created)

    def commit_files(self, repository: str, branch: str, message: str, files: Mapping[str, str]) -> None:
        git, branch_path = f"/repos/{repository}/git", quote(branch, safe="/")
        head = self._get_json(f"{git}/ref/heads/{branch_path}")["object"]["sha"]
        base_tree = self._get_json(f"{git}/commits/{head}")["tree"]["sha"]
        entries = self._get_json(f"{git}/trees/{base_tree}", params={"recursive": "1"})["tree"]
        modes = {entry["path"]: entry["mode"] for entry in entries}
        for path in files:
            # Absent from a truncated tree, or a symlink, whose target's text `read_file` returned.
            if modes.get(path) not in REGULAR_FILE_MODES:
                raise GitHubError(f"{path} is not a regular file in the tree of the branch")
        tree = [
            {"path": path, "mode": modes[path], "type": "blob", "content": content} for path, content in files.items()
        ]
        new_tree = self._send_json("POST", f"{git}/trees", {"base_tree": base_tree, "tree": tree})["sha"]
        commit = {"message": message, "tree": new_tree, "parents": [head]}
        sha = self._send_json("POST", f"{git}/commits", commit)["sha"]
        self._send_json("PATCH", f"{git}/refs/heads/{branch_path}", {"sha": sha, "force": False})

    def open_pull_request(self, repository: str, branch: str, base: str, title: str, body: str) -> PullRequest:
        opened = self._send_json(
            "POST", f"/repos/{repository}/pulls", {"title": title, "body": body, "head": branch, "base": base}
        )
        return PullRequest(number=opened["number"], url=opened["html_url"])

    def add_label(self, repository: str, pull_request: PullRequest, label: str) -> None:
        # GitHub labels Pull Requests through the Issues API, and creates a label the repository does not have yet.
        self._send_json("POST", f"/repos/{repository}/issues/{pull_request.number}/labels", {"labels": [label]})

    def _get_json(self, url: str, params: dict[str, str] | None = None) -> Any:
        response = self._client.get(url, params=params)
        _raise_for_status(response)
        return response.json()

    def _send_json(self, method: str, url: str, body: dict[str, Any]) -> Any:
        response = self._client.request(method, url, json=body)
        _raise_for_status(response)
        return response.json()


def _raise_for_status(response: httpx.Response) -> None:
    if response.is_success:
        return
    request = response.request
    raise GitHubError(f"GitHub answered {response.status_code} to {request.method} {request.url.path}")
