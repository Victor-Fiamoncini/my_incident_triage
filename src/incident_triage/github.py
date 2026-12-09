"""GitHub REST adapter for the `CodeHost` port, authenticated with a fine-grained PAT."""

from typing import Any
from urllib.parse import quote

import httpx

API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
RATE_LIMITED = frozenset({403, 429})


class GitHubError(Exception):
    """GitHub answered a request with an unexpected status."""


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
        response = self._client.post(f"/repos/{repository}/issues", json={"title": title, "body": body})
        _raise_for_status(response)
        return str(response.json()["html_url"])

    def _get_json(self, url: str, params: dict[str, str] | None = None) -> Any:
        response = self._client.get(url, params=params)
        _raise_for_status(response)
        return response.json()


def _raise_for_status(response: httpx.Response) -> None:
    if response.is_success:
        return
    request = response.request
    raise GitHubError(f"GitHub answered {response.status_code} to {request.method} {request.url.path}")
