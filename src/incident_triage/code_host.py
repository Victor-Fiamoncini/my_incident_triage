"""The `CodeHost` port: what the Investigation may read from the Target Repository's host, and what an Action may
write there after an approved Decision. No merge operation exists on the port."""

from typing import Protocol


class CodeHost(Protocol):
    def get_default_branch(self, repository: str) -> str:
        """The name of the repository's default branch."""
        ...

    def get_tree(self, repository: str, ref: str) -> list[str]:
        """Paths of every file in the repository at `ref`."""
        ...

    def read_file(self, repository: str, ref: str, path: str) -> str | None:
        """The text of `path` at `ref`, or None when it does not exist there."""
        ...

    def search_code(self, repository: str, query: str) -> list[str]:
        """Paths of files matching `query`. Searches the default branch only."""
        ...

    def open_issue(self, repository: str, title: str, body: str) -> str:
        """Open an Issue and return its URL. `title` and `body` must already be sanitized."""
        ...
