"""The `CodeHost` port: what the Investigation may read from the Target Repository's host, and what an Action may
write there after an approved Decision. No merge operation exists on the port."""

from collections.abc import Mapping
from typing import Protocol

from pydantic import BaseModel, ConfigDict


class RefNotFound(Exception):
    """The Ref is not a branch of the repository (any more)."""


class BranchAlreadyExists(Exception):
    """The branch to create already exists; it is never written to."""


class PullRequest(BaseModel):
    """A Pull Request opened on the code host."""

    model_config = ConfigDict(frozen=True)

    number: int
    url: str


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

    def create_branch(self, repository: str, branch: str, ref: str) -> None:
        """Create `branch` from `ref`. Raises `RefNotFound` or `BranchAlreadyExists`."""
        ...

    def commit_files(self, repository: str, branch: str, message: str, files: Mapping[str, str]) -> None:
        """Commit the full new text of each existing file (by path) to `branch`, as one commit. `message` must already
        be sanitized."""
        ...

    def open_pull_request(self, repository: str, branch: str, base: str, title: str, body: str) -> PullRequest:
        """Open a Pull Request from `branch` to `base`. `title` and `body` must already be sanitized."""
        ...

    def add_label(self, repository: str, pull_request: PullRequest, label: str) -> None:
        """Add `label` to the Pull Request."""
        ...
