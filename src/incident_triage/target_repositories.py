"""The Target Repositories: the only repositories an Alert may point the Investigation at."""

from collections.abc import Iterable


class TargetRepositories:
    """Repositories (`owner/name`) explicitly authorized to receive Investigations.

    Names match case-insensitively, as GitHub resolves them.
    """

    def __init__(self, repositories: Iterable[str]) -> None:
        self._names = frozenset(repository.strip().casefold() for repository in repositories if repository.strip())

    def __contains__(self, repository: object) -> bool:
        return isinstance(repository, str) and repository.casefold() in self._names

    def __bool__(self) -> bool:
        return bool(self._names)
