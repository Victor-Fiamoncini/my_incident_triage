"""The patch builder: validates replacement blocks against the files read and generates the unified diff itself."""

import difflib
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict

from .code_reading import CodeSnippet


class Replacement(BaseModel):
    """One change to a file: `original` must occur exactly once in the file as read, and becomes `new`."""

    model_config = ConfigDict(frozen=True)

    path: str
    original: str
    new: str


class Patch(BaseModel):
    """The generated unified diff, or None with the reason each block that could not be applied was refused."""

    model_config = ConfigDict(frozen=True)

    unified_diff: str | None
    problems: list[str]


class PatchNotApplicable(Exception):
    """A replacement block cannot be applied to the files as they are."""


def patched_files(replacements: Sequence[Replacement], files: Mapping[str, str]) -> dict[str, str]:
    """The new content of every file the blocks change in `files`; raises `PatchNotApplicable` if any is refused."""
    contents: dict[str, str] = {}
    for block in replacements:
        original = files.get(block.path)
        if original is None:
            raise PatchNotApplicable(f"{block.path}: the file does not exist")
        contents[block.path] = _replaced(block, original, contents.get(block.path, original))
    return contents


def build_patch(replacements: Sequence[Replacement], files_read: Mapping[str, CodeSnippet]) -> Patch:
    """Apply every block to the content read during the Investigation; any refused block means no patch."""
    contents: dict[str, str] = {}
    problems: list[str] = []
    for block in replacements:
        snippet = files_read.get(block.path)
        if snippet is None:
            problems.append(f"{block.path}: the file was not read during the Investigation")
            continue
        if snippet.truncated_at is not None:
            problems.append(f"{block.path}: the file was only partially read, so the snippet may not be unique")
            continue
        try:
            contents[block.path] = _replaced(block, snippet.content, contents.get(block.path, snippet.content))
        except PatchNotApplicable as refused:
            problems.append(str(refused))
    if problems:
        return Patch(unified_diff=None, problems=problems)
    diff = "".join(_file_diff(path, files_read[path].content, new) for path, new in contents.items())
    if not diff:
        return Patch(unified_diff=None, problems=["the suggested fix changes nothing"])
    return Patch(unified_diff=diff, problems=[])


def _replaced(block: Replacement, original: str, current: str) -> str:
    """`current` (the `original` file after the blocks before this one) with the block applied."""
    if "\ufffd" in original:
        # The code host replaced bytes it could not decode; writing the text back would corrupt them.
        raise PatchNotApplicable(f"{block.path}: the file is not valid UTF-8")
    if block.original != block.new and block.original in block.new and block.new in original:
        # An insertion leaves its `original` in place, so it would otherwise be made a second time.
        raise PatchNotApplicable(f"{block.path}: the change is already in the file")
    problem = _check_unique(block, original) or _check_unique(block, current)
    if problem:
        raise PatchNotApplicable(f"{block.path}: {problem}")
    return current.replace(block.original, block.new, 1)


def _check_unique(block: Replacement, content: str) -> str | None:
    if not block.original:
        return "the original snippet is empty"
    occurrences = content.count(block.original)
    if occurrences == 0:
        return "the original snippet does not occur in the file"
    if occurrences > 1:
        return f"the original snippet occurs {occurrences} times in the file"
    return None


def _file_diff(path: str, old: str, new: str) -> str:
    lines = difflib.unified_diff(_lines(old), _lines(new), fromfile=f"a/{path}", tofile=f"b/{path}")
    return "".join(line if line.endswith("\n") else f"{line}\n\\ No newline at end of file\n" for line in lines)


def _lines(content: str) -> list[str]:
    """Lines as `diff` and `git apply` see them: split on `\\n` only, unlike `str.splitlines`."""
    lines = [f"{line}\n" for line in content.split("\n")]
    last = lines.pop()[:-1]
    return lines + [last] if last else lines
