"""The `investigate_codebase` node: choose candidate files and read them at the Ref, within budgets."""

import re
from collections.abc import Iterable, Sequence

from pydantic import BaseModel, ConfigDict

from .code_host import CodeHost
from .sanitizer import SanitizedIncident

MAX_FILES_READ = 8
MAX_FILE_BYTES = 16 * 1024
CONTEXT_DOCUMENTS = ("AGENTS.md", "CLAUDE.md", "GLOSSARY.md")
MAX_CONTEXT_DOCUMENT_BYTES = 4 * 1024


class CodeSnippet(BaseModel):
    """What was read of one file of the Target Repository."""

    model_config = ConfigDict(frozen=True)

    path: str
    content: str
    line_range: tuple[int, int]
    truncated_at: int | None = None
    """The byte cap the content was cut at, or None when the whole file was read."""


class CodeReading(BaseModel):
    """What the Investigation chose to read at the Ref, and what it read."""

    model_config = ConfigDict(frozen=True)

    candidate_files: list[str]
    code_snippets: list[CodeSnippet]
    repository_context: list[CodeSnippet]


_CONSTANT = re.compile(r"\b[A-Z][A-Za-z0-9]*(?:::[A-Z][A-Za-z0-9]*)*")
# Ruby quotes the method in NoMethodError/NameError messages: `name' before 3.4, 'name' since.
_QUOTED_METHOD = re.compile(r"[`']([a-z_][A-Za-z0-9_]*[?!=]?)'")


def read_code(incident: SanitizedIncident, code_host: CodeHost, requested_files: Sequence[str] = ()) -> CodeReading:
    """Read the candidate files at the Ref; `requested_files` (paths the Critic asked for) come right after the
    stack trace's files, and only those in the tree at the Ref are read."""
    tree = code_host.get_tree(incident.repository, incident.ref)
    tree_paths = set(tree)
    candidates = _unique(
        [
            *_frame_files(incident, tree_paths),
            *(path for path in requested_files if path in tree_paths),
            *_files_named_after_symbols(incident, tree),
        ]
    )
    if len(candidates) < MAX_FILES_READ and incident.ref == code_host.get_default_branch(incident.repository):
        candidates = _unique([*candidates, *_files_found_by_code_search(incident, code_host, tree_paths)])
    return CodeReading(
        candidate_files=candidates,
        code_snippets=_read(incident, code_host, candidates[:MAX_FILES_READ], MAX_FILE_BYTES),
        repository_context=_read(
            incident, code_host, [doc for doc in CONTEXT_DOCUMENTS if doc in tree], MAX_CONTEXT_DOCUMENT_BYTES
        ),
    )


def _read(incident: SanitizedIncident, code_host: CodeHost, paths: list[str], max_bytes: int) -> list[CodeSnippet]:
    snippets = []
    for path in paths:
        content = code_host.read_file(incident.repository, incident.ref, path)
        if content is not None:
            snippets.append(_snippet(path, content, max_bytes))
    return snippets


def _snippet(path: str, content: str, max_bytes: int) -> CodeSnippet:
    """A snippet of the file from its first line, cut at the last whole line that fits in `max_bytes`."""
    encoded = content.encode("utf-8")
    truncated = len(encoded) > max_bytes
    if truncated:
        head = encoded[:max_bytes].decode("utf-8", errors="ignore")
        content = head[: head.rfind("\n") + 1] or head
    return CodeSnippet(
        path=path,
        content=content,
        line_range=(1, max(1, len(content.splitlines()))),
        truncated_at=max_bytes if truncated else None,
    )


def _frame_files(incident: SanitizedIncident, tree: set[str]) -> list[str]:
    found = (_tree_path_of(frame.filename, tree) for frame in incident.frames if frame.in_app)
    return [path for path in found if path is not None]


def _tree_path_of(filename: str, tree: set[str]) -> str | None:
    """The tree path a frame points at, also when the frame path is absolute or starts with `./`."""
    relative = filename.removeprefix("./")
    if relative in tree:
        return relative
    parts = relative.split("/")
    suffixes = ("/".join(parts[start:]) for start in range(1, len(parts)))
    return next((suffix for suffix in suffixes if suffix in tree), None)


def _files_named_after_symbols(incident: SanitizedIncident, tree: list[str]) -> list[str]:
    """Files whose path follows Rails naming for a constant mentioned in the error."""
    found: list[str] = []
    for constant in _constants(incident):
        path = _underscore(constant)
        found += _files_for(path, tree)
        if path.endswith("_controller"):
            resource = path.removesuffix("_controller")
            found += sorted(p for p in tree if p.startswith(f"app/views/{resource}/"))
            found += _files_for(_singularize(resource), tree)
    return found


def _files_found_by_code_search(incident: SanitizedIncident, code_host: CodeHost, tree: set[str]) -> list[str]:
    """One code search for the method in the error, else its first constant. Default branch only."""
    terms = _QUOTED_METHOD.findall(incident.error_message) or _constants(incident)
    if not terms:
        return []
    return [path for path in code_host.search_code(incident.repository, terms[0]) if path in tree]


def _constants(incident: SanitizedIncident) -> list[str]:
    texts = [incident.error_message]
    texts += [str(incident.metadata[key]) for key in ("controller", "job_class") if key in incident.metadata]
    texts.append(incident.error_type)
    return _unique(constant for text in texts for constant in _CONSTANT.findall(text))


def _files_for(path: str, tree: list[str]) -> list[str]:
    """Files whose path, without extensions, is `path` or ends with `/path`."""
    return sorted(p for p in tree if _without_extensions(p) == path or _without_extensions(p).endswith(f"/{path}"))


def _without_extensions(path: str) -> str:
    directory, _, name = path.rpartition("/")
    stem = name.split(".", 1)[0]
    return f"{directory}/{stem}" if directory else stem


def _underscore(constant: str) -> str:
    """Rails' `underscore`: `Billing::ChargeRunner` -> `billing/charge_runner`."""
    path = constant.replace("::", "/")
    path = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", path)
    path = re.sub(r"([a-z\d])([A-Z])", r"\1_\2", path)
    return path.lower()


def _singularize(path: str) -> str:
    directory, _, name = path.rpartition("/")
    if name.endswith("ies"):
        name = name[:-3] + "y"
    elif name.endswith("s") and not name.endswith("ss"):
        name = name[:-1]
    return f"{directory}/{name}" if directory else name


def _unique(paths: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(paths))


def code_reading_sections(code_reading: CodeReading) -> list[str]:
    """The repository context documents and the files read, as prompt sections."""
    documents = [_file_section("Repository context document", doc) for doc in code_reading.repository_context]
    return documents + [_file_section("File", snippet) for snippet in code_reading.code_snippets]


def _file_section(kind: str, snippet: CodeSnippet) -> str:
    cut = "" if snippet.truncated_at is None else f" (truncated to {snippet.truncated_at} bytes)"
    content = snippet.content if snippet.content.endswith("\n") else f"{snippet.content}\n"
    return f"{kind} {snippet.path}{cut}:\n<<<\n{content}>>>"
