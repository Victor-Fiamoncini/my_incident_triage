"""The GitHub REST adapter for `CodeHost`, against recorded HTTP responses (secondary seam)."""

import json
from collections.abc import Callable

import httpx
import pytest

from incident_triage.github import GitHubCodeHost, GitHubError

REPOSITORY = "Victor-Fiamoncini/my_linktree"
TOKEN = "github_pat_example"

type Route = Callable[[httpx.Request], httpx.Response]


def host(routes: dict[str, Route], seen: list[httpx.Request] | None = None) -> GitHubCodeHost:
    def handle(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        key = f"{request.method} {request.url.raw_path.decode()}"
        if key not in routes:
            return httpx.Response(404, json={"message": "Not Found"})
        return routes[key](request)

    return GitHubCodeHost(token=TOKEN, transport=httpx.MockTransport(handle))


def respond(status: int, body: object) -> Route:
    return lambda _request: httpx.Response(status, json=body)


def test_default_branch_comes_from_the_repository() -> None:
    code_host = host({f"GET /repos/{REPOSITORY}": respond(200, {"default_branch": "master"})})

    assert code_host.get_default_branch(REPOSITORY) == "master"


def test_tree_at_a_drill_ref_lists_only_files() -> None:
    seen: list[httpx.Request] = []
    code_host = host(
        {
            f"GET /repos/{REPOSITORY}/commits/drill/nil-profile": respond(
                200, {"sha": "c0ffee", "commit": {"tree": {"sha": "abc123"}}}
            ),
            f"GET /repos/{REPOSITORY}/git/trees/abc123?recursive=1": respond(
                200,
                {
                    "sha": "abc123",
                    "truncated": False,
                    "tree": [
                        {"path": "app", "type": "tree"},
                        {"path": "app/models/profile.rb", "type": "blob", "size": 120},
                        {"path": "vendor/engine", "type": "commit"},
                        {"path": "AGENTS.md", "type": "blob", "size": 40},
                    ],
                },
            ),
        },
        seen,
    )

    assert code_host.get_tree(REPOSITORY, "drill/nil-profile") == ["AGENTS.md", "app/models/profile.rb"]
    assert all(r.headers["Authorization"] == f"Bearer {TOKEN}" for r in seen)
    assert all(r.headers["X-GitHub-Api-Version"] == "2022-11-28" for r in seen)


def test_read_file_returns_the_raw_text_at_the_ref() -> None:
    seen: list[httpx.Request] = []
    code_host = host(
        {
            f"GET /repos/{REPOSITORY}/contents/app/models/profile.rb?ref=drill%2Fnil-profile": (
                lambda _r: httpx.Response(200, text="class Profile\nend\n")
            )
        },
        seen,
    )

    assert code_host.read_file(REPOSITORY, "drill/nil-profile", "app/models/profile.rb") == "class Profile\nend\n"
    assert seen[0].headers["Accept"] == "application/vnd.github.raw+json"


def test_read_file_is_none_when_the_file_is_not_at_the_ref() -> None:
    code_host = host({})

    assert code_host.read_file(REPOSITORY, "master", "app/models/missing.rb") is None


def test_code_search_is_scoped_to_the_repository() -> None:
    seen: list[httpx.Request] = []
    code_host = host(
        {
            "GET /search/code?q=display_name+repo%3AVictor-Fiamoncini%2Fmy_linktree": respond(
                200,
                {
                    "total_count": 2,
                    "items": [
                        {"path": "app/models/profile.rb", "repository": {"full_name": REPOSITORY}},
                        {"path": "app/views/profiles/show.html.erb", "repository": {"full_name": REPOSITORY}},
                    ],
                },
            )
        },
        seen,
    )

    assert code_host.search_code(REPOSITORY, "display_name") == [
        "app/models/profile.rb",
        "app/views/profiles/show.html.erb",
    ]


def test_an_unexpected_error_is_raised_without_leaking_the_token() -> None:
    code_host = host({f"GET /repos/{REPOSITORY}": respond(401, {"message": "Bad credentials"})})

    with pytest.raises(GitHubError, match="401") as raised:
        code_host.get_default_branch(REPOSITORY)
    assert TOKEN not in str(raised.value)


def test_a_missing_ref_is_an_error() -> None:
    code_host = host({})

    with pytest.raises(GitHubError, match="404"):
        code_host.get_tree(REPOSITORY, "drill/deleted")


def test_tree_at_a_commit_sha_ref() -> None:
    code_host = host(
        {
            f"GET /repos/{REPOSITORY}/commits/c0ffee": respond(
                200, {"sha": "c0ffee", "commit": {"tree": {"sha": "t1"}}}
            ),
            f"GET /repos/{REPOSITORY}/git/trees/t1?recursive=1": respond(
                200, {"truncated": False, "tree": [{"path": "Gemfile", "type": "blob"}]}
            ),
        }
    )

    assert code_host.get_tree(REPOSITORY, "c0ffee") == ["Gemfile"]


@pytest.mark.parametrize("status", [403, 429])
def test_a_rate_limited_code_search_finds_nothing_instead_of_failing(status: int) -> None:
    code_host = host(
        {
            "GET /search/code?q=display_name+repo%3AVictor-Fiamoncini%2Fmy_linktree": respond(
                status, {"message": "API rate limit exceeded"}
            )
        }
    )

    assert code_host.search_code(REPOSITORY, "display_name") == []


def test_open_issue_posts_title_and_body_and_returns_the_issue_url() -> None:
    seen: list[httpx.Request] = []
    code_host = host(
        {
            f"POST /repos/{REPOSITORY}/issues": respond(
                201, {"number": 7, "html_url": f"https://github.com/{REPOSITORY}/issues/7"}
            )
        },
        seen,
    )

    url = code_host.open_issue(REPOSITORY, "Incident inc-001: nil profile", "## Root cause\n\nnil")

    assert url == f"https://github.com/{REPOSITORY}/issues/7"
    [request] = seen
    assert json.loads(request.content) == {"title": "Incident inc-001: nil profile", "body": "## Root cause\n\nnil"}
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"


def test_a_refused_issue_raises_without_echoing_the_response_or_the_text() -> None:
    code_host = host(
        {f"POST /repos/{REPOSITORY}/issues": respond(410, {"message": "Issues are disabled for this repo"})}
    )

    with pytest.raises(GitHubError) as raised:
        code_host.open_issue(REPOSITORY, "Incident inc-001", "body text")

    assert str(raised.value) == f"GitHub answered 410 to POST /repos/{REPOSITORY}/issues"
