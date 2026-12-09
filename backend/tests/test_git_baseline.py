"""``git:<ref>`` baselines: merge-base analysis in a temporary worktree, caching and fallbacks."""

from __future__ import annotations

from pathlib import Path

import pytest

from esqa import service
from esqa.service import AnalysisRequest, analyze, resolve_git_ref

from conftest import FAST_ANALYZERS, git


def _rules(findings, state: str | None = None) -> list[str]:
    return sorted(f.rule_id for f in findings if state is None or f.baseline_state == state)


def _api(findings, state: str | None = None) -> list[str]:
    return [r for r in _rules(findings, state) if r.startswith("esqa:api.")]


def _feature_branch(root: Path) -> None:
    """Shift every line (header comment) and add one new defect on a feature branch."""
    git(root, "checkout", "-q", "-b", "feature")
    main = root / "src/main.c"
    text = main.read_text()
    text = "/* feature: longer names */\n\n" + text.replace(
        "    strcpy(buf, in);\n", "    strcpy(buf, in);\n    strcat(buf, in);\n")
    main.write_text(text)
    git(root, "commit", "-q", "-am", "feature")


def test_merge_base_baseline_reports_only_new_defects(git_project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _feature_branch(git_project)
    git(git_project, "checkout", "-q", "main")
    (git_project / "src/util.c").write_text((git_project / "src/util.c").read_text() + "\n/* main moved on */\n")
    git(git_project, "commit", "-q", "-am", "main moves on")
    git(git_project, "checkout", "-q", "feature")

    worktree_adds: list[tuple] = []
    real_git = service._git

    def spy(root, *args, **kw):
        if args[:2] == ("worktree", "add"):
            worktree_adds.append(args)
        return real_git(root, *args, **kw)

    monkeypatch.setattr(service, "_git", spy)
    req = AnalysisRequest(root=git_project, baseline="git:main", only=FAST_ANALYZERS, run_build=False)
    events: list[tuple[str, float]] = []
    run, gate = analyze(req, progress=lambda s, p, m: events.append((s, p)))

    assert run.status == "completed"
    assert run.baseline_run_id is not None
    assert _rules(run.findings, "new") == ["esqa:api.strcat"]
    assert _api(run.findings, "existing") == ["esqa:api.gets", "esqa:api.strcpy"]
    assert run.fixed_findings == []
    assert gate.mode == "new" and not gate.passed  # strcat is a new high finding
    assert len(worktree_adds) == 1
    # the baseline is the merge base, not the tip of main
    assert worktree_adds[0][-1] == git(git_project, "merge-base", "HEAD", "main")
    # progress: baseline phase first, overall progress never goes backwards
    assert events[0][0] == "baseline"
    assert all(b[1] >= a[1] - 1e-9 for a, b in zip(events, events[1:]))
    # temporary worktree removed
    assert len(git(git_project, "worktree", "list").splitlines()) == 1

    # second run: baseline comes from the cache, no new worktree
    cached = list((git_project / ".esqa" / "baselines").glob("*.json"))
    assert len(cached) == 1
    run2, _ = analyze(req)
    assert len(worktree_adds) == 1
    assert _rules(run2.findings, "new") == ["esqa:api.strcat"]


def test_fixed_findings_against_previous_commit(git_project: Path) -> None:
    main = git_project / "src/main.c"
    main.write_text(main.read_text().replace("    gets(line);\n", "    (void)fgets(line, sizeof line, stdin);\n"))
    git(git_project, "commit", "-q", "-am", "fix gets")
    run, gate = analyze(AnalysisRequest(root=git_project, baseline="git:HEAD~1", only=FAST_ANALYZERS, run_build=False))
    assert _rules(run.fixed_findings) == ["esqa:api.gets"]
    assert _rules(run.findings, "new") == []
    assert gate.passed  # the remaining strcpy is not new


def test_unknown_ref_falls_back_to_stored_history(git_project: Path) -> None:
    msgs: list[str] = []
    run, gate = analyze(AnalysisRequest(root=git_project, baseline="git:does-not-exist", only=FAST_ANALYZERS,
                                        run_build=False), progress=lambda s, p, m: msgs.append(m))
    assert run.status == "completed"
    assert run.baseline_run_id is None  # no store -> no baseline at all
    assert all(f.baseline_state is None for f in run.findings)
    assert gate.mode == "total"
    assert any(m.startswith("uyarı") and "does-not-exist" in m for m in msgs)


def test_resolve_git_ref_errors(tmp_path: Path, git_project: Path) -> None:
    with pytest.raises(ValueError, match="git deposu değil"):
        resolve_git_ref(tmp_path, "main")
    with pytest.raises(ValueError, match="bulunamadı"):
        resolve_git_ref(git_project, "nope")
    head = git(git_project, "rev-parse", "HEAD")
    assert resolve_git_ref(git_project, "main") == head


def test_untracked_directory_inside_another_repository_is_not_a_repository(git_project: Path) -> None:
    """A checkout under an ignored folder of another repository (./projects of a docker-compose setup) must not
    get that repository's commit, branch and merge base."""
    from esqa.core.git import git_info, is_project_repo

    (git_project / ".gitignore").write_text("projects/\n")
    git(git_project, "add", ".gitignore")
    git(git_project, "commit", "-q", "-m", "ignore projects")
    inner = git_project / "projects" / "fw"
    (inner / "src").mkdir(parents=True)
    (inner / "src" / "a.c").write_text("int a(void) { return 0; }\n")

    assert not is_project_repo(inner)
    info = git_info(inner)
    assert not info.is_repo and info.commit is None and info.branch is None
    with pytest.raises(ValueError, match="git deposu değil"):
        resolve_git_ref(inner, "main")

    # a tracked sub-directory (monorepo) and the repository itself still are
    tracked = git_project / "src"
    assert is_project_repo(tracked) and git_info(tracked).commit == git(git_project, "rev-parse", "HEAD")
    assert is_project_repo(git_project)


def test_new_repository_without_commits_is_a_repository(tmp_path: Path) -> None:
    from esqa.core.git import is_project_repo

    root = tmp_path / "fresh"
    root.mkdir()
    git(root, "init", "-q")
    assert is_project_repo(root)
