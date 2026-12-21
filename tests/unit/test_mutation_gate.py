import json

import pytest

from tools.check_mutations import check


@pytest.mark.parametrize(
    ("counts", "passed"),
    [
        ([1] * 19 + [0], True),
        ([1] * 18 + [0, 0], False),
        ([1, 1, 0], False),
        ([], False),
        ([1, 3], False),
        ([1, None], False),
    ],
)
def test_single_target_cannot_hide_behind_total(tmp_path, counts, passed):
    write_results(tmp_path, counts)
    if passed:
        check(tmp_path)
    else:
        with pytest.raises(SystemExit):
            check(tmp_path)


@pytest.mark.parametrize(
    "field", ["total", "killed", "survived", "check_was_interrupted_by_user"]
)
def test_reject_inconsistent_export(tmp_path, field):
    write_results(tmp_path, [1, 1, 1], field)
    with pytest.raises(SystemExit, match="Inconsistent or interrupted"):
        check(tmp_path)


def write_results(tmp_path, counts, change=None):
    folder = tmp_path / "yubiui/core"
    folder.mkdir(parents=True)
    for name, codes in (("trusted_signers", [1] * 76), ("touch", counts)):
        (folder / f"{name}.py.meta").write_text(
            json.dumps({"exit_code_by_key": dict(enumerate(codes))})
        )
    stats = {
        "total": 76 + len(counts),
        "killed": 76 + counts.count(1),
        "survived": counts.count(0),
        "check_was_interrupted_by_user": 0,
    }
    if change:
        stats[change] += 1
    (tmp_path / "mutmut-cicd-stats.json").write_text(json.dumps(stats))
