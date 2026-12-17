"""The monthly public benchmark and the recall counter (bench/)."""

import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_monthly_benchmark_runs_only_in_the_public_repository_and_keeps_its_history():
    path = os.path.join(ROOT, ".github", "workflows", "benchmark.yml")
    if not os.path.exists(path):
        pytest.skip("workflow files are not part of the installed package")
    wf = open(path, encoding="utf-8").read()
    yaml = pytest.importorskip("yaml")
    parsed = yaml.safe_load(wf)
    assert parsed["jobs"]["benchmark"]["if"] == "github.repository == 'thalha-a9/helix'"
    assert 'cron: "41 4 3 * *"' in wf and "workflow_dispatch" in wf
    assert "bash bench/fp_run.sh" in wf and "python -m bench.fp_compare" in wf
    assert "python -m bench.recall_run" in wf
    # Names are made up fresh each month, and the branch keeps every month.
    assert "secrets.choice" in wf
    assert "git push -q -f" not in wf and " benchmark\n" in wf


def test_the_recall_table_counts_only_finds_that_survive_a_made_up_name():
    from bench.recall_run import summary
    none = {"helix": False, "sherlock": False, "maigret": False}
    rows = [
        {"found": {"helix": True, "sherlock": True, "maigret": False}, "made_up_found": none,
         "helix_switched_off": False},
        {"found": {"helix": False, "sherlock": True, "maigret": True}, "made_up_found": none,
         "helix_switched_off": True},
        # Sherlock "finds" any name here: its find is not counted, and nobody else found it.
        {"found": {"helix": False, "sherlock": True, "maigret": False},
         "made_up_found": {**none, "sherlock": True}, "helix_switched_off": False},
        {"found": {"helix": False, "sherlock": False, "maigret": False}, "made_up_found": none,
         "helix_switched_off": False},
    ]
    text = summary({"sites": rows, "seconds": {}})
    assert "Test account really found by at least one tool: 2" in text
    assert "| Helix | 1 of 2 | 50% | 0 |" in text
    assert "| Sherlock | 2 of 2 | 100% | 1 |" in text
    assert "| Maigret | 1 of 2 | 50% | 0 |" in text
    assert "reported by at least one tool on 3 sites; Helix 1, Sherlock 3, Maigret 1." in text
    assert "1 were on sites its daily check had switched off" in text


def test_a_made_up_name_has_the_length_of_the_test_account():
    from bench.recall_run import made_up
    assert len(made_up("alexander")) == 9 and len(made_up("bob")) == 6
    assert made_up("alexander") != made_up("alexander")


def test_sites_are_matched_across_databases_by_profile_address():
    from bench.recall_run import common
    sher = {"GitHub": {"url": "https://www.github.com/{username}", "claimed": "blue"},
            "Only": {"url": "https://only.example/{username}", "claimed": "x"}}
    mai = {"github": {"url": "https://github.com/{username}"}}
    hel = {"GitHub": {"url": "https://github.com/{username}/"}}
    rows = common(sher, mai, hel)
    assert rows == [{"key": "github.com/{username}", "claimed": "blue", "sherlock": "GitHub",
                     "maigret": "github", "helix": "GitHub"}]
