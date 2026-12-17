"""What agrees and what disagrees between found accounts (helix_osint.agreement)."""

import json

from helix_osint import agreement


def acc(platform, countries=(), links=None):
    return {"platform": platform, "found": True, "location_countries": list(countries),
            "bio_links": links or {}}


def test_each_pair_gets_its_signals_and_a_plain_verdict():
    found = [acc("GitHub", ["IN"], {"gitlab": "jane"}), acc("GitLab", ["IN"]),
             acc("Steam", ["RU"]), acc("VK", []), acc("Chess.com", [])]
    names = {"GitHub": "Jane Roe", "GitLab": "Jane Roe", "Steam": "Ivan Petrov"}
    t = agreement.pairs(found, "jane", names)
    by = {(p["a"], p["b"]): p for p in t["pairs"]}
    tied = by[("GitHub", "GitLab")]
    assert tied["verdict"] == agreement.TIED
    assert tied["agrees"] == ["one links to the other", "same name (Jane Roe)", "same country (IN)"]
    diff = by[("GitHub", "Steam")]
    assert diff["verdict"] == agreement.DIFFERENT
    assert diff["disagrees"] == ["different names (Jane Roe; Ivan Petrov)", "different countries (IN; RU)"]
    # Accounts with nothing to compare are not paired: the username alone says nothing.
    assert not any("VK" in k or "Chess.com" in k for k in by)
    # The most telling pairs come first.
    assert t["pairs"][0]["verdict"] == agreement.DIFFERENT
    assert t["per_account"]["GitHub"] == {"tied": ["GitLab"], "different": ["Steam"]}
    json.dumps(t)


def test_agreement_and_disagreement_together_is_mixed():
    found = [acc("A", ["IN"]), acc("B", ["IN"])]
    t = agreement.pairs(found, "jane", {"A": "Jane Roe", "B": "J. Smith"})
    assert t["pairs"][0]["verdict"] == agreement.MIXED
    assert "agree: same country (IN)" in agreement.line(t["pairs"][0])
    assert "differ: different names (Jane Roe; J. Smith)" in agreement.line(t["pairs"][0])


def test_pictures_count_both_ways(monkeypatch):
    found = [acc("A"), acc("B"), acc("C")]
    monkeypatch.setattr(agreement, "_picture_distance", lambda a, b: 40)
    t = agreement.pairs(found, "jane", {}, phash_matches=[{"platform_a": "A", "platform_b": "B"}],
                        hashes={"A": "f0", "B": "f1", "C": "0f"})
    by = {(p["a"], p["b"]): p for p in t["pairs"]}
    assert by[("A", "B")]["agrees"] == ["same picture"]
    # A clearly different picture alone is a weak difference, never "different people".
    assert by[("A", "C")]["verdict"] == agreement.WEAK
    assert by[("A", "C")]["disagrees"] == ["different pictures"]


def test_a_default_picture_shared_by_many_accounts_proves_nothing(monkeypatch):
    found = [acc("A"), acc("B"), acc("C"), acc("D")]
    monkeypatch.setattr(agreement, "_picture_distance", lambda a, b: 40)
    t = agreement.pairs(found, "jane", {}, hashes={"A": "aa", "B": "aa", "C": "aa", "D": "dd"})
    assert t["pairs"] == []


def test_names_from_the_profiles_are_turned_round():
    assert agreement.names_by_platform({"Jane Roe": ["GitHub", "GitLab"], "Ivan": ["Steam"]}) == \
        {"GitHub": "Jane Roe", "GitLab": "Jane Roe", "Steam": "Ivan"}
