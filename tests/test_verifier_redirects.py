"""Verifier rules that used to drop real accounts (found by the real-account benchmark)."""

from helix_osint.verifier import _is_bad_redirect, _is_homepage_redirect, _score_result


def test_a_profile_moved_to_a_subdomain_named_after_the_user_is_kept():
    assert not _is_bad_redirect("https://www.gumroad.com/jane", "https://jane.gumroad.com/", "jane")
    assert not _is_homepage_redirect("https://www.gumroad.com/jane", "https://jane.gumroad.com/", "jane")
    # Another name's subdomain, or another site's, is still a bad move.
    assert _is_homepage_redirect("https://www.gumroad.com/jane", "https://www.gumroad.com/", "jane")
    assert _is_bad_redirect("https://www.gumroad.com/jane", "https://jane.example.com/", "jane")


def test_the_same_profile_on_the_sites_new_address_is_kept():
    assert not _is_bad_redirect("https://ifttt.com/p/jane", "https://ifttt.ai/p/jane", "jane")
    assert not _is_homepage_redirect("https://ifttt.com/p/jane", "https://ifttt.ai/p/jane", "jane")
    # A different path, or a different site, is not the same profile.
    assert _is_bad_redirect("https://ifttt.com/p/jane", "https://ifttt.ai/", "jane")
    assert _is_bad_redirect("https://ifttt.com/p/jane", "https://other.ai/p/jane", "jane")


def _hit(**kw):
    base = {"platform": "Kaggle", "url": "https://www.kaggle.com/jane", "final_url": "https://www.kaggle.com/jane",
            "found": True, "confidence": "medium", "source": "wmn", "og_title": "", "_page_text": "jane"}
    return {**base, **kw}


def test_a_login_wall_host_is_trusted_only_after_the_control_probe():
    fp, why, _ = _score_result(_hit(), "jane")
    assert fp and "login-gate" in why                      # unchecked: dropped as before
    fp, why, _ = _score_result(_hit(control_confirmed=True), "jane")
    assert not fp


def test_not_found_wording_on_a_confirmed_profile_that_names_the_user_is_ignored():
    page = "<html>jane's profile <script>var msg='User not found';</script></html>"
    hit = _hit(platform="Clubhouse", url="https://www.clubhouse.com/@jane",
               final_url="https://www.clubhouse.com/@jane", _page_text=page)
    assert _score_result(hit, "jane")[0]                    # unchecked: dropped
    assert not _score_result({**hit, "control_confirmed": True}, "jane")[0]
    # A confirmed page that does not name the user still goes.
    other = {**hit, "control_confirmed": True, "_page_text": "<html>User not found</html>"}
    assert _score_result(other, "jane")[0]
