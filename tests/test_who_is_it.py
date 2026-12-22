"""Helix 7: profiles, people, username rarity and the public side of an email."""

import hashlib
import json

import pytest

from helix_osint import confidence, email_intel, people, profile, rarity

SITE = """<html><head><title>{name} | Example Forum</title>
<meta property="og:title" content="{name} | Example Forum">
<meta property="og:description" content="See {user}'s posts on Example Forum, the friendly place to talk.">
<meta property="og:image" content="{pic}"></head><body>{body}</body></html>"""


def read(user, name, pic="https://ex.example/logo.png", body="", other=None):
    raw = profile.read_page(SITE.format(user=user, name=name, pic=pic, body=body), user, f"https://ex.example/{user}")
    sample = profile.read_page(SITE.format(user="blue", name="blue", pic="https://ex.example/logo.png", body=other or ""),
                               "blue")
    return profile.own_values(raw, user, "Example Forum", f"https://ex.example/{user}", sample, "blue")


# The profile reader

def test_what_the_site_says_is_not_what_the_person_says():
    p = read("jane", "Jane Roe")
    assert p["name"] == "Jane Roe"
    assert "bio" not in p and "avatar" not in p          # the site's sentence and its logo
    assert read("jane", "jane").keys() == {"compared"}   # a page that only repeats the username


def test_a_github_like_page_is_read():
    body = ('<span class="p-name vcard-fullname d-block" itemprop="name">\n  Jane Roe </span>'
            '<div class="p-note user-profile-bio"><div>I grow tomatoes in winter</div></div>'
            '<li itemprop="homeLocation"><span class="p-label">Bengaluru</span></li>'
            '<a rel="nofollow me" href="https://janeroe.dev">x</a><a rel="nofollow me" href="https://ex.example/help">h</a>')
    p = read("jroe", "jroe", body=body)
    assert (p["name"], p["bio"], p["place"]) == ("Jane Roe", "I grow tomatoes in winter", "Bengaluru")
    assert p["links"] == ["https://janeroe.dev"]


def test_json_is_read_only_from_the_object_that_names_the_user():
    data = {"viewer": {"username": "someone", "name": "Not Jane"}, "badges": [{"name": "First Post"}],
            "user": {"username": "Jane", "name": "Jane Roe", "bio": "<p>Tea &amp; maps</p>", "created_at": "2014-03-02T10:00:00Z",
                     "website": "janeroe.dev", "location": "Pune", "avatar_url": "https://cdn.example/u/7.jpg"}}
    p = profile.own_values(profile.read_page(json.dumps(data), "jane"), "jane")
    assert p["name"] == "Jane Roe" and p["bio"].startswith("Tea & maps"[:3]) and p["made"] == "2014-03-02"
    assert p["place"] == "Pune" and p["avatar"].endswith("7.jpg") and p["links"] == ["https://janeroe.dev"]


def test_an_owners_picture_code_is_told_from_other_peoples():
    code, other = "a" * 32, "b" * 32
    img = '<img src="https://www.gravatar.com/avatar/{}?s=80">'
    assert read("jane", "jane", body=img.format(code))["code"] == code
    assert "code" not in read("jane", "jane", body=img.format(code) + img.format(other))    # several people
    assert "code" not in read("jane", "jane", body=img.format(code), other=img.format(code))  # the site's own
    assert "code" not in read("jane", "jane", body=img.format("d41d8cd98f00b204e9800998ecf8427e"))  # nobody's


@pytest.mark.parametrize("value", ["jane", "@jane", "Example Forum", "User profile", "Just another blog", "1234567",
                                   "Track your stats & more", "https://x.example", ""])
def test_things_that_are_not_names(value):
    assert profile.clean_name(value, "jane", "Example Forum") == ""


def test_a_broken_or_hostile_page_never_stops_a_scan():
    for page in ('<a rel="me" href="https://[bad">x</a><meta property="og:image" content="https://[bad/x.png">',
                 "", "<", "{", "[" * 5000, "<title>" + "x" * 100000, '{"username": "jane", "name": {"a": [[[]]]}}',
                 '<script type="application/ld+json">{bad</script>', "\x00\x1b[2J<html>"):
        p = profile.own_values(profile.read_page(page, "jane", "https://[bad"), "jane", "S", "https://[bad")
        assert set(p) <= {"compared"}


# People

def acc(site, url="", /, **says):
    return {"platform": site, "url": url or f"https://{site.lower()}.example/jane", "found": True, "confidence": "high",
            "profile": {**says, "compared": True} if says else {"compared": True}}


def test_accounts_are_grouped_by_evidence_and_strangers_are_left_alone():
    found = [acc("A", code="c" * 32), acc("B", code="c" * 32), acc("C", name="Jane Roe", links=["https://a.example/jane"]),
             acc("D"), acc("E", name="Pat Smith")]
    g = people.group(found, "jane")
    first = g["people"][0]
    assert {a["platform"] for a in first["accounts"]} == {"A", "B", "C"}
    assert first["name"] == "Jane Roe" and first["sure"] == people.PROBABLY
    assert g["people"][1]["name"] == "Pat Smith" and g["people"][1]["sure"] == "on its own"
    assert g["unknown"] == ["D"]


def test_a_common_username_never_ties_by_itself_nor_with_a_name():
    assert people.group([acc("A"), acc("B")], "xq7_pandaking")["people"] == []      # rare, but nothing else
    same = [acc("A", name="John Smith"), acc("B", name="John Smith")]
    assert all(len(p["accounts"]) == 1 for p in people.group(same, "john")["people"])
    assert len(people.group(same, "xq7_pandaking")["people"][0]["accounts"]) == 2


def test_two_people_are_kept_apart_even_through_a_third_account():
    site = ["https://club.example/"]
    found = [acc("A", name="Jane Roe", links=site), acc("B", links=site), acc("C", name="Pat Smith", links=site)]
    for p in people.group(found, "xq7_pandaking")["people"]:
        assert not {"A", "C"} <= {a["platform"] for a in p["accounts"]}


def test_links_to_a_shared_host_are_not_a_personal_site():
    found = [acc("A", links=["https://github.com/torvalds"]), acc("B", links=["https://github.com/torvalds"])]
    assert people.group(found, "xq7_pandaking")["people"] == []


def test_one_site_listed_twice_is_one_account_and_proves_nothing():
    found = [acc("FL.ru", "https://www.fl.ru/users/jane/portfolio/", name="Jane Roe"),
             acc("fl", "https://fl.ru/users/jane", name="Jane Roe")]
    g = people.group(found, "xq7_pandaking")
    assert g["same_page"] == {"fl": "FL.ru"} and [len(p["accounts"]) for p in g["people"]] == [1]


def test_being_linked_to_is_weaker_than_linking():
    found = [acc("A", links=["https://b.example/jane"]), acc("B")]
    g = people.group(found, "jane")
    confidence.score_identity(found, "jane", people=g)
    by = {r["platform"]: r for r in found}
    assert by["A"]["identity_confidence"] == "HIGH" and by["B"]["identity_confidence"] == "MEDIUM"
    assert by["B"]["evidence"][-1] == "linked from A"


# Username rarity

def test_rarity_orders_names_the_way_people_would():
    common, rare = ("john", "alex", "sarah", "blue"), ("kennethsweezy", "xq7_pandaking", "moenessadeq")
    assert max(map(rarity.bits, common)) < min(map(rarity.bits, rare))
    assert {rarity.level(u) for u in common} == {rarity.COMMON} and {rarity.level(u) for u in rare} == {rarity.RARE}
    assert rarity.level("johndoe") == rarity.COMMON


def test_the_letter_model_holds_no_usernames():
    model = json.loads(rarity.MODEL.read_text(encoding="utf-8"))
    assert max(map(len, model["letters"])) == 3 and min(model["letters"].values()) > 1


# Email

def test_the_picture_code_of_an_address_ties_a_page_without_a_request():
    mail = "Jane.Roe+news@gmail.com"
    md5 = hashlib.md5(b"janeroe@gmail.com").hexdigest()
    found = [acc("A", code=md5), acc("B", code="e" * 32), acc("C", email="jane.roe+news@gmail.com")]
    assert email_intel.tie_pages(found, mail) == 2
    assert "email_tied" not in found[1]
    g = people.group(found, "jane")
    assert {a["platform"] for a in g["people"][0]["accounts"]} == {"A", "C"}


def test_what_an_address_says_and_suggests():
    names = [u["username"] for u in email_intel.usernames("jane.roe@example.com")]
    assert names[:2] == ["jane.roe", "janeroe"]
    assert email_intel.usernames("info@example.com") == [] and email_intel.usernames("123@example.com") == []
    assert email_intel.is_throwaway("mailinator.com") and email_intel.is_throwaway("x.mailinator.com")
    assert not email_intel.is_throwaway("gmail.com")


@pytest.mark.asyncio
async def test_directories_say_who_could_have_written_each_answer(monkeypatch):
    commit = {"commit": {"author": {"email": "jane@example.com", "name": "Jane Roe"}}, "author": {"login": "jroe", "type": "User"}}
    answers = {
        "api.gravatar.com": json.dumps({"display_name": "Jane", "profile_url": "https://gravatar.com/jane",
                                        "verified_accounts": [{"url": "https://github.com/jroe"}]}),
        "search/commits": json.dumps({"items": [commit]}),
        "search/users": json.dumps({"items": [{"login": "faker", "type": "Organization"}]}),
        "users/jroe": json.dumps({"name": "Jane Roe", "blog": "janeroe.dev", "created_at": "2015-01-01T00:00:00Z"}),
        "keyserver.ubuntu.com": "info:1:1\npub:AB:1:2048:1::\nuid:Jane%20Roe%20%3Cjane@example.com%3E:1::\n"
                                "uid:Jane%20%3Cjr@work.example%3E:1::\n",
    }

    async def fake(session, url, *a, **k):
        if "orcid" in url:
            raise email_intel._Stop("rate limited")
        return next((v for key, v in answers.items() if key in url), None)

    async def no_picture(session, url):
        return False
    monkeypatch.setattr(email_intel, "_get", fake)
    monkeypatch.setattr(email_intel, "_picture", no_picture)
    rows = {r["directory"]: r for r in await email_intel.directories("jane@example.com")}
    assert rows["GitHub accounts"]["written_by"] == "owner"
    assert [f["says"]["username"] for f in rows["GitHub accounts"]["found"]] == ["jroe"]     # never the organisation
    assert rows["OpenPGP keys (open)"]["written_by"] == "anyone"
    assert rows["OpenPGP keys (open)"]["found"][0]["says"]["emails"] == ["jr@work.example"]
    assert rows["ORCID"]["status"] == "not checked: rate limited" and rows["Launchpad"]["status"] == "none"
    assert email_intel.owner_usernames(list(rows.values())) == ["jroe"]
    accounts = email_intel.as_accounts(list(rows.values()))
    assert {a["platform"] for a in accounts} == {"Gravatar", "GitHub"}       # what anyone can write ties nothing


def test_an_account_named_by_both_scan_and_directory_is_listed_once():
    scan = [acc("GitHub", "https://github.com/jroe")]
    mine = {"platform": "GitHub", "url": "https://github.com/JRoe", "source": "directory", "email_tied": "x", "profile": {}}
    other = {**mine, "url": "https://github.com/other", "username_there": "other"}
    out = people.with_address(scan, [mine, other], "jroe")
    assert [r["platform"] for r in out] == ["GitHub", "GitHub (other)"] and scan[0]["email_tied"] == "x"


def test_two_sites_under_co_uk_are_two_sites():
    found = [acc("Shop", "https://shop.co.uk/jane", code="c" * 32), acc("Club", "https://club.co.uk/jane", code="c" * 32)]
    assert len(people.group(found, "jane")["people"][0]["accounts"]) == 2
