"""Each parser must extract the credentials / cookies / system info that
we planted in its synthetic fixture."""
from __future__ import annotations

import pytest

from stealerlogs import SUPPORTED_FAMILIES, parse


EXPECTATIONS = {
    "redline": {
        "ip": "198.51.100.77",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "example-synthetic.test",
        "username_needle": "synth-user1@example.test",
        "password_needle": "NotARealPassword123!",
    },
    "vidar": {
        "ip": "203.0.113.45",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "vidar-target.test",
        "username_needle": "bob@synth.test",
        "password_needle": "FakeVidarPass99!",
    },
    "lummac2": {
        "ip": "192.0.2.15",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "lumma-synth.test",
        "username_needle": "dave@synth.test",
        "password_needle": "LummaFake123",
    },
    "stealc": {
        "ip": "198.51.100.200",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "stealc-target.test",
        "username_needle": "eve@synth.test",
        "password_needle": "StealcFakePW",
    },
    "raccoon": {
        "ip": "203.0.113.99",
        "country": "Testland",
        "cred_count_min": 3,
        "cookie_domain": "raccoon-target.test",
        "username_needle": "frank@synth.test",
        "password_needle": "RaccoonFake1",
    },
    "acrstealer": {
        "ip": "192.0.2.222",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "acr-target.test",
        "username_needle": "heidi@synth.test",
        "password_needle": "ACRFakePass1",
    },
    "rhadamanthys": {
        "ip": "198.51.100.3",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "rhad-target.test",
        "username_needle": "ivy@synth.test",
        "password_needle": "RhadFakePW1",
    },
    "metastealer": {
        "ip": "203.0.113.55",
        "country": "Testland",
        "cred_count_min": 2,
        "cookie_domain": "meta-target.test",
        "username_needle": "judy@synth.test",
        "password_needle": "MetaFakePW1",
    },
}


@pytest.mark.parametrize("family", SUPPORTED_FAMILIES)
def test_parser_extracts_planted_data(fixtures_dir, family):
    expected = EXPECTATIONS[family]
    entry = parse(fixtures_dir / family)

    assert entry.family == family
    assert entry.log_id and len(entry.log_id) == 16
    assert entry.ip == expected["ip"], f"{family}: bad IP {entry.ip}"
    assert entry.country == expected["country"], f"{family}: bad country"
    assert entry.captured_at is not None, f"{family}: missing captured_at"

    usernames = [c.username for c in entry.credentials]
    passwords = [c.password for c in entry.credentials]
    assert len(entry.credentials) >= expected["cred_count_min"], (
        f"{family}: expected >= {expected['cred_count_min']} creds, "
        f"got {len(entry.credentials)}"
    )
    assert expected["username_needle"] in usernames, (
        f"{family}: missing planted username {expected['username_needle']!r}; "
        f"got {usernames}"
    )
    assert expected["password_needle"] in passwords, (
        f"{family}: missing planted password; got {passwords}"
    )

    cookie_domains = [c.domain for c in entry.cookies]
    assert expected["cookie_domain"] in cookie_domains, (
        f"{family}: missing planted cookie domain; got {cookie_domains}"
    )


def test_parse_force_family_matches_autodetect(fixtures_dir):
    """Forcing the correct family must yield the same structural result."""
    forced = parse(fixtures_dir / "redline", family="redline")
    auto = parse(fixtures_dir / "redline")
    assert forced.log_id == auto.log_id
    assert len(forced.credentials) == len(auto.credentials)


def test_parse_raises_for_missing_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        parse(tmp_path / "nope")


def test_parse_raises_for_unknown_layout(tmp_path):
    (tmp_path / "random.txt").write_text("hello")
    with pytest.raises(ValueError):
        parse(tmp_path)


def test_parser_swallows_bad_file(tmp_path):
    """Malformed bytes in a recognized filename must not crash the parser."""
    (tmp_path / "System.txt").write_text("Build ID: bad\nIP: 1.2.3.4\n")
    # Create a passwords.txt with random binary that will *not* match our
    # block/colon heuristics.
    (tmp_path / "Browsers").mkdir()
    (tmp_path / "Browsers" / "Chrome").mkdir()
    bad = tmp_path / "Browsers" / "Chrome" / "Passwords.txt"
    bad.write_bytes(b"\x00\x01\x02\x03not parseable\xff\xfe")
    entry = parse(tmp_path, family="redline")
    assert entry.ip == "1.2.3.4"
    # Empty creds is fine — what matters is that it did not raise.
    assert isinstance(entry.credentials, list)
