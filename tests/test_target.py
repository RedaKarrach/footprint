from footprint.target import (
    Target,
    email_candidates,
    fold,
    mentions,
    parse_name,
    username_candidates,
)


def test_parse_simple_name():
    n = parse_name("Nora Fielding")
    assert (n.first, n.last, n.middles) == ("Nora", "Fielding", ())
    assert n.full == "Nora Fielding"


def test_parse_particles_stay_with_surname():
    n = parse_name("Ahmed el Amrani")
    assert n.first == "Ahmed"
    assert n.last == "el Amrani"
    n = parse_name("Maria de la Cruz")
    assert n.last == "de la Cruz"
    assert n.key_tokens == ("maria", "cruz")


def test_parse_middle_names():
    n = parse_name("Mohamed Reda Karrach")
    assert n.first == "Mohamed"
    assert n.middles == ("Reda",)
    assert n.last == "Karrach"


def test_single_name():
    n = parse_name("Madonna")
    assert n.last == ""
    assert username_candidates(n) == ["madonna"]


def test_fold_strips_accents():
    assert fold("Zoë Müller-Lévy") == "zoe muller-levy"


def test_mentions_requires_first_and_last():
    n = parse_name("Nora Fielding")
    assert mentions(n, "Profile of NORA FIELDING, designer")
    assert mentions(n, "fielding, nora")
    assert not mentions(n, "Nora Smith and Bob Fielding")  # both tokens present: this is the accepted limit
    assert not mentions(n, "Nora only")
    assert not mentions(n, "nora_fieldings")  # 'fieldings' is a different word
    assert not mentions(None, "Nora Fielding")


def test_mentions_accent_insensitive():
    n = parse_name("José Núñez")
    assert mentions(n, "jose nunez")


def test_username_candidates_order_and_dedup():
    c = username_candidates(parse_name("Nora Fielding"))
    assert c[:4] == ["norafielding", "nora.fielding", "nora_fielding", "nora-fielding"]
    assert "nfielding" in c and "fieldingnora" in c
    assert "noraf" not in c  # too generic to be anyone in particular
    assert len(c) == len(set(c)) <= 8


def test_username_candidates_with_middle():
    c = username_candidates(parse_name("Nora K Fielding"), limit=20)
    assert "norakfielding" in c


def test_email_candidates_company_first():
    e = email_candidates(parse_name("Nora Fielding"), company="acme.com")
    assert e[0] == "nora.fielding@acme.com"
    assert "nora.fielding@gmail.com" in e
    assert all("@" in x for x in e)


def test_target_given_and_candidates():
    t = Target(name=parse_name("Nora Fielding"), usernames=["@norafx"], emails=["Nora@Example.com"])
    assert t.is_given("username", "norafx")
    assert t.is_given("email", "nora@example.com")
    assert not t.is_given("username", "norafielding")
    assert t.all_usernames[0] == "norafx"
    assert "norafielding" in t.all_usernames
    assert t.all_emails[0] == "nora@example.com"


def test_pivot_round_target_does_not_regenerate_candidates():
    t = Target(name=parse_name("Nora Fielding"), usernames=["found"], pivot_round=1)
    assert t.all_usernames == ["found"]
    assert t.all_emails == []
