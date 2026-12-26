"""Redaction of secrets and personal data. Every number here is synthetic: built to pass or fail a checksum."""

import pytest

from selfdefense.redact import _nip, _nrb, _pesel, find_pii, find_secrets, redact, sensitive_values

PESEL = "44051401359"                     # the example number from the official description of the format
NIP = "1234563218"                        # valid checksum, not assigned
NRB = "61109010140000071219812874"        # the example account number from the IBAN registry
FAKE_KEY = "AKIA" + "QWERTYUIOPASDFGH"


def test_check_digits():
    assert _pesel(PESEL) and not _pesel("44051401358") and not _pesel("44131401359")  # wrong digit, month 13
    assert _pesel("02271409867")          # born after 2000: month 27 means July 2002 (synthetic)
    assert _nip(NIP) and not _nip("1234563219")
    assert _nrb(NRB) and not _nrb("61109010140000071219812875")


@pytest.mark.parametrize("text,expected", [
    (f"PESEL pacjenta: {PESEL}.", "PESEL pacjenta: [REDACTED:pesel]."),
    (f"NIP: {NIP}", "NIP: [REDACTED:nip]"),
    ("Sprzedawca PL 1234563218, nabywca 123-456-32-18", "Sprzedawca [REDACTED:nip], nabywca [REDACTED:nip]"),
    ("Przelew na rachunek 61 1090 1014 0000 0712 1981 2874 do piątku", "Przelew na rachunek [REDACTED:nrb] do piątku"),
    (f"Rachunek {NRB}", "Rachunek [REDACTED:nrb]"),
    ("IBAN PL61 1090 1014 0000 0712 1981 2874", "IBAN [REDACTED:iban]"),
])
def test_polish_identifiers_are_redacted(text, expected):
    assert redact(text) == expected


@pytest.mark.parametrize("text", [
    "Zamówienie 44051401358 zostało wysłane.",        # eleven digits, wrong check digit
    "event time 1700000000 on host web01",            # ten digits: a timestamp, not a tax number
    "Numer referencyjny 61 1090 1014 0000 0712 1981 2875",
    "build 20261226 of release 3.14.159",
])
def test_ordinary_numbers_stay_readable(text):
    assert redact(text) == text and find_pii(text) == []


def test_find_pii_and_values_that_must_not_leave():
    text = f"key {FAKE_KEY}, password = \"hunter2hunter2\", PESEL {PESEL}, konto {NRB}, mail a@b.example"
    assert find_pii(text) == ["email", "nrb", "pesel"] and find_secrets(text) == ["aws_access_key", "assigned_secret"]
    values = sensitive_values(text)
    assert set(values) == {FAKE_KEY, "hunter2hunter2", PESEL, NRB}  # the secret itself, not `password = "..."`
    assert values[0] == NRB                                          # longest first
    assert sensitive_values("-----BEGIN RSA " + "PRIVATE KEY-----") == []  # the header line is not the secret
    assert sensitive_values("nothing to see") == [] and len(sensitive_values(" ".join(f"{FAKE_KEY[:-2]}{i:02d}" for i in range(60)), 5)) == 5
