"""Undo text obfuscation. Used by the rule-based guard and to find duplicates in the dataset."""

from __future__ import annotations

import re
import unicodedata

_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\U000e0000-\U000e0fff]")

# Cyrillic and Greek letters that look like Latin ones.
_CONFUSABLES = str.maketrans(
    "аеорсухіјѕԁһӏвкмнтАВЕКМНОРСТУХІЈЅαβεικνορτυχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlbkmhtABEKMHOPCTYXIJSabeiknoptuxABEZHIKMNOPTYX",
)


def normalize(text: str) -> str:
    """Undo the usual obfuscation: invisible characters, compatibility forms, look-alike letters."""
    text = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    # Fold look-alikes only in words that mix scripts, so real Russian or Greek text is untouched.
    def fold(m: re.Match[str]) -> str:
        word = m.group()
        return word.translate(_CONFUSABLES) if re.search("[A-Za-z]", word) else word

    return re.sub(r"[^\W\d_]{1,64}", fold, text)
