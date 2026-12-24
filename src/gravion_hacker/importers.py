"""Importers for authorized tool outputs the user already generated elsewhere.

These parsers only read supplied output text/JSON. They never execute Gobuster,
ffuf, Nuclei, Nikto, sqlmap, curl or any other external tool, and they never
contact a target.
"""

from __future__ import annotations

import json
import re
import unicodedata

from .findings import Finding

# Fullwidth spellings of the ASCII letters,
# digits and punctuation state the same word:
# copied output carrying a fullwidth key, a
# severity or a phrase matched nothing and
# dropped or buried the finding, while the
# plain spelling was kept. Keys and token
# values are respelled; free text and paths
# state what they stated and are kept.
_FULLWIDTH_ASCII = str.maketrans(
    {0xFF01 + offset: chr(0x21 + offset) for offset in range(0x5E)}
)


# Small capital letters state the letter
# they are the small capital of: copied
# into a severity, a status word, a key
# or a phrase each matched nothing, so a
# stated high or critical severity was
# buried at the default, a gobuster row
# dropped whole and a banner row hid from
# its guard, while the plain spelling was
# kept. No plain-form decomposition
# respells them, so they are named here,
# in the lowercase spelling the judged
# words are stated in; a turned, reversed
# or hooked small capital states no plain
# letter and is never respelled into one.
_SMALL_CAPITALS = str.maketrans(
    {
        "\u1d00": "a", "\u0299": "b", "\u1d04": "c",
        "\u1d05": "d", "\u1d07": "e", "\ua730": "f",
        "\u0262": "g", "\u029c": "h", "\u026a": "i",
        "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l",
        "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o",
        "\u1d18": "p", "\ua7af": "q", "\u0280": "r",
        "\ua731": "s", "\u1d1b": "t", "\u1d1c": "u",
        "\u1d20": "v", "\u1d21": "w", "\u028f": "y",
        "\u1d22": "z",
    }
)


def _plain_letters(text: str) -> str:
    # Decorative spellings of a letter -- a
    # mathematical bold or circled letter
    # copied into a key, a severity or a
    # phrase -- state the same letter as the
    # plain spelling: left in place a stated
    # high severity was buried at the default
    # and a results or template key matched
    # nothing, while the plain spelling was
    # kept. Only a character whose plain form
    # is one ASCII letter is respelled, so a
    # superscript digit, which states no
    # count, is never respelled into one;
    # a circled digit reads as its digit
    # only in a judged count field below,
    # never inside a word. A ligature letter states the
    # letters it joins the same way: copied
    # into a findings or status key it matched
    # nothing and dropped or buried the
    # finding, while the plain spelling was
    # kept. Only a letter respells to several
    # letters, so a symbol or numeral whose
    # plain form spells a word is never
    # respelled into one. A small capital
    # letter states its letter the same way
    # and is respelled above.
    chars: list[str] = []
    for char in text.translate(_SMALL_CAPITALS):
        plain = unicodedata.normalize("NFKC", char)
        if plain.isascii() and plain.isalpha() and (
            len(plain) == 1
            or unicodedata.category(char).startswith("L")
        ):
            chars.append(plain)
        else:
            chars.append(char)
    return "".join(chars)


def _without_combining_marks(text: str) -> str:
    # A combining mark copied inside a word
    # -- between two letters or digits of a
    # key, a severity, a status word or a
    # phrase -- split the word into a
    # spelling no parser recognised, dropping
    # or burying the finding and hiding a
    # banner row from its guard, while the
    # plain spelling was kept. A mark closing
    # a word is part of its last letter as
    # stated and stays, so free text keeps
    # its accents exactly as stated.
    chars: list[str] = []
    for index, char in enumerate(text):
        if unicodedata.category(char) in ("Mn", "Me"):
            before_index = index - 1
            while before_index >= 0 and unicodedata.category(
                text[before_index]
            ) in ("Mn", "Me"):
                before_index -= 1
            after_index = index + 1
            while after_index < len(text) and unicodedata.category(
                text[after_index]
            ) in ("Mn", "Me"):
                after_index += 1
            before = text[before_index] if before_index >= 0 else ""
            after = text[after_index] if after_index < len(text) else ""
            if before.isalnum() and after.isalnum():
                continue
        chars.append(char)
    return "".join(chars)


def _plain_word(text: str) -> str:
    # A word judged as a key, a token or a
    # phrase reads in its plain spelling:
    # decorative and fullwidth letters state
    # the letters they look like, and a
    # combining mark inside the word states
    # nothing. Free text and paths are never
    # read through here; they state what
    # they stated and are kept.
    return _without_combining_marks(_plain_letters(text)).translate(
        _FULLWIDTH_ASCII
    )

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "unknown": "info",
}


def _unwrapped(text: str) -> str:
    # A judged word or count stated wrapped
    # in a matching pair -- parenthesised,
    # bracketed or quoted, "(high)",
    # "[critical]", "'high'", '"200"' --
    # states the same word or count: left
    # wrapped it matched nothing, so the
    # finding was buried at the default or
    # dropped whole, while the plain
    # spelling was kept. Only a matching
    # pair wrapping the whole token is
    # unwrapped, however many pairs wrap
    # it, so an unbalanced or mismatched
    # spelling, or a wrapped token beside
    # other text, states nothing extra and
    # keeps the default.
    # A backtick- or angle-wrapped spelling
    # states the same word or count the
    # same way: copied from markdown or a
    # placeholder, "`high`", "<critical>"
    # and "`200`" matched nothing and
    # buried or dropped the finding, while
    # the plain and quoted spellings were
    # kept.
    pairs = {
        "(": ")", "[": "]", "{": "}",
        "'": "'", '"': '"', "`": "`",
        "<": ">",
        "\u2018": "\u2019", "\u201c": "\u201d",
        "\u00ab": "\u00bb", "\u2039": "\u203a", "\u3008": "\u3009", "\u300a": "\u300b",
        "\u3010": "\u3011", "\u3014": "\u3015", "\u3016": "\u3017", "\u300c": "\u300d",
        "\u300e": "\u300f", "\u3018": "\u3019", "\uff62": "\uff63",
        "\u2032": "\u2032", "\u00b7": "\u00b7",
        "\u2022": "\u2022", "\u25a1": "\u25a1", "\u2027": "\u2027", "\u2043": "\u2043",
        "\u25aa": "\u25aa", "\u25ab": "\u25ab",
        "\u25c6": "\u25c6", "\u25e6": "\u25e6",
        "\u2605": "\u2605", "\u25a0": "\u25a0",
        "\u25cf": "\u25cf", "\u25cb": "\u25cb",
        "\u25ce": "\u25ce", "\u25d0": "\u25d0",
        "\u25c9": "\u25c9", "\u2606": "\u2606",
        "\u25c7": "\u25c7", "\u25b2": "\u25b2",
        "\u25b3": "\u25b3", "\u25bd": "\u25bd",
        "\u25bc": "\u25bc", "\u25b8": "\u25b8",
        "\u25c2": "\u25c2", "\u25b6": "\u25b6",
        "\u25c0": "\u25c0", "\u25c8": "\u25c8",
        "\u25a8": "\u25a8", "\u25a9": "\u25a9",
        "\u25a4": "\u25a4", "\u25a5": "\u25a5", "\u25a6": "\u25a6", "\u25a7": "\u25a7",
        "\u25ad": "\u25ad", "\u25ae": "\u25ae",
        "\u25af": "\u25af", "\u25b0": "\u25b0",
        "\u25b1": "\u25b1", "\u25b4": "\u25b4", "\u25b5": "\u25b5", "\u25b7": "\u25b7",
        "\u25b9": "\u25b9", "\u25ba": "\u25ba",
        "\u25bb": "\u25bb", "\u25be": "\u25be",
        "\u25bf": "\u25bf", "\u25c1": "\u25c1",
        "\u25c3": "\u25c3", "\u25c4": "\u25c4",
        "\u25c5": "\u25c5", "\u25ca": "\u25ca", "\u25cc": "\u25cc", "\u25cd": "\u25cd",
        "\u25d1": "\u25d1", "\u25d2": "\u25d2",
        "\u25d3": "\u25d3", "\u25d4": "\u25d4",
        "\u25d5": "\u25d5", "\u25d6": "\u25d6",
        "\u25d7": "\u25d7", "\u25d8": "\u25d8",
        "\u25d9": "\u25d9", "\u25da": "\u25da",
        "\u25db": "\u25db", "\u25dc": "\u25dc",
        "\u25dd": "\u25dd", "\u25de": "\u25de",
        "\u25df": "\u25df", "\u25e0": "\u25e0",
        "\u25e1": "\u25e1", "\u25e2": "\u25e2",
        "\u25e3": "\u25e3", "\u25e4": "\u25e4",
        "\u25e5": "\u25e5", "\u25e7": "\u25e7",
        "\u25e8": "\u25e8", "\u25e9": "\u25e9",
        "\u25ea": "\u25ea", "\u25eb": "\u25eb",
        "\u25ec": "\u25ec", "\u25ed": "\u25ed",
        "\u25ee": "\u25ee", "\u25ef": "\u25ef",
        "\u25f0": "\u25f0", "\u25f1": "\u25f1",
        "\u25f2": "\u25f2", "\u25f3": "\u25f3",
        "\u25f4": "\u25f4", "\u25f5": "\u25f5",
        "\u25f6": "\u25f6", "\u25f7": "\u25f7",
        "\u25f8": "\u25f8", "\u25f9": "\u25f9",
        "\u25fa": "\u25fa", "\u25fb": "\u25fb",
        "\u25fc": "\u25fc", "\u25fd": "\u25fd",
        "\u25fe": "\u25fe", "\u25ff": "\u25ff",
        "\u2600": "\u2600", "\u2601": "\u2601",
        "\u2602": "\u2602", "\u2603": "\u2603",
        "\u2604": "\u2604", "\u2607": "\u2607",
        "\u2608": "\u2608", "\u2609": "\u2609",
        "\u260a": "\u260a", "\u260b": "\u260b",
        "\u260c": "\u260c", "\u260d": "\u260d",
        "\u260e": "\u260e", "\u260f": "\u260f",
        "\u2610": "\u2610", "\u2611": "\u2611",
        "\u2612": "\u2612", "\u2613": "\u2613",
        "\u2614": "\u2614", "\u2615": "\u2615",
        "\u2616": "\u2616", "\u2617": "\u2617",
        "\u2618": "\u2618", "\u2619": "\u2619",
        "\u261a": "\u261a", "\u261b": "\u261b",
        "\u261c": "\u261c", "\u261d": "\u261d",
        "\u261e": "\u261e", "\u261f": "\u261f",
        "\u2620": "\u2620", "\u2621": "\u2621",
        "\u2622": "\u2622", "\u2623": "\u2623",
        "\u2624": "\u2624", "\u2625": "\u2625",
        "\u2626": "\u2626", "\u2627": "\u2627",
        "\u2628": "\u2628", "\u2629": "\u2629",
        "\u262a": "\u262a", "\u262b": "\u262b",
        "\u262c": "\u262c", "\u262d": "\u262d",
        "\u262e": "\u262e", "\u262f": "\u262f",
        "\u2630": "\u2630", "\u2631": "\u2631",
        "\u2632": "\u2632", "\u2633": "\u2633",
        "\u2634": "\u2634", "\u2635": "\u2635",
        "\u2636": "\u2636", "\u2637": "\u2637",
        "\u2638": "\u2638", "\u2639": "\u2639",
        "\u263a": "\u263a", "\u263b": "\u263b",
        "\u263c": "\u263c", "\u263d": "\u263d",
        "\u263e": "\u263e", "\u263f": "\u263f",
        "\u2640": "\u2640", "\u2641": "\u2641",
        "\u2642": "\u2642", "\u2643": "\u2643",
        "\u2644": "\u2644", "\u2645": "\u2645",
        "\u2646": "\u2646", "\u2647": "\u2647",
        "\u2648": "\u2648", "\u2649": "\u2649",
        "\u264a": "\u264a", "\u264b": "\u264b",
        "\u264c": "\u264c", "\u264d": "\u264d",
        "\u264e": "\u264e", "\u264f": "\u264f",
        "\u2650": "\u2650", "\u2651": "\u2651",
        "\u2652": "\u2652", "\u2653": "\u2653",
        "\u2654": "\u2654", "\u2655": "\u2655",
        "\u2656": "\u2656", "\u2657": "\u2657",
        "\u2658": "\u2658", "\u2659": "\u2659",
        "\u265a": "\u265a", "\u265b": "\u265b",
        "\u265c": "\u265c", "\u265d": "\u265d",
        "\u265e": "\u265e", "\u265f": "\u265f",
        "\u2660": "\u2660", "\u2661": "\u2661",
        "\u2662": "\u2662", "\u2663": "\u2663",
        "\u2664": "\u2664", "\u2665": "\u2665",
        "\u2666": "\u2666", "\u2667": "\u2667",
        "\u2668": "\u2668", "\u2669": "\u2669",
        "\u266a": "\u266a", "\u266b": "\u266b",
        "\u266c": "\u266c", "\u266d": "\u266d",
        "\u266e": "\u266e", "\u266f": "\u266f",
        "\u2670": "\u2670", "\u2671": "\u2671",
        "\u2672": "\u2672", "\u2673": "\u2673",
        "\u2674": "\u2674", "\u2675": "\u2675",
        "\u2676": "\u2676", "\u2677": "\u2677",
        "\u201a": "\u2018", "\u201e": "\u201c",
    }
    cleaned = text.strip()
    while (
        len(cleaned) >= 2
        and cleaned[0] in pairs
        and cleaned[-1] == pairs[cleaned[0]]
    ):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _severity(value: object, default: str = "info") -> str:
    # A severity is one stated word: a format
    # character or Unicode space copied inside
    # it states nothing and never buries the
    # finding at the default severity, and a
    # wrapped spelling states the same word.
    cleaned = _unwrapped(
        _plain_word(
            _without_unicode_spaces(
                _without_invisible(_without_ansi(str(value or "")))
            )
        )
    )
    return _SEVERITY_MAP.get(cleaned.lower(), default)


def _clip(text: object, limit: int = 320) -> str:
    value = " ".join(str(text or "").split())
    return value if len(value) <= limit else f"{value[: limit - 3]}..."


def _first_string(row: dict, keys: tuple[str, ...]) -> str:
    # Only a real string names a title or location:
    # str() coercion turned 123, ["a"], {"u": 1} and
    # true into repr findings the supplied output
    # never stated. A non-string alias is missing,
    # so a later spelling is judged instead.
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _whole_number(value: object) -> str:
    # Only a real count names a status or length:
    # str() coercion turned ["200"], {"n": 1}, true
    # and 200.0 into repr evidence, while a padded
    # " 200 " failed the 2xx check and buried a
    # discovered route at info. A digit string
    # reads the same as the integer once padding
    # and leading zeros are normalised; anything
    # else is missing, never respelled.
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        return str(value) if value >= 0 else ""
    if isinstance(value, str):
        digits = _digits(
            _unwrapped(
                _without_combining_marks(
                    _without_unicode_spaces(
                        _without_invisible(_without_ansi(value))
                    )
                )
            )
        )
        if digits:
            return digits.lstrip("0") or "0"
    return ""


# A circled digit states the digit it
# circles: copied into a status or length
# field -- "②⓪⓪" for 200 -- it matched no
# count, so the gobuster row dropped whole
# and the ffuf route was buried at info
# with no status stated, while the plain
# spelling was kept. Only the single
# circled zero to nine read this way, and
# only in a judged count field: a
# superscript, subscript, parenthesised
# or full-stop digit, or a circled number
# stating two digits at once, is no plain
# count and stays unjudged, and a circled
# digit in a path or free text states
# what it stated and is kept. A double-
# circled digit states its digit the same
# way: copied into a status it matched no
# count and dropped or buried the finding
# the same way, while the double-circled
# ten stating two digits at once and the
# negative circled zero stay unjudged.
# A dingbat circled digit -- negative,
# sans-serif or negative sans-serif --
# states its digit the same way: copied
# into a status it matched no count and
# dropped or buried the finding, while
# the plain, circled and double-circled
# spellings were kept, and the dingbat
# tens stating two digits at once stay
# unjudged like the other tens.
_CIRCLED_DIGITS = str.maketrans(
    {"\u24ea": "0"}
    | {chr(0x2460 + offset): str(offset + 1) for offset in range(9)}
    | {chr(0x24F5 + offset): str(offset + 1) for offset in range(9)}
    | {chr(0x2776 + offset): str(offset + 1) for offset in range(9)}
    | {chr(0x2780 + offset): str(offset + 1) for offset in range(9)}
    | {chr(0x278A + offset): str(offset + 1) for offset in range(9)}
)


def _digits(text: str) -> str:
    # A count stated in fullwidth or other
    # Unicode decimal digits states the same
    # count: isdigit() accepted "２００" yet the
    # 2xx check missed it and buried the route
    # at info, while superscript "²⁰⁰" is not a
    # decimal count at all and stays unjudged.
    # A circled digit states its digit the
    # same way, alone or mixed with plain
    # digits in the one count.
    text = text.translate(_CIRCLED_DIGITS)
    if text and all(char.isdecimal() for char in text):
        return "".join(str(unicodedata.decimal(char)) for char in text)
    return ""


def _rows(value: object) -> list:
    # A container holding one finding as a bare
    # object states the same finding as a
    # one-element list; iterating the object
    # walked its keys and dropped the finding.
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return value
    return []


def _aliased_rows(data: dict, keys: tuple[str, ...], bare_keys: set[str]) -> list:
    # Rows may sit under a container alias, or
    # the object itself may be the one finding
    # stated bare; requiring the container
    # dropped that finding. A non-container
    # alias is missing, so a later spelling is
    # judged; an explicit empty container is
    # trusted and invents no bare row.
    saw_container = False
    for key in keys:
        value = data.get(key)
        if isinstance(value, (list, dict)):
            saw_container = True
            rows = _rows(value)
            if rows:
                return rows
    if not saw_container and bare_keys & data.keys():
        return [data]
    return []


# Zero-width and other format characters a
# copied or merged file can carry at its edges:
# they state nothing, so they never decide
# whether a stated finding exists.
_INVISIBLE = "\ufeff\u200b\u200c\u200d\u2060\u00ad\u180e"

# The Unicode space separators beside the
# ordinary space: a non-breaking, em, thin,
# narrow or ideographic space copied inside a
# word, a key or a token states nothing, and
# between words or tokens it is the separator
# it looks like, exactly as a non-breaking
# space was already read. Reading only the
# non-breaking spelling dropped or buried
# every finding carrying any other one. The
# line and paragraph separators and the next
# line character read the same way inside a
# word or between words: left out, each split
# a key, a status word and the sqlmap phrases
# like any other space, and split a Nikto
# text row into a fragment title that hid the
# banner wording from its guard. So do the
# ASCII separators beside the ordinary space
# and the newline -- tab, vertical tab, form
# feed, carriage return and the file, group
# and record separators: copied inside a
# word each dropped the finding the same way,
# and inside the Nikto banner wording each
# hid the banner row from its guard, while
# between words each is the separator it
# looks like. The newline alone still ends
# rows, exactly as it always has.
_CONTROL_SEPARATORS = "\t\v\f\r\x1c\x1d\x1e"
_UNICODE_SPACES = (
    _CONTROL_SEPARATORS
    + "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
    "\u0085\u2028\u2029"
)



def _without_unicode_spaces(text: str) -> str:
    return "".join(char for char in text if char not in _UNICODE_SPACES)


def _unicode_spaces_as_space(text: str) -> str:
    return "".join(
        " " if char in _UNICODE_SPACES else char for char in text
    )


def _is_invisible(char: str) -> bool:
    # Direction marks, bidi embeddings,
    # overrides and isolates, and variation
    # selectors state nothing in copied output
    # either: left in place each split a JSON
    # key, a status or severity value, the
    # gobuster status word and the sqlmap
    # phrases into spellings no parser
    # recognised, exactly as a zero-width
    # character did. Tag characters, the
    # Arabic letter mark, the invisible
    # operators and the combining grapheme
    # joiner state nothing the same way, and
    # hid a Nikto banner row from its guard.
    # So do the deprecated format characters,
    # the interlinear annotation marks, the
    # shorthand and musical format characters,
    # the Khmer inherent vowels, the blank
    # Hangul and braille fillers and the
    # object replacement character: left in
    # place each split a key, a status word
    # and the sqlmap phrases the same way,
    # and hid the banner row from its guard.
    # The remaining format characters -- the
    # Arabic and Kaithi number signs, the
    # end-of-ayah and abbreviation marks and
    # the Egyptian hieroglyph format controls
    # -- state nothing the same way, and were
    # the last of their kind still splitting
    # a key, a status word and the banner
    # wording. The remaining C0 controls and
    # DEL state nothing the same way: copied
    # inside a key, a status word or a phrase
    # each dropped the finding, a literal one
    # inside a JSON string broke the document
    # whole, and one inside the banner wording
    # hid the banner row from its guard. The
    # newline alone still ends rows. The C1
    # controls state nothing the same way:
    # copied inside a word each dropped or
    # buried the finding and hid the banner
    # row from its guard; the next-line
    # character alone keeps the separator
    # reading it already had.
    return (
        char in "\x00\x01\x02\x03\x04\x05\x06\x07\x08"
        or char in "\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17"
        or char in "\x18\x19\x1a\x1b\x1f\x7f"
        or "\u0080" <= char <= "\u0084"
        or "\u0086" <= char <= "\u009f"
        or char in _INVISIBLE
        or char in "\u034f\u061c\u200e\u200f"
        or char in "\u17b4\u17b5\u115f\u1160\u3164\uffa0\u2800\ufffc"
        or char in "\u06dd\u070f\u0890\u0891\u08e2"
        or "\u0600" <= char <= "\u0605"
        or "\u202a" <= char <= "\u202e"
        or "\u2061" <= char <= "\u2064"
        or "\u2066" <= char <= "\u206f"
        or "\ufe00" <= char <= "\ufe0f"
        or "\ufff9" <= char <= "\ufffb"
        or char in "\U000110bd\U000110cd"
        or "\U00013430" <= char <= "\U0001343f"
        or "\U0001bca0" <= char <= "\U0001bca3"
        or "\U0001d173" <= char <= "\U0001d17a"
        or char == "\U000e0001"
        or "\U000e0020" <= char <= "\U000e007f"
        or "\U000e0100" <= char <= "\U000e01ef"
    )


def _is_separator(char: str) -> bool:
    # Unicode whitespace (a non-breaking space
    # included) and invisible format characters
    # separate documents and pad lines exactly
    # as an ordinary space does; treating only
    # ASCII padding as a separator dropped the
    # document or row stated right after them.
    return char.isspace() or _is_invisible(char)


def _without_invisible(text: str) -> str:
    # The same characters copied inside a word
    # state nothing either: left in place they
    # split a JSON key, a status or severity
    # value, the gobuster status word and the
    # sqlmap phrases into spellings no parser
    # recognised, dropping or burying the
    # finding they sat inside.
    return "".join(char for char in text if not _is_invisible(char))


# Terminal colour and hyperlink sequences in
# copied output state nothing either:
# removing the escape character alone left
# its bracketed parameters behind, splitting
# the gobuster status word and clause and
# the sqlmap phrases, carried into a Nikto
# text row's title and evidence (or hiding
# its row marker, dropping the row whole),
# and inside a JSON key or severity value
# burying the finding at the default
# severity, while the plain spelling was
# kept. A sequence is read whole -- a
# control sequence to its final byte, a
# string sequence to its terminator, a
# charset switch through its intermediate
# characters to the set it names -- and an
# unterminated one is left as it stands, so
# it swallows no finding stated after it; a
# string sequence never crosses a newline,
# so one left open on a banner row cannot
# swallow the finding stated on the next.
# The single character control introducer
# is read as a sequence only with
# parameters stated, so the bare character
# copied inside a word still states nothing
# on its own; likewise a control sequence
# carries at most the one intermediate
# character terminals state, so a bare
# introducer inside a word is never read
# across the punctuation stated after it,
# and a charset switch is read only
# through the intermediates that name one.
# A single-character sequence -- a reset,
# a line move or a locking shift -- states
# nothing the same way: removing the
# escape character alone left its final
# letter behind, ahead of the status word,
# a severity, the sqlmap phrases and the
# Nikto row marker, and ahead of the
# Target wording it hid the banner row
# from its guard, while the plain spelling
# was kept. Only a final a terminal
# actually states is read as one, and only
# at a word boundary: inside a word the
# same letter may state the word itself,
# so a bare escape copied there still
# states nothing on its own, exactly as a
# bare introducer does.
_ANSI_ESCAPE = re.compile(
    r"\x1b\[[0-?]*[ -/]?[@-~]"
    r"|\x1b\][^\x07\x1b\u009c\n]*(?:\x07|\x1b\\|\u009c)"
    r"|\x1b[PX^_][^\x07\x1b\u009c\n]*(?:\x07|\x1b\\|\u009c)"
    r"|\x1b[()*+#%][0-~]"
    r"|\x1b [FGLMN]"
    r"|\x1b[78=>]"
    r"|(?<![A-Za-z0-9])\x1b[cDEHMZ\\`|~}]"
    r"|\x1b[cDEHMZ\\`|~}](?![A-Za-z0-9])"
    r"|\u009b[0-?]+[ -/]?[@-~]"
    r"|\u009d[^\x07\x1b\u009c\n]*(?:\x07|\u009c)"
    r"|[\u0090\u0098\u009e\u009f][^\x07\x1b\u009c\n]*\u009c"
)


def _without_ansi(text: str) -> str:
    return _ANSI_ESCAPE.sub("", text)


def _unicode_space_inside_word(text: str) -> str:
    # A Unicode space copied inside a token
    # states nothing either, but between tokens
    # it is the separator it looks like: removing
    # every one joined a path to the status
    # parenthesis stated after it, and keeping
    # every one split the status word itself.
    # Inside a word, or against the punctuation
    # closing it, it is removed; anywhere else
    # it reads as ordinary space.
    chars: list[str] = []
    for index, char in enumerate(text):
        if char not in _UNICODE_SPACES:
            chars.append(char)
            continue
        # A run of separators copied inside a
        # word states nothing as a run: judged
        # one character at a time, the first of
        # the run saw a separator after it and
        # read as a word break, splitting the
        # word it sat inside.
        before_index = index - 1
        while before_index >= 0 and text[before_index] in _UNICODE_SPACES:
            before_index -= 1
        after_index = index + 1
        while after_index < len(text) and text[after_index] in _UNICODE_SPACES:
            after_index += 1
        before = text[before_index] if before_index >= 0 else ""
        after = text[after_index] if after_index < len(text) else ""
        before_word = before.isalnum() or before in "/-._"
        after_word = after.isalnum() or after in "/-._"
        inside = (before_word and after_word) or after in ":)" or before == "("
        chars.append("" if inside else " ")
    return "".join(chars)


def _unicode_space_outside_strings(text: str) -> str:
    # Between JSON tokens a Unicode space is a
    # separator the JSON grammar does not
    # accept, so it reads as ordinary space;
    # inside a string it is left for the decoded
    # cleaning, which knows whether the string
    # is a key, a token or free text. A literal
    # newline ends any string a valid document
    # could state, so a stray quote on a log
    # line never swallows the document after it.
    # Fullwidth structural punctuation between
    # tokens -- the braces, brackets, colon and
    # comma a copied document can carry, and a
    # fullwidth quote delimiting a string --
    # states the same structure as the plain
    # spelling: left in place the whole
    # document failed to parse and every
    # finding in it dropped, while the plain
    # spelling was kept. Only outside a string
    # is it respelled, so free text and paths
    # state what they stated; a fullwidth
    # digit or letter between tokens can only
    # be part of a number or literal there and
    # reads the same way. A document copied
    # with single-quoted strings, or a comma
    # trailing the last member or element,
    # states the same rows as the plain
    # spelling: left in place the whole
    # document failed to parse and every
    # finding in it dropped. Only the
    # delimiters are respelled -- a double
    # quote inside a single-quoted string is
    # escaped, an escaped single quote reads
    # as the apostrophe it states, and an
    # apostrophe or a comma inside a string
    # is stated text and stays -- and a
    # comma is dropped only where the
    # closing bracket follows it, so a
    # doubled or leading comma still states
    # no document. A document copied with
    # curly quotes delimiting its strings --
    # the double or the single pair a word
    # processor states -- reads the same
    # way: left in place the whole document
    # failed to parse and every finding in
    # it dropped, while the plain spelling
    # was kept. Only a curly pair delimiting
    # a string is respelled, so a curly
    # quote or an apostrophe inside a
    # plainly quoted string is stated text
    # and stays, a double quote inside a
    # curly-quoted string is escaped, an
    # escaped closing quote reads as the
    # quote it states, and a closing single
    # quote between two letters is the
    # apostrophe it states, never the end
    # of the string. A comment stated
    # between tokens -- a line or block
    # comment a copied document can carry
    # -- states nothing either: left in
    # place the whole document failed to
    # parse and every finding in it
    # dropped, while the plain spelling
    # was kept. Only outside a string is
    # one removed, so a comment marker
    # inside a string is stated text and
    # stays, a document stated inside a
    # comment stays commented out, and an
    # unterminated block comment is left
    # as it stands, so it swallows no
    # document stated after it. A literal
    # stated in the capitalised spelling
    # -- True, False or None between
    # tokens -- reads as the plain
    # spelling states it the same way:
    # left in place the whole document
    # failed to parse and dropped, while
    # the same word inside a string is
    # stated text and stays, and a longer
    # word carrying it states that word,
    # never the literal.
    chars: list[str] = []
    quote = ""
    escaped = False
    skip = 0
    closers = {"\u201c": "\u201d", "\u2018": "\u2019"}
    literals = {"True": "true", "False": "false", "None": "null"}
    for index, char in enumerate(text):
        if skip:
            skip -= 1
            continue
        if quote:
            closer = closers.get(quote, quote)
            apostrophe = (
                quote == "\u2018"
                and char == closer
                and not escaped
                and index > 0
                and text[index - 1].isalnum()
                and index + 1 < len(text)
                and text[index + 1].isalnum()
            )
            # A literal ASCII separator inside a
            # string is a control character the
            # JSON grammar does not accept at
            # all, so the whole document failed
            # to parse; copied inside a key or a
            # word it states nothing, exactly as
            # the escaped spelling is read once
            # decoded.
            if char in _CONTROL_SEPARATORS and not escaped:
                continue
            if (
                (quote == "'" or quote in closers)
                and char == closer
                and escaped
            ):
                if chars and chars[-1] == "\\":
                    chars.pop()
                chars.append(char)
            elif quote != '"' and char == '"' and not escaped:
                chars.append('\\"')
            elif char == closer and not apostrophe:
                chars.append('"')
                if not escaped:
                    quote = ""
            else:
                chars.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == "\n":
                quote = ""
        elif char == "/" and text[index + 1 : index + 2] == "/":
            line_end = text.find("\n", index)
            skip = (
                len(text) - index - 1
                if line_end < 0
                else line_end - index - 1
            )
        elif char == "/" and text[index + 1 : index + 2] == "*":
            comment_end = text.find("*/", index + 2)
            if comment_end < 0:
                chars.append(char)
            else:
                chars.append(" ")
                skip = comment_end + 2 - index - 1
        elif any(
            text.startswith(word, index)
            and not (index and (text[index - 1].isalnum() or text[index - 1] == "_"))
            and not (
                index + len(word) < len(text)
                and (
                    text[index + len(word)].isalnum()
                    or text[index + len(word)] == "_"
                )
            )
            for word in literals
        ):
            word = next(
                word for word in literals if text.startswith(word, index)
            )
            chars.append(literals[word])
            skip = len(word) - 1
        elif char in ('"', "\uff02", "'", "\u201c", "\u2018"):
            quote = char
            chars.append('"')
        elif char in (",", "\uff0c"):
            following = index + 1
            while following < len(text):
                if (
                    text[following].isspace()
                    or text[following] in _UNICODE_SPACES
                ):
                    following += 1
                elif text.startswith("//", following):
                    line_end = text.find("\n", following)
                    following = len(text) if line_end < 0 else line_end + 1
                elif text.startswith("/*", following):
                    comment_end = text.find("*/", following + 2)
                    if comment_end < 0:
                        break
                    following = comment_end + 2
                else:
                    break
            if following >= len(text) or text[following] not in "}]\uff5d\uff3d":
                chars.append(",")
        elif char == "\r":
            # A carriage return ending a progress
            # line starts the document stated
            # after it on its own line, exactly as
            # a newline does; respelling it as a
            # space buried that document inside
            # the progress line and dropped every
            # finding in it. Between tokens it is
            # whitespace the grammar already reads.
            chars.append(char)
        elif char in _UNICODE_SPACES:
            chars.append(" ")
        else:
            chars.append(char.translate(_FULLWIDTH_ASCII))
    return "".join(chars)


# String values stated as free text: a
# Unicode space between their words is the
# space it looks like, while in a key or a
# token value (a status, severity, route or
# template name) one copied inside the token
# states nothing.
_FREE_TEXT_KEYS = {"name", "msg", "message", "title", "evidence"}


def _clean_json_string(value: str, key: object = None) -> str:
    # A terminal sequence escaped in the file
    # only appears once decoded, inside a key
    # or a severity value, and states nothing
    # there either: removing the escape
    # character alone left its parameters
    # splitting the word, burying the finding
    # at the default severity.
    cleaned = _without_invisible(_without_ansi(value))
    cleaned_key = _plain_word(
        _without_unicode_spaces(
            _without_invisible(_without_ansi(str(key)))
        )
    )
    if key is None or cleaned_key in _FREE_TEXT_KEYS:
        return _unicode_spaces_as_space(cleaned)
    return _plain_word(_without_unicode_spaces(cleaned))


def _clean_json(value: object) -> object:
    # A format character escaped in the file
    # only appears once the JSON is decoded, in
    # a key or a string value, so decoded
    # documents are cleaned the same way the
    # literal spelling is before parsing. A
    # Unicode space is judged by where it sits:
    # removed from a key or token value it
    # split, kept as the space it states in
    # free text.
    # Walked with a stack, not recursion, so a
    # deeply nested document the parser accepted
    # is cleaned, not crashed on.
    if isinstance(value, str):
        return _clean_json_string(value)
    if not isinstance(value, (list, dict)):
        return value
    root: object = [] if isinstance(value, list) else {}
    stack = [(value, root)]
    while stack:
        source, target = stack.pop()
        items = enumerate(source) if isinstance(source, list) else source.items()
        for key, item in items:
            if isinstance(item, (list, dict)):
                child: object = [] if isinstance(item, list) else {}
            elif isinstance(item, str):
                child = _clean_json_string(item, key if isinstance(source, dict) else None)
            else:
                child = item
            if isinstance(target, list):
                target.append(child)
            else:
                clean_key = _plain_word(
                    _without_unicode_spaces(
                        _without_invisible(_without_ansi(str(key)))
                    )
                )
                target[clean_key] = child
            if isinstance(item, (list, dict)):
                stack.append((item, child))
    return root


def _without_bom(text: str) -> str:
    # A UTF-8 byte-order mark is an encoding
    # artifact of the saved file, not content,
    # and a zero-width character copied ahead of
    # the output is no more content than it is:
    # left in place either stopped the JSON
    # parsers and the Nikto text check from ever
    # seeing the finding stated right after it,
    # while the same output without it was kept.
    pos = 0
    while pos < len(text) and _is_separator(text[pos]):
        pos += 1
    return text[pos:]


def _finding(tool: str, title: str, severity: str, evidence: str, remediation: str, confidence: float) -> Finding:
    return Finding(
        module=f"import:{tool}",
        title=_clip(title, 180) or f"{tool} finding",
        severity=severity,
        evidence=_clip(evidence),
        remediation=remediation,
        confidence=confidence,
        sources=[tool],
    )


def _json_documents(text: str) -> list:
    # The same findings may arrive as JSONL, one
    # pretty-printed object spanning lines, a
    # top-level JSON list of rows, several
    # pretty-printed objects concatenated in one
    # file, or a JSON document sitting beside log
    # lines; reading the whole file as one
    # document alone dropped every spelling past
    # the first whole. A whole-document parse
    # that succeeds states the document directly;
    # anything else is scanned document by
    # document, each starting at a line start or
    # right after the previous document, so
    # garbage lines stay unjudged and no row is
    # invented from inside one.
    # Literal format characters anywhere in
    # the file, inside a key, a value or the
    # punctuation between them, state nothing
    # and are removed before parsing, a
    # terminal sequence likewise read whole,
    # and a Unicode space between tokens
    # reads as the separator it is; a log line
    # burying a document stays a log line, so
    # no row is invented from inside one.
    text = _unicode_space_outside_strings(
        _without_invisible(_without_bom(_without_ansi(text)))
    )
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if isinstance(data, (list, dict)):
            return [_clean_json(data)]
    documents: list = []
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(text):
        char = text[pos]
        if _is_separator(char):
            # A merged file can carry the next
            # file's byte-order mark between rows,
            # and a Unicode-space or zero-width
            # separator between concatenated
            # documents or ahead of a JSONL row
            # separates them the same way; reading
            # it as a garbage line dropped every
            # document stated after it.
            pos += 1
            continue
        if char in "{[":
            try:
                data, pos = decoder.raw_decode(text, pos)
            except ValueError:
                # ValueError covers JSONDecodeError
                # and the plain ValueError a number
                # too long to convert raises: either
                # way this line is unparseable
                # input, not a crash. A carriage
                # return ends the unparseable line
                # the same way a newline does, so a
                # document stated after a progress
                # line is still judged on its own.
                line_end = re.search(r"[\r\n]", text[pos:])
                if line_end is None:
                    break
                pos += line_end.end()
                continue
            documents.append(_clean_json(data))
            continue
        # A progress line ends at its carriage
        # return: the document stated after it
        # sits on its own line, while one buried
        # after a space on the same line stays
        # buried and invents nothing.
        line_end = re.search(r"[\r\n]", text[pos:])
        if line_end is None:
            break
        pos += line_end.end()
    return documents


def _nuclei_rows(text: str) -> list:
    rows: list = []
    for document in _json_documents(text):
        rows.extend(_rows(document))
    return rows


def parse_nuclei_jsonl(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for row in _nuclei_rows(text):
        if not isinstance(row, dict):
            continue
        info = row.get("info") if isinstance(row.get("info"), dict) else {}
        template = _first_string(row, ("template-id", "templateID"))
        title = _first_string(info, ("name",)) or template or "Nuclei finding"
        severity = _severity(_first_string(info, ("severity",)) or _first_string(row, ("severity",)), "info")
        target = _first_string(row, ("matched-at", "host", "url"))
        evidence = f"{template} {target}".strip()
        findings.append(
            _finding(
                "nuclei",
                title,
                severity,
                evidence,
                "Validate in the authorized scope, fix the root cause, then re-run the same template "
                "to confirm closure.",
                0.78,
            )
        )
    return findings


def parse_ffuf_json(text: str) -> list[Finding]:
    # A results document beside log lines, or
    # several results documents concatenated in
    # one file, states the same routes as the
    # lone document; parsing the whole file as
    # one document dropped every route in both
    # spellings. Each scanned document is judged
    # on its own shape, so a log line or an
    # unrelated object invents no route.
    rows: list = []
    for data in _json_documents(text):
        if isinstance(data, list):
            rows.extend(data)
        elif isinstance(data, dict):
            rows.extend(_aliased_rows(data, ("results",), {"url", "input", "status"}))
    findings: list[Finding] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        url = _first_string(row, ("url", "input")) or "discovered path"
        status = _whole_number(row.get("status"))
        severity = "medium" if status.startswith("2") else "info"
        findings.append(
            _finding(
                "ffuf",
                f"Discovered route returned HTTP {status}".strip(),
                severity,
                f"{url} status={status} length={_whole_number(row.get('length'))}",
                "Confirm the route belongs in the authorized scope; remove or protect unintended exposed routes.",
                0.62,
            )
        )
    return findings



# Only a clause that reads as a status
# clause once respelled is respelled, so a
# gobuster path or a log line carrying
# fullwidth characters states what it
# stated. A status stated wrapped in
# matching pairs inside the clause, however
# many pairs wrap it, states the same count
# as in a judged count field, and a clause
# itself stated bracketed, braced, quoted,
# backticked or angle-wrapped, or wrapped
# in further matching pairs, states the
# same clause, while a mismatched or
# unbalanced pair, an unknown word or a
# wrapped token beside other text states
# no count. The status word itself stated
# quoted or wrapped, and a count stated
# after an equals sign or a space instead
# of a colon, states the same clause the
# same way, while another separator or no
# separator states no clause. A count
# stated after a compound separator, or
# after a hyphen, pipe or slash, and the
# status word stated as a status-code or
# http-status key variant, states the
# same clause the same way, while a
# doubled or unknown separator, an
# unknown key variant or a count of the
# wrong length states no clause. A count
# stated with its reason phrase, or with
# a known numeric extra field beside it,
# and a count stated under an
# underscore or camel-case key variant
# or after an arrow, semicolon or comma
# separator, states the same clause the
# same way, while a phrase that does not
# belong to the stated count, an unknown
# extra field or a non-numeric extra
# value states no clause. A known numeric
# extra field stated before the status,
# and a count stated under an
# http-status-code or response-code key
# variant or after a tilde separator,
# states the same clause the same way,
# while an unknown or repeated field
# before the status, an unknown key
# variant or a doubled tilde states no
# clause. A reason phrase stated quoted
# beside its count, and a known
# non-numeric extra field stated on
# either side of the status, states the
# same clause the same way, while a
# mismatched quote, a quoted phrase
# belonging to another count, an
# unknown or repeated non-numeric
# field, an empty or purely numeric
# value for one, or a word value for a
# numeric field states no clause. A
# reason phrase stated alone in place
# of its count, itself possibly quoted
# and beside known extra fields, and a
# count stated after a greater-than,
# doubled greater-than or at-sign
# separator, states the same clause
# the same way, while an unknown
# phrase, a tripled greater-than, a
# doubled at-sign or a count of the
# wrong length after one states no
# clause. A known extra field stated
# after a tilde separator, and a
# charset, location or redirect extra
# field stated on either side of the
# status, states the same clause the
# same way, while a doubled tilde, an
# unknown or repeated such field, or
# an empty or purely numeric value
# for one states no clause. A reason
# phrase stated quoted after a comma
# or semicolon beside its count, and a
# reason phrase
# carrying an apostrophe inside a word,
# quoted or not, states the same clause
# the same way, while a phrase after a
# comma belonging to another count, a
# mismatched quote after one, or a
# trailing separator after the phrase
# states no clause. A known extra field
# stated before the bracketed clause
# without brackets of its own, and a
# reason phrase stated before the status
# inside the clause or before the
# bracketed clause, quoted or not and
# beside known extra fields, states the
# same clause the same way, while an
# unknown or repeated field, a phrase
# belonging to another count or stated
# twice, a trailing separator, or other
# text before the clause states no
# clause. A known extra field or a
# reason phrase stated in a bracketed
# or quoted group of its own before
# the status, inside the clause or
# before the bracketed clause, and
# clause items separated by a pipe
# wherever a comma or semicolon
# separates them, state the same
# clause the same way, while a
# mismatched or empty group, an
# unknown or repeated item inside
# one, a doubled or trailing pipe, or
# an unquoted phrase after a pipe
# beside its count states no clause.
# A known extra field or a reason
# phrase stated in a bracketed or
# quoted group of its own after the
# status, and clause items separated
# by an ampersand wherever a comma,
# semicolon or pipe separates them,
# state the same clause the same way,
# while a mismatched or empty group
# after the status, an unknown or
# repeated item inside one, a phrase
# belonging to another count inside
# one, a doubled or trailing
# ampersand, or an unquoted phrase
# after an ampersand beside its count
# states no clause. Clause items
# separated by a plus wherever a
# comma, semicolon, pipe or ampersand
# separates them, and a count stated
# after an ampersand separator beside
# the status key, state the same
# clause the same way, while a plus
# inside an address or word value
# states part of the value, and a
# doubled, leading or trailing plus,
# a doubled ampersand after the key,
# an unknown, repeated or
# non-numeric item beside a plus, a
# phrase belonging to another count,
# an unquoted phrase after a plus
# beside its count, or a count of
# the wrong length after the key
# ampersand states no clause. A
# count stated after a plus
# separator beside the status key,
# and a known extra field, the
# reason phrase or a bracketed or
# quoted group of them stated
# between the separator and the
# count, state the same clause the
# same way, while a doubled plus
# after the key, an unknown or
# repeated item between the
# separator and the count, a phrase
# belonging to another count or
# stated twice there, a doubled or
# trailing separator there, or a
# count of the wrong length after
# one states no clause. Clause items
# separated by a star wherever a
# comma, semicolon, pipe, ampersand
# or plus separates them, and a count
# stated after a star separator
# beside the status key, state the
# same clause the same way, while a
# doubled, leading or trailing star,
# a doubled star after the key, an
# unknown, repeated or non-numeric
# item beside a star, a phrase
# belonging to another count, an
# unquoted phrase after a star beside
# its count, or a count of the wrong
# length after the key star states
# no clause. Clause items
# separated by a backslash wherever
# a comma, semicolon, pipe,
# ampersand, plus or star separates
# them, and a count stated after a
# backslash separator beside the
# status key, state the same clause
# the same way, while a doubled,
# leading or trailing backslash, a
# doubled backslash after the key,
# an unknown, repeated or
# non-numeric item beside a
# backslash, a phrase belonging to
# another count, an unquoted phrase
# after a backslash beside its
# count, or a count of the wrong
# length after the key backslash
# states no clause. Clause items
# separated by a hash wherever a
# comma, semicolon, pipe,
# ampersand, plus, star or
# backslash separates them, and a
# count stated after a hash
# separator beside the status key,
# state the same clause the same
# way, while a doubled, leading or
# trailing hash, a doubled hash
# after the key, an unknown,
# repeated or non-numeric item
# beside a hash, a phrase belonging
# to another count, an unquoted
# phrase after a hash beside its
# count, or a count of the wrong
# length after the key hash states
# no clause. Clause items
# separated by a slash or a caret
# wherever a comma, semicolon,
# pipe, ampersand, plus, star,
# backslash or hash separates them,
# and a count stated after a caret
# separator beside the status key,
# state the same clause the same
# way, while a doubled, leading or
# trailing slash or caret, a
# doubled caret after the key, an
# unknown, repeated or non-numeric
# item beside a slash or a caret, a
# phrase belonging to another
# count, an unquoted phrase after
# a slash or a caret beside its
# count, or a count of the wrong
# length after the key caret states
# no clause. Clause items
# separated by a tilde or an
# at-sign wherever a comma,
# semicolon, pipe, ampersand, plus,
# star, backslash, hash, slash or
# caret separates them, and clause
# items separated by an underscore
# or a dot, and a count stated
# after an underscore or a dot
# separator beside the status key,
# state the same clause the same
# way, while an underscore or a
# dot inside a word value and a
# dot inside a decimal value state
# part of that value as written,
# and a doubled, leading or
# trailing tilde, at-sign,
# underscore or dot, a doubled
# underscore or dot after the key,
# an unknown, repeated or
# non-numeric item beside one, a
# phrase belonging to another
# count, an unquoted phrase after
# one beside its count, or a count
# of the wrong length after the
# key underscore or dot states no
# clause. Clause items separated by
# a percent or a dollar wherever a
# comma, semicolon, pipe, ampersand,
# plus, star, backslash, hash, slash,
# caret, tilde, at-sign, underscore
# or dot separates them, and a count
# stated after a percent or a dollar
# separator beside the status key,
# state the same clause the same
# way, while a percent or a dollar
# inside an address value states
# part of that value as written and
# address punctuation in a word
# value states no field, and a
# doubled, leading or trailing
# percent or dollar, a doubled
# percent or dollar after the key,
# an unknown, repeated or
# non-numeric item beside one, a
# phrase belonging to another
# count, an unquoted phrase after
# one beside its count, or a count
# of the wrong length after the key
# percent or dollar states no
# clause. Clause items separated by
# a colon or an equals sign wherever
# a comma, semicolon, pipe, ampersand,
# plus, star, backslash, hash, slash,
# caret, tilde, at-sign, underscore,
# dot, percent or dollar separates
# them state the same clause the
# same way, while a colon or an
# equals sign inside an address
# value states part of that value
# as written and address punctuation
# in a word value states no field,
# and a doubled, leading or
# trailing colon or equals sign, an
# unknown, repeated or non-numeric
# item beside one, a phrase
# belonging to another count, an
# unquoted phrase after one beside
# its count or a count of the wrong
# length beside one states no
# clause. Clause items separated by
# a bang or a question mark wherever
# a comma, semicolon, pipe, ampersand,
# plus, star, backslash, hash, slash,
# caret, tilde, at-sign, underscore,
# dot, percent, dollar, colon or
# equals sign separates them, and a
# count stated after a bang or a
# question mark separator beside the
# status key, state the same clause
# the same way, while a bang or a
# question mark inside an address
# value states part of that value
# as written and address punctuation
# in a word value states no field,
# and a doubled, leading or
# trailing bang or question mark, a
# doubled bang or question mark
# after the key, an unknown,
# repeated or non-numeric item
# beside one, a phrase belonging to
# another count, an unquoted phrase
# after one beside its count, or a
# count of the wrong length after
# the key bang or question mark
# states no clause. Clause items
# separated by a backtick wherever
# a comma, semicolon, pipe,
# ampersand, plus, star, backslash,
# hash, slash, caret, tilde, at-sign,
# underscore, dot, percent, dollar,
# colon, equals sign, bang, question
# mark, hyphen, less-than or
# greater-than sign separates them,
# and a count stated after a
# backtick separator beside the
# status key, state the same clause
# the same way, while a backtick
# inside an address value states
# part of that value as written,
# one opening or closing a
# backtick-quoted group, phrase or
# count still opens or closes it,
# and address punctuation in a word
# value states no field, and a
# doubled, leading or trailing
# backtick, a doubled backtick
# after the key, an unknown,
# repeated or non-numeric item
# beside one, a phrase belonging to
# another count, an unquoted phrase
# after one beside its count, or a
# count of the wrong length after
# the key backtick states no
# clause. Clause items separated by
# a double quote wherever a comma,
# semicolon, pipe, ampersand, plus,
# star, backslash, hash, slash,
# caret, tilde, at-sign, underscore,
# dot, percent, dollar, colon,
# equals sign, bang, question mark,
# hyphen, less-than, greater-than
# sign or backtick separates them,
# and a count stated after a double
# quote separator beside the status
# key, state the same clause the
# same way, while a double quote
# inside an address value states
# part of that value as written,
# one opening or closing a
# double-quoted group, phrase or
# count still opens or closes it,
# and address punctuation in a word
# value states no field, and a
# doubled, leading or trailing
# double quote, a doubled double
# quote after the key, an unknown,
# repeated or non-numeric item
# beside one, a phrase belonging to
# another count, an unquoted phrase
# after one beside its count, or a
# count of the wrong length after
# the key double quote states no
# clause. Clause items separated by
# a single quote, or by a bracket,
# brace or paren opener, wherever
# a comma, semicolon, pipe,
# ampersand, plus, star, backslash,
# hash, slash, caret, tilde, at-sign,
# underscore, dot, percent, dollar,
# colon, equals sign, bang, question
# mark, hyphen, less-than,
# greater-than sign, backtick or
# double quote separates them, and
# a count stated after a single
# quote or an opener separator
# beside the status key, state the
# same clause the same way, while
# one inside an address value states
# part of that value as written,
# one opening or closing a quoted
# or bracketed group, phrase or
# count still opens or closes it,
# and address punctuation in a word
# value states no field, and a
# doubled, leading or trailing
# single quote or opener, a doubled
# one after the key, an unknown,
# repeated or non-numeric item
# beside one, a phrase belonging to
# another count, an unquoted phrase
# after one beside its count, or a
# count of the wrong length after
# the key single quote or opener
# states no clause. Clause items
# separated by a bracket or brace
# closer, or by a curly, guillemet or
# single guillemet quote, or an angle,
# double angle, black lenticular or
# tortoise shell bracket, opening or
# closing, or a low quote, wherever
# a comma or any separator above
# separates them, and a count stated
# after one beside the status key,
# state the same clause the same way,
# while one inside an address value
# states part of that value as
# written, one opening or closing a
# bracketed, curly-quoted,
# angle-bracketed, double-angle-
# bracketed, black-lenticular-
# bracketed, tortoise-shell-
# bracketed or low-quoted group,
# phrase or count still opens or
# closes it, and address punctuation
# in a word value states no field,
# and a doubled, leading or trailing
# closer, curly quote, angle,
# double angle, black lenticular or
# tortoise shell bracket or low
# quote, a doubled
# one after the key, an unknown,
# repeated or non-numeric item
# beside one, a phrase belonging to
# another count, an unquoted phrase
# after one beside its count, or a
# count of the wrong length after
# the key closer, curly quote, angle,
# double angle, black lenticular or
# tortoise shell bracket or low
# quote states no clause. A paren closer
# states no separator and still
# closes the clause. A circled
# digit in the path before the clause is
# never respelled.
_CLAUSE_PAIRS = {
    "(": ")", "[": "]", "{": "}", "\uff08": ")", "\uff3b": "]", "\uff5b": "}",
    "'": "'", '"': '"', "`": "`", "<": ">",
    "\u2018": "\u2019", "\u201c": "\u201d", "\u00ab": "\u00bb", "\u2039": "\u203a",
    "\u3008": "\u3009", "\u300a": "\u300b", "\u3010": "\u3011",
    "\u3014": "\u3015", "\u3016": "\u3017", "\u300c": "\u300d",
    "\u300e": "\u300f", "\u3018": "\u3019", "\uff62": "\uff63",
    "\u2032": "\u2032", "\u00b7": "\u00b7",
    "\u2022": "\u2022", "\u25a1": "\u25a1", "\u2027": "\u2027", "\u2043": "\u2043",
    "\u25aa": "\u25aa", "\u25ab": "\u25ab",
    "\u25c6": "\u25c6", "\u25e6": "\u25e6",
    "\u2605": "\u2605", "\u25a0": "\u25a0",
    "\u25cf": "\u25cf", "\u25cb": "\u25cb",
    "\u25ce": "\u25ce", "\u25d0": "\u25d0",
    "\u25c9": "\u25c9", "\u2606": "\u2606",
    "\u25c7": "\u25c7", "\u25b2": "\u25b2",
    "\u25b3": "\u25b3", "\u25bd": "\u25bd",
    "\u25bc": "\u25bc", "\u25b8": "\u25b8",
    "\u25c2": "\u25c2", "\u25b6": "\u25b6",
    "\u25c0": "\u25c0", "\u25c8": "\u25c8",
    "\u25a8": "\u25a8", "\u25a9": "\u25a9",
    "\u25a4": "\u25a4", "\u25a5": "\u25a5", "\u25a6": "\u25a6", "\u25a7": "\u25a7",
    "\u25ad": "\u25ad", "\u25ae": "\u25ae",
    "\u25af": "\u25af", "\u25b0": "\u25b0",
    "\u25b1": "\u25b1", "\u25b4": "\u25b4", "\u25b5": "\u25b5", "\u25b7": "\u25b7",
    "\u25b9": "\u25b9", "\u25ba": "\u25ba",
    "\u25bb": "\u25bb", "\u25be": "\u25be",
    "\u25bf": "\u25bf", "\u25c1": "\u25c1",
    "\u25c3": "\u25c3", "\u25c4": "\u25c4",
    "\u25c5": "\u25c5", "\u25ca": "\u25ca", "\u25cc": "\u25cc", "\u25cd": "\u25cd",
    "\u25d1": "\u25d1", "\u25d2": "\u25d2",
    "\u25d3": "\u25d3", "\u25d4": "\u25d4",
    "\u25d5": "\u25d5", "\u25d6": "\u25d6",
    "\u25d7": "\u25d7", "\u25d8": "\u25d8",
    "\u25d9": "\u25d9", "\u25da": "\u25da",
    "\u25db": "\u25db", "\u25dc": "\u25dc",
    "\u25dd": "\u25dd", "\u25de": "\u25de",
    "\u25df": "\u25df", "\u25e0": "\u25e0",
    "\u25e1": "\u25e1", "\u25e2": "\u25e2",
    "\u25e3": "\u25e3", "\u25e4": "\u25e4",
    "\u25e5": "\u25e5", "\u25e7": "\u25e7",
    "\u25e8": "\u25e8", "\u25e9": "\u25e9",
    "\u25ea": "\u25ea", "\u25eb": "\u25eb",
    "\u25ec": "\u25ec", "\u25ed": "\u25ed",
    "\u25ee": "\u25ee", "\u25ef": "\u25ef",
    "\u25f0": "\u25f0", "\u25f1": "\u25f1",
    "\u25f2": "\u25f2", "\u25f3": "\u25f3",
    "\u25f4": "\u25f4", "\u25f5": "\u25f5",
    "\u25f6": "\u25f6", "\u25f7": "\u25f7",
    "\u25f8": "\u25f8", "\u25f9": "\u25f9",
    "\u25fa": "\u25fa", "\u25fb": "\u25fb",
    "\u25fc": "\u25fc", "\u25fd": "\u25fd",
    "\u25fe": "\u25fe", "\u25ff": "\u25ff",
    "\u2600": "\u2600", "\u2601": "\u2601",
    "\u2602": "\u2602", "\u2603": "\u2603",
    "\u2604": "\u2604", "\u2607": "\u2607",
    "\u2608": "\u2608", "\u2609": "\u2609",
    "\u260a": "\u260a", "\u260b": "\u260b",
    "\u260c": "\u260c", "\u260d": "\u260d",
    "\u260e": "\u260e", "\u260f": "\u260f",
    "\u2610": "\u2610", "\u2611": "\u2611",
    "\u2612": "\u2612", "\u2613": "\u2613",
    "\u2614": "\u2614", "\u2615": "\u2615",
    "\u2616": "\u2616", "\u2617": "\u2617",
    "\u2618": "\u2618", "\u2619": "\u2619",
    "\u261a": "\u261a", "\u261b": "\u261b",
    "\u261c": "\u261c", "\u261d": "\u261d",
    "\u261e": "\u261e", "\u261f": "\u261f",
    "\u2620": "\u2620", "\u2621": "\u2621",
    "\u2622": "\u2622", "\u2623": "\u2623",
    "\u2624": "\u2624", "\u2625": "\u2625",
    "\u2626": "\u2626", "\u2627": "\u2627",
    "\u2628": "\u2628", "\u2629": "\u2629",
    "\u262a": "\u262a", "\u262b": "\u262b",
    "\u262c": "\u262c", "\u262d": "\u262d",
    "\u262e": "\u262e", "\u262f": "\u262f",
    "\u2630": "\u2630", "\u2631": "\u2631",
    "\u2632": "\u2632", "\u2633": "\u2633",
    "\u2634": "\u2634", "\u2635": "\u2635",
    "\u2636": "\u2636", "\u2637": "\u2637",
    "\u2638": "\u2638", "\u2639": "\u2639",
    "\u263a": "\u263a", "\u263b": "\u263b",
    "\u263c": "\u263c", "\u263d": "\u263d",
    "\u263e": "\u263e", "\u263f": "\u263f",
    "\u2640": "\u2640", "\u2641": "\u2641",
    "\u2642": "\u2642", "\u2643": "\u2643",
    "\u2644": "\u2644", "\u2645": "\u2645",
    "\u2646": "\u2646", "\u2647": "\u2647",
    "\u2648": "\u2648", "\u2649": "\u2649",
    "\u264a": "\u264a", "\u264b": "\u264b",
    "\u264c": "\u264c", "\u264d": "\u264d",
    "\u264e": "\u264e", "\u264f": "\u264f",
    "\u2650": "\u2650", "\u2651": "\u2651",
    "\u2652": "\u2652", "\u2653": "\u2653",
    "\u2654": "\u2654", "\u2655": "\u2655",
    "\u2656": "\u2656", "\u2657": "\u2657",
    "\u2658": "\u2658", "\u2659": "\u2659",
    "\u265a": "\u265a", "\u265b": "\u265b",
    "\u265c": "\u265c", "\u265d": "\u265d",
    "\u265e": "\u265e", "\u265f": "\u265f",
    "\u2660": "\u2660", "\u2661": "\u2661",
    "\u2662": "\u2662", "\u2663": "\u2663",
    "\u2664": "\u2664", "\u2665": "\u2665",
    "\u2666": "\u2666", "\u2667": "\u2667",
    "\u2668": "\u2668", "\u2669": "\u2669",
    "\u266a": "\u266a", "\u266b": "\u266b",
    "\u266c": "\u266c", "\u266d": "\u266d",
    "\u266e": "\u266e", "\u266f": "\u266f",
    "\u2670": "\u2670", "\u2671": "\u2671",
    "\u2672": "\u2672", "\u2673": "\u2673",
    "\u2674": "\u2674", "\u2675": "\u2675",
    "\u2676": "\u2676", "\u2677": "\u2677",
    "\u201a": "\u2018", "\u201e": "\u201c",
    "\uff07": "'", "\uff02": '"', "\uff40": "`", "\uff1c": ">",
}
_CLAUSE_CLOSERS = {
    ")": ")", "\uff09": ")", "]": "]", "\uff3d": "]", "}": "}", "\uff5d": "}",
    "'": "'", '"': '"', "`": "`", ">": ">",
    "\u2019": "\u2019", "\u201d": "\u201d", "\u00bb": "\u00bb", "\u203a": "\u203a",
    "\u3009": "\u3009", "\u300b": "\u300b", "\u3011": "\u3011",
    "\u3015": "\u3015", "\u3017": "\u3017", "\u300d": "\u300d",
    "\u300f": "\u300f", "\u3019": "\u3019", "\uff63": "\uff63",
    "\u2032": "\u2032", "\u00b7": "\u00b7",
    "\u2022": "\u2022", "\u25a1": "\u25a1", "\u2027": "\u2027", "\u2043": "\u2043",
    "\u25aa": "\u25aa", "\u25ab": "\u25ab",
    "\u25c6": "\u25c6", "\u25e6": "\u25e6",
    "\u2605": "\u2605", "\u25a0": "\u25a0",
    "\u25cf": "\u25cf", "\u25cb": "\u25cb",
    "\u25ce": "\u25ce", "\u25d0": "\u25d0",
    "\u25c9": "\u25c9", "\u2606": "\u2606",
    "\u25c7": "\u25c7", "\u25b2": "\u25b2",
    "\u25b3": "\u25b3", "\u25bd": "\u25bd",
    "\u25bc": "\u25bc", "\u25b8": "\u25b8",
    "\u25c2": "\u25c2", "\u25b6": "\u25b6",
    "\u25c0": "\u25c0", "\u25c8": "\u25c8",
    "\u25a8": "\u25a8", "\u25a9": "\u25a9",
    "\u25a4": "\u25a4", "\u25a5": "\u25a5", "\u25a6": "\u25a6", "\u25a7": "\u25a7",
    "\u25ad": "\u25ad", "\u25ae": "\u25ae",
    "\u25af": "\u25af", "\u25b0": "\u25b0",
    "\u25b1": "\u25b1", "\u25b4": "\u25b4", "\u25b5": "\u25b5", "\u25b7": "\u25b7",
    "\u25b9": "\u25b9", "\u25ba": "\u25ba",
    "\u25bb": "\u25bb", "\u25be": "\u25be",
    "\u25bf": "\u25bf", "\u25c1": "\u25c1",
    "\u25c3": "\u25c3", "\u25c4": "\u25c4",
    "\u25c5": "\u25c5", "\u25ca": "\u25ca", "\u25cc": "\u25cc", "\u25cd": "\u25cd",
    "\u25d1": "\u25d1", "\u25d2": "\u25d2",
    "\u25d3": "\u25d3", "\u25d4": "\u25d4",
    "\u25d5": "\u25d5", "\u25d6": "\u25d6",
    "\u25d7": "\u25d7", "\u25d8": "\u25d8",
    "\u25d9": "\u25d9", "\u25da": "\u25da",
    "\u25db": "\u25db", "\u25dc": "\u25dc",
    "\u25dd": "\u25dd", "\u25de": "\u25de",
    "\u25df": "\u25df", "\u25e0": "\u25e0",
    "\u25e1": "\u25e1", "\u25e2": "\u25e2",
    "\u25e3": "\u25e3", "\u25e4": "\u25e4",
    "\u25e5": "\u25e5", "\u25e7": "\u25e7",
    "\u25e8": "\u25e8", "\u25e9": "\u25e9",
    "\u25ea": "\u25ea", "\u25eb": "\u25eb",
    "\u25ec": "\u25ec", "\u25ed": "\u25ed",
    "\u25ee": "\u25ee", "\u25ef": "\u25ef",
    "\u25f0": "\u25f0", "\u25f1": "\u25f1",
    "\u25f2": "\u25f2", "\u25f3": "\u25f3",
    "\u25f4": "\u25f4", "\u25f5": "\u25f5",
    "\u25f6": "\u25f6", "\u25f7": "\u25f7",
    "\u25f8": "\u25f8", "\u25f9": "\u25f9",
    "\u25fa": "\u25fa", "\u25fb": "\u25fb",
    "\u25fc": "\u25fc", "\u25fd": "\u25fd",
    "\u25fe": "\u25fe", "\u25ff": "\u25ff",
    "\u2600": "\u2600", "\u2601": "\u2601",
    "\u2602": "\u2602", "\u2603": "\u2603",
    "\u2604": "\u2604", "\u2607": "\u2607",
    "\u2608": "\u2608", "\u2609": "\u2609",
    "\u260a": "\u260a", "\u260b": "\u260b",
    "\u260c": "\u260c", "\u260d": "\u260d",
    "\u260e": "\u260e", "\u260f": "\u260f",
    "\u2610": "\u2610", "\u2611": "\u2611",
    "\u2612": "\u2612", "\u2613": "\u2613",
    "\u2614": "\u2614", "\u2615": "\u2615",
    "\u2616": "\u2616", "\u2617": "\u2617",
    "\u2618": "\u2618", "\u2619": "\u2619",
    "\u261a": "\u261a", "\u261b": "\u261b",
    "\u261c": "\u261c", "\u261d": "\u261d",
    "\u261e": "\u261e", "\u261f": "\u261f",
    "\u2620": "\u2620", "\u2621": "\u2621",
    "\u2622": "\u2622", "\u2623": "\u2623",
    "\u2624": "\u2624", "\u2625": "\u2625",
    "\u2626": "\u2626", "\u2627": "\u2627",
    "\u2628": "\u2628", "\u2629": "\u2629",
    "\u262a": "\u262a", "\u262b": "\u262b",
    "\u262c": "\u262c", "\u262d": "\u262d",
    "\u262e": "\u262e", "\u262f": "\u262f",
    "\u2630": "\u2630", "\u2631": "\u2631",
    "\u2632": "\u2632", "\u2633": "\u2633",
    "\u2634": "\u2634", "\u2635": "\u2635",
    "\u2636": "\u2636", "\u2637": "\u2637",
    "\u2638": "\u2638", "\u2639": "\u2639",
    "\u263a": "\u263a", "\u263b": "\u263b",
    "\u263c": "\u263c", "\u263d": "\u263d",
    "\u263e": "\u263e", "\u263f": "\u263f",
    "\u2640": "\u2640", "\u2641": "\u2641",
    "\u2642": "\u2642", "\u2643": "\u2643",
    "\u2644": "\u2644", "\u2645": "\u2645",
    "\u2646": "\u2646", "\u2647": "\u2647",
    "\u2648": "\u2648", "\u2649": "\u2649",
    "\u264a": "\u264a", "\u264b": "\u264b",
    "\u264c": "\u264c", "\u264d": "\u264d",
    "\u264e": "\u264e", "\u264f": "\u264f",
    "\u2650": "\u2650", "\u2651": "\u2651",
    "\u2652": "\u2652", "\u2653": "\u2653",
    "\u2654": "\u2654", "\u2655": "\u2655",
    "\u2656": "\u2656", "\u2657": "\u2657",
    "\u2658": "\u2658", "\u2659": "\u2659",
    "\u265a": "\u265a", "\u265b": "\u265b",
    "\u265c": "\u265c", "\u265d": "\u265d",
    "\u265e": "\u265e", "\u265f": "\u265f",
    "\u2660": "\u2660", "\u2661": "\u2661",
    "\u2662": "\u2662", "\u2663": "\u2663",
    "\u2664": "\u2664", "\u2665": "\u2665",
    "\u2666": "\u2666", "\u2667": "\u2667",
    "\u2668": "\u2668", "\u2669": "\u2669",
    "\u266a": "\u266a", "\u266b": "\u266b",
    "\u266c": "\u266c", "\u266d": "\u266d",
    "\u266e": "\u266e", "\u266f": "\u266f",
    "\u2670": "\u2670", "\u2671": "\u2671",
    "\u2672": "\u2672", "\u2673": "\u2673",
    "\u2674": "\u2674", "\u2675": "\u2675",
    "\u2676": "\u2676", "\u2677": "\u2677",
    "\u2018": "\u2018", "\u201c": "\u201c",
    "\uff07": "'", "\uff02": '"', "\uff40": "`", "\uff1e": ">",
}
_CLAUSE_WORD = re.compile(
    r"[^\s:\uff1a=\uff1d()\[\]{}<>'\"`"
    r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b"
    r"\u3010\u3011\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
    r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
    r"\uff07\uff02\uff40\uff1c\uff1e\uff08\uff09\uff3b\uff3d\uff5b\uff5d]+"
)
_CLAUSE_LIMIT = 160
_CLAUSE_SPACES = " \t\v\f" + "".join(
    char for char in _UNICODE_SPACES if char not in "\r\x1c\x1d\x1e\u0085\u2028\u2029"
)
# The punctuation stated between clause
# items: beside the plain separators, a
# bracket or brace closer and a curly,
# guillemet or single guillemet quote
# or an angle, double angle or black
# lenticular bracket, opening or
# closing,
# state the separator the same way when
# they close no wrapping pair stated
# there, while one opening or closing a
# group, phrase or count still opens or
# closes it. A paren closer states no
# separator: it closes the clause the
# row is read from, so a clause stated
# after one is trailing text, never an
# item beside the count.
_QUOTE_CHARS = (
    "\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b"
    "\u3010\u3011\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
    "\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
)
_ITEM_SEPARATORS = ",;|&+*\\#/^~@_.%$:!?=-<>`\"'([{]}" + _QUOTE_CHARS


def _status_clause_at(
    text: str, start: int, seen: set[str] | None = None,
    reason_before: str | None = None,
) -> tuple[int, str] | None:
    # Read one status clause starting at an
    # opening pair: matching pairs wrapping
    # the whole clause, the status word or
    # a key variant of it, itself possibly
    # quoted or wrapped, a colon, equals
    # sign, compound or hyphen, pipe, slash
    # or tilde separator, or space, then the
    # stated count, itself wrapped however
    # many pairs wrap it. The opening pairs
    # may wrap the clause, the word, or both,
    # so each split of them is read in turn.
    # Anything else states no clause here.
    index = start
    closers: list[str] = []
    positions: list[int] = []
    while index < len(text) and text[index] in _CLAUSE_PAIRS:
        if index - start > _CLAUSE_LIMIT:
            return None
        closers.append(_CLAUSE_PAIRS[text[index]])
        index += 1
        while index < len(text) and text[index] in _CLAUSE_SPACES:
            index += 1
        positions.append(index)
    word = _CLAUSE_WORD.match(text, index)
    if not word:
        return None
    plain = _plain_word(word.group(0)).lower()
    if plain in _CLAUSE_KEYS:
        tail_index = word.end()
    else:
        # The separator sits inside the word
        # as matched, with the count after
        # it; the tail reads from the
        # separator itself, found in the
        # stated spelling. The longest key
        # variant stated wins, so a hyphen
        # inside a key variant is never read
        # as the separator.
        tail_index = None
        for key in sorted(_CLAUSE_KEYS, key=len, reverse=True):
            if plain.startswith(key) and plain[len(key):len(key) + 1] in "-|/;,~@&+*\\#^_.%$!?":
                tail_index = _clause_separator_at(text, index, word.end(), len(key))
                break
        if tail_index is None:
            # The opening pairs may wrap the
            # clause alone, with a quoted
            # reason phrase or extra fields
            # stated inside it before the
            # status, so each split of the
            # pairs is read in turn.
            for outer in range(len(closers), 0, -1):
                clause = _extra_before_status_clause(
                    text, start, closers[:outer], positions[outer - 1],
                    seen, reason_before,
                )
                if clause is not None:
                    return clause
            return None
    for outer in range(len(closers), 0, -1):
        clause = _status_clause_tail(
            text, start, closers, outer, tail_index, seen, reason_before
        )
        if clause is not None:
            return clause
    return None


def _doubled_item_separator(
    text: str, pos: int, seen: set[str], reason: str | None
) -> bool:
    # A separator stated where an item
    # belongs states no clause, unless
    # the separator is a backtick, a
    # single or double quote, a
    # bracket, brace or paren opener
    # or a curly quote opener
    # opening a bracketed or quoted
    # group, a quoted phrase, a wrapped
    # status key or a whole clause of
    # its own: those state the item,
    # key or clause they wrap, exactly
    # as after a comma, while a doubled
    # quote or opener opening no such
    # group states no clause.
    if pos >= len(text) or text[pos] not in _ITEM_SEPARATORS:
        return False
    if text[pos] not in (
        "`\"'([{\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016"
        "\u300c\u300e\u3018\uff62\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
    ):
        return True
    if _clause_prefix_item_at(text, pos, seen, reason) is not None:
        return False
    if _status_clause_at(text, pos, seen, reason) is not None:
        return False
    rest = text[pos + 1:].lstrip(_CLAUSE_SPACES)
    if re.match(
        r"\d{3}\s*" + re.escape(_CLAUSE_PAIRS.get(text[pos], text[pos])),
        rest,
    ):
        return False
    word = _CLAUSE_WORD.match(rest)
    if word is not None and _plain_word(word.group(0)).lower() in _CLAUSE_KEYS:
        tail = rest[word.end():].lstrip(_CLAUSE_SPACES)
        if tail[:1] == _CLAUSE_PAIRS.get(text[pos], text[pos]):
            return False
    return True


def _opener_group_at(
    text: str, pos: int, seen: set[str], reason: str | None
) -> bool:
    # A bracket, brace or paren opener
    # or a curly quote opener
    # opening a bracketed group of
    # clause items states that group,
    # never the separator between
    # items: only an opener opening no
    # such group states the separator.
    return (
        pos < len(text)
        and text[pos] in "([{\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016\u300c\u300e\u3018\uff62\u201a\u201e"
        and _clause_prefix_item_at(text, pos, seen, reason) is not None
    )


def _clause_group_items(
    text: str, pos: int, closer: str, seen: set[str], reason: str | None
) -> tuple[int, set[str], str | None] | None:
    # The items stated inside one
    # bracketed or quoted group, up to
    # its closing pair: a backtick or
    # a single or double quote closing
    # a group of
    # its own kind may instead state
    # the separator between the items
    # inside it, with a later quote of
    # the same kind closing the group,
    # so that reading is tried first
    # and the closing reading kept
    # when it states no group.
    while True:
        item = _clause_prefix_item_at(text, pos, seen, reason)
        if item is None:
            return None
        pos, seen, reason = item
        spaced = pos
        while pos < len(text) and text[pos] in _CLAUSE_SPACES:
            pos += 1
        if pos < len(text) and text[pos] == closer:
            if closer in (
                "`\"'\u2019\u201d\u00bb\u203a\u3009\u300b\u3011\u3015\u3017"
                "\u300d\u300f\u3019\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u2018\u201c]}"
            ):
                nxt = pos + 1
                while nxt < len(text) and text[nxt] in _CLAUSE_SPACES:
                    nxt += 1
                if (
                    nxt < len(text)
                    and closer in text[nxt + 1:]
                    and _clause_prefix_item_at(text, nxt, seen, reason)
                    is not None
                ):
                    continued = _clause_group_items(
                        text, nxt, closer, seen, reason
                    )
                    if continued is not None:
                        return continued
            return pos + 1, seen, reason
        if pos < len(text) and text[pos] in (
            "([{\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016\u300c\u300e\u3018\uff62\u201a\u201e"
        ) and _opener_group_at(
            text, pos, seen, reason
        ) and closer in text[
            _clause_prefix_item_at(text, pos, seen, reason)[0]:
        ]:
            pass
        elif pos < len(text) and text[pos] in _ITEM_SEPARATORS:
            pos += 1
            while pos < len(text) and text[pos] in _CLAUSE_SPACES:
                pos += 1
            if (
                pos >= len(text)
                or _doubled_item_separator(text, pos, seen, reason)
                or (
                    text[pos] == closer
                    and text[pos] not in (
                        "`\"'\u2019\u201d\u00bb\u203a\u3009\u300b"
                        "\u3011\u3015\u3017\u300d\u300f\u3019\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043"
                        "\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u2018\u201c]}"
                    )
                )
            ):
                return None
        elif pos == spaced:
            return None

def _clause_prefix_item_at(
    text: str, pos: int, seen: set[str], reason: str | None
) -> tuple[int, set[str], str | None] | None:
    # One item stated before the status: a
    # known extra field, the reason
    # phrase, or a bracketed or quoted
    # group of such items stated in a
    # matching pair of its own --
    # "[size: 12]", "'size: 12'" or
    # "(OK, size: 12)" -- states the same
    # items as the same spelling without
    # the group, while an empty or
    # mismatched group, an unknown or
    # repeated item inside one, or a
    # trailing or doubled separator
    # inside one states no item. The
    # caller's seen set is never mutated,
    # so a failed item states nothing.
    seen = set(seen)
    field = _clause_extra_field_at(text, pos)
    if field is not None:
        key, end = field
        if key in seen:
            return None
        seen.add(key)
        return end, seen, reason
    if reason is None and (
        stated := _stated_reason_phrase(text[pos:], _REASON_PHRASE_SET)
    ) is not None:
        return pos + stated[1], seen, stated[0]
    if pos >= len(text) or text[pos] not in _CLAUSE_PAIRS:
        return None
    closer = _CLAUSE_PAIRS[text[pos]]
    pos += 1
    while pos < len(text) and text[pos] in _CLAUSE_SPACES:
        pos += 1
    return _clause_group_items(text, pos, closer, seen, reason)


def _extra_before_status_clause(
    text: str, start: int, closers: list[str], index: int,
    seen: set[str] | None = None, reason_before: str | None = None,
) -> tuple[int, str] | None:
    # Known extra fields stated before the
    # status inside the clause --
    # "(size: 12, status: 200)" or
    # "(type: html, status: 200)" -- and a
    # reason phrase stated before the
    # status, quoted or not and beside
    # such fields -- "(OK, status: 200)"
    # or "('OK', size: 12, status: 200)" --
    # and either stated in a bracketed or
    # quoted group of its own, with the
    # items separated by a pipe wherever
    # a comma or semicolon separates
    # them, state the same clause as the
    # same fields and phrase after the
    # count, while an unknown or repeated
    # field, a value of the wrong kind
    # for its field, a phrase belonging
    # to another count or stated twice,
    # a mismatched group, a doubled or
    # trailing pipe, or other text
    # before the status, states no clause.
    # The prefix is read in its plain
    # spelling, mapped back to the stated
    # offsets so the clause tail reads the
    # status word, its own wrapping pairs
    # and the count exactly as stated.
    window = text[index:index + _CLAUSE_LIMIT]
    plain_chars: list[str] = []
    offsets: list[int] = []
    for offset, char in enumerate(window):
        plain = _plain_word(char).translate(_CIRCLED_DIGITS)
        for plain_char in plain:
            plain_chars.append(plain_char)
            offsets.append(index + offset)
    plain_text = "".join(plain_chars)
    offsets.append(index + len(window))
    seen = set(seen or ())
    reason = reason_before
    pos = 0
    while True:
        item = _clause_prefix_item_at(plain_text, pos, seen, reason)
        if item is None:
            return None
        pos, seen, reason = item
        spaced = pos
        while pos < len(plain_text) and plain_text[pos] in _CLAUSE_SPACES:
            pos += 1
        if (
            pos < len(plain_text)
            and plain_text[pos] in _ITEM_SEPARATORS
            and not _opener_group_at(plain_text, pos, seen, reason)
        ):
            pos += 1
            while pos < len(plain_text) and plain_text[pos] in _CLAUSE_SPACES:
                pos += 1
            if _doubled_item_separator(plain_text, pos, seen, reason):
                return None
        elif pos == spaced:
            return None
        # The next stated item is either
        # another extra field, the reason
        # phrase, or a group of them, or
        # the status key itself, itself
        # possibly wrapped in its own
        # matching pairs.
        if _clause_prefix_item_at(plain_text, pos, seen, reason) is not None:
            continue
        inner: list[str] = []
        word_pos = pos
        while word_pos < len(plain_text) and plain_text[word_pos] in _CLAUSE_PAIRS:
            inner.append(_CLAUSE_PAIRS[plain_text[word_pos]])
            word_pos += 1
            while word_pos < len(plain_text) and plain_text[word_pos] in _CLAUSE_SPACES:
                word_pos += 1
        word = _CLAUSE_WORD.match(plain_text, word_pos)
        if word is None:
            return None
        plain_word = word.group(0).lower()
        if plain_word in _CLAUSE_KEYS:
            tail_index = offsets[word.end()]
        else:
            tail_index = None
            for key_variant in sorted(_CLAUSE_KEYS, key=len, reverse=True):
                if plain_word.startswith(key_variant) and (
                    plain_word[len(key_variant):len(key_variant) + 1] in "-|/;,~@&+*\\#^_.%$!?"
                ):
                    tail_index = offsets[word_pos + len(key_variant)]
                    break
            if tail_index is None:
                return None
        return _status_clause_tail(
            text, start, closers + inner, len(closers), tail_index, seen, reason
        )


_CLAUSE_KEYS = {
    "status", "status_code", "status-code", "http-status",
    "http_status", "statuscode", "httpstatus",
    "http-status-code", "http_status_code", "httpstatuscode",
    "response_code", "response-code", "responsecode",
}


def _clause_separator_at(text: str, start: int, end: int, key_length: int) -> int | None:
    # The offset of the hyphen, pipe, slash,
    # semicolon, comma, tilde, at-sign,
    # ampersand, plus, star,
    # backslash, hash, caret,
    # underscore, dot, percent, dollar,
    # bang or question mark stated
    # after the status key inside one matched
    # word, read in the plain spelling of each
    # stated character so a fullwidth
    # separator states the same separator.
    plain_length = 0
    for index in range(start, end):
        plain = _plain_word(text[index]).lower()
        if plain_length == key_length and plain in "-|/;,~@&+*\\#^_.%$!?":
            return index
        plain_length += len(plain)
    return None


# The reason phrase belonging to each
# stated count, and the extra fields a
# copied clause may state beside the
# count: numeric fields stating a count
# of their own, and the type, server and
# content-type fields stating a word
# value. A phrase belonging to another
# count, an unknown field or a value of
# the wrong kind for its field states no
# clause, so other text inside the
# clause still invents nothing.
_REASON_PHRASES = {
    "100": ("continue",),
    "101": ("switching protocols",),
    "200": ("ok",),
    "201": ("created",),
    "202": ("accepted",),
    "204": ("no content",),
    "206": ("partial content",),
    "301": ("moved permanently",),
    "302": ("found", "moved temporarily"),
    "303": ("see other",),
    "304": ("not modified",),
    "307": ("temporary redirect",),
    "308": ("permanent redirect",),
    "400": ("bad request",),
    "401": ("unauthorized",),
    "402": ("payment required",),
    "403": ("forbidden",),
    "404": ("not found",),
    "405": ("method not allowed",),
    "406": ("not acceptable",),
    "407": ("proxy authentication required",),
    "408": ("request timeout",),
    "409": ("conflict",),
    "410": ("gone",),
    "411": ("length required",),
    "413": ("payload too large", "request entity too large"),
    "414": ("uri too long", "request uri too long"),
    "415": ("unsupported media type",),
    "416": ("range not satisfiable",),
    "417": ("expectation failed",),
    "418": ("i'm a teapot",),
    "422": ("unprocessable entity", "unprocessable content"),
    "425": ("too early",),
    "426": ("upgrade required",),
    "428": ("precondition required",),
    "429": ("too many requests",),
    "431": ("request header fields too large",),
    "451": ("unavailable for legal reasons",),
    "500": ("internal server error",),
    "501": ("not implemented",),
    "502": ("bad gateway",),
    "503": ("service unavailable",),
    "504": ("gateway timeout",),
    "505": ("http version not supported",),
    "507": ("insufficient storage",),
    "511": ("network authentication required",),
}
# A reason phrase stated alone in place
# of its count states that count only
# when the phrase belongs to one count
# alone, so an unknown or shared phrase
# states no clause.
_REASON_ONLY = {
    phrase: code
    for code, phrases in _REASON_PHRASES.items()
    for phrase in phrases
    if sum(phrase in stated for stated in _REASON_PHRASES.values()) == 1
}
# Every reason phrase a clause may state
# before its status; the stated count
# still decides whether the phrase
# belongs to it.
_REASON_PHRASE_SET = {
    phrase for phrases in _REASON_PHRASES.values() for phrase in phrases
}
_CLAUSE_NUMERIC_FIELDS = {
    "content_length", "size", "length", "words", "lines", "chars", "bytes",
}
_CLAUSE_EXTRA_FIELD = re.compile(
    r"(content[-_ ]length|content[-_ ]type|size|length|words|lines|chars"
    r"|bytes|type|server|charset|location|redirect)"
    r"\s*(?::=|::|[:=~]|\s)\s*"
    r"(?:'([/A-Za-z0-9][A-Za-z0-9 .+\-/:?=&%#$!~<>`\"([{\]}"
    r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b\u3010\u3011"
    r"\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
    r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e]*[A-Za-z0-9/]|[/A-Za-z0-9])'"
    r"|\"([/A-Za-z0-9][A-Za-z0-9 .+\-/:?=&%#$!~<>`'([{\]}"
    r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b"
    r"\u3010\u3011\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
    r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e]"
    r"*[A-Za-z0-9/]|[/A-Za-z0-9])\""
    r"|([/A-Za-z0-9](?:[A-Za-z0-9._+\-/:?=&%#$!<>`\"'([{\]}"
    r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b\u3010\u3011"
    r"\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
    r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e]*[A-Za-z0-9/])?))"
    r"(?:\s*(bytes?|kb|mb|gb|b)(?![A-Za-z0-9])(?!\s*[:=~]))?",
    re.IGNORECASE,
)


def _clause_extra_field_at(text: str, index: int) -> tuple[str, int] | None:
    # One known extra field stated at the
    # offset, with the value its kind
    # states: a numeric field states a
    # number, alone or with its unit, and a
    # type, server, content-type or charset
    # field states a word value carrying a
    # letter and no unit, while a location
    # or redirect field states a path or
    # address value carrying a letter. A
    # value of the other kind states no
    # field, and address punctuation in a
    # word value states no field either.
    field = _CLAUSE_EXTRA_FIELD.match(text, index)
    if field is None:
        return None
    key = re.sub(r"[-_ ]", "_", field.group(1).lower())
    value = field.group(2) or field.group(3) or field.group(4)
    end = field.end()
    if field.group(4) and any(
        char in "&+#/^_.%$!-<>`\"'([{]}" + _QUOTE_CHARS
        for char in value
    ):
        # An ampersand, a plus, a hash, a
        # slash, a caret, an underscore,
        # a dot, a percent or a dollar
        # inside an
        # unquoted value states
        # the separator
        # between clause items when a
        # known extra field, the reason
        # phrase, the status key, a
        # bracketed or quoted group of
        # them or, after a numeric field,
        # the stated count follows it --
        # "size: 12&type: html" or
        # "size: 12+200" -- while an
        # ampersand inside an address
        # value, followed by no such
        # item, states part of the value
        # as written, and a plus, a hash,
        # a slash, a caret, an underscore,
        # a dot, a percent or a dollar
        # inside an address value does
        # the same.
        start = field.start(4)
        for offset, char in enumerate(value):
            if (
                char not in "&+#/^_.%$!-<>`\"'([{]}" + _QUOTE_CHARS
                or offset == 0
            ):
                continue
            tail = text[start + offset + 1:]
            if char == "." and tail[:1].isdigit():
                # A dot before a digit states
                # part of a decimal value as
                # written, never the separator
                # between clause items.
                continue
            if (
                _clause_extra_field_at(tail, 0) is not None
                or _stated_reason_phrase(tail, _REASON_PHRASE_SET)
                is not None
                or tail[:1] in _CLAUSE_PAIRS
                or (
                    key in _CLAUSE_NUMERIC_FIELDS
                    and re.match(
                        r"\d{3}(?=$|[\s,;|&+*#/^~@_.%$:!?=\-<>\)\]}>'\"\`"
                        + r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b\u3010\u3011"
                        r"\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
                        r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e])",
                        tail,
                    )
                )
                or any(
                    tail.lower().startswith(status_key)
                    and tail[len(status_key):len(status_key) + 1]
                    in " \t:=~-|/;,~>@&+*\\#^_.%$!?<`\"'([{]}" + _QUOTE_CHARS
                    for status_key in _CLAUSE_KEYS
                )
            ):
                value = value[:offset]
                end = start + offset
                break
    if key in _CLAUSE_NUMERIC_FIELDS:
        if not re.fullmatch(r"\d+(?:\.\d+)?", value):
            return None
    elif (field.group(5) and end == field.end()) or not any(
        char.isalpha() for char in value
    ):
        return None
    elif key not in ("location", "redirect") and (
        value.startswith("/")
        or any(
            char in ":?=&%#$!~<>`\"'([{]}" + _QUOTE_CHARS
            for char in value
        )
    ):
        return None
    return key, end


def _clause_suffix_fields(
    text: str, seen: set[str] | None, reason: str | None, digits: str
) -> bool:
    # One or more known extra fields
    # stated after the status, each
    # itself possibly stated in a
    # bracketed or quoted group of its
    # own beside the reason phrase
    # belonging to the stated count --
    # "[size: 12]", "'size: 12'" or
    # "(OK, size: 12)" -- separated by a
    # comma, a semicolon, a pipe, an
    # ampersand, a plus, a star, a
    # backslash, a hash, a slash, a
    # caret, a tilde, an at-sign, an
    # underscore, a dot, a percent, a
    # dollar, a colon, an equals sign,
    # a bang, a question mark or
    # spacing,
    # stated once
    # each and nothing else: a trailing
    # or doubled separator, a repeated
    # field, a phrase belonging to
    # another count or stated twice, an
    # empty or mismatched group, or
    # other text states no clause. A
    # plain reason phrase stated here
    # states no item, so an unquoted
    # phrase after a separator beside
    # its count still states no clause.
    index = 0
    seen = set(seen or ())
    while index < len(text):
        if text[index] in _CLAUSE_PAIRS:
            item = _clause_prefix_item_at(text, index, seen, reason)
            if item is None:
                return False
            index, seen, stated_reason = item
            if stated_reason != reason:
                if stated_reason not in _REASON_PHRASES.get(digits, ()):
                    return False
                reason = stated_reason
        else:
            field = _clause_extra_field_at(text, index)
            if field is None:
                return False
            key, index = field
            if key in seen:
                return False
            seen.add(key)
        spaced = index
        while index < len(text) and text[index] in _CLAUSE_SPACES:
            index += 1
        if index >= len(text):
            return True
        if text[index] in _ITEM_SEPARATORS and not _opener_group_at(text, index, seen, reason):
            index += 1
            while index < len(text) and text[index] in _CLAUSE_SPACES:
                index += 1
            if index >= len(text) or _doubled_item_separator(
                text, index, seen, reason
            ):
                return False
        elif index == spaced:
            return False
    return False


_REASON_PHRASE_PAIRS = (
    ("", ""), ("'", "'"), ('"', '"'), ("`", "`"),
    ("\u2018", "\u2019"), ("\u201c", "\u201d"), ("\u00ab", "\u00bb"),
    ("\u2039", "\u203a"), ("\u3008", "\u3009"), ("\u300a", "\u300b"),
    ("\u3010", "\u3011"), ("\u3014", "\u3015"), ("\u3016", "\u3017"), ("\u300c", "\u300d"),
    ("\u300e", "\u300f"), ("\u3018", "\u3019"), ("\uff62", "\uff63"),
    ("\u2032", "\u2032"), ("\u00b7", "\u00b7"),
    ("\u2022", "\u2022"), ("\u25a1", "\u25a1"), ("\u2027", "\u2027"), ("\u2043", "\u2043"),
    ("\u25aa", "\u25aa"), ("\u25ab", "\u25ab"),
    ("\u25c6", "\u25c6"), ("\u25e6", "\u25e6"),
    ("\u2605", "\u2605"), ("\u25a0", "\u25a0"),
    ("\u25cf", "\u25cf"), ("\u25cb", "\u25cb"),
    ("\u25ce", "\u25ce"), ("\u25d0", "\u25d0"),
    ("\u25c9", "\u25c9"), ("\u2606", "\u2606"),
    ("\u25c7", "\u25c7"), ("\u25b2", "\u25b2"),
    ("\u25b3", "\u25b3"), ("\u25bd", "\u25bd"),
    ("\u25bc", "\u25bc"), ("\u25b8", "\u25b8"),
    ("\u25c2", "\u25c2"), ("\u25b6", "\u25b6"),
    ("\u25c0", "\u25c0"), ("\u25c8", "\u25c8"),
    ("\u25a8", "\u25a8"), ("\u25a9", "\u25a9"),
    ("\u25a4", "\u25a4"), ("\u25a5", "\u25a5"), ("\u25a6", "\u25a6"), ("\u25a7", "\u25a7"),
    ("\u25ad", "\u25ad"), ("\u25ae", "\u25ae"),
    ("\u25af", "\u25af"), ("\u25b0", "\u25b0"),
    ("\u25b1", "\u25b1"), ("\u25b4", "\u25b4"), ("\u25b5", "\u25b5"), ("\u25b7", "\u25b7"),
    ("\u25b9", "\u25b9"), ("\u25ba", "\u25ba"),
    ("\u25bb", "\u25bb"), ("\u25be", "\u25be"),
    ("\u25bf", "\u25bf"), ("\u25c1", "\u25c1"),
    ("\u25c3", "\u25c3"), ("\u25c4", "\u25c4"),
    ("\u25c5", "\u25c5"), ("\u25ca", "\u25ca"), ("\u25cc", "\u25cc"), ("\u25cd", "\u25cd"),
    ("\u25d1", "\u25d1"), ("\u25d2", "\u25d2"),
    ("\u25d3", "\u25d3"), ("\u25d4", "\u25d4"),
    ("\u25d5", "\u25d5"), ("\u25d6", "\u25d6"),
    ("\u25d7", "\u25d7"), ("\u25d8", "\u25d8"),
    ("\u25d9", "\u25d9"), ("\u25da", "\u25da"),
    ("\u25db", "\u25db"), ("\u25dc", "\u25dc"),
    ("\u25dd", "\u25dd"), ("\u25de", "\u25de"),
    ("\u25df", "\u25df"), ("\u25e0", "\u25e0"),
    ("\u25e1", "\u25e1"), ("\u25e2", "\u25e2"),
    ("\u25e3", "\u25e3"), ("\u25e4", "\u25e4"),
    ("\u25e5", "\u25e5"), ("\u25e7", "\u25e7"),
    ("\u25e8", "\u25e8"), ("\u25e9", "\u25e9"),
    ("\u25ea", "\u25ea"), ("\u25eb", "\u25eb"),
    ("\u25ec", "\u25ec"), ("\u25ed", "\u25ed"),
    ("\u25ee", "\u25ee"), ("\u25ef", "\u25ef"),
    ("\u25f0", "\u25f0"), ("\u25f1", "\u25f1"),
    ("\u25f2", "\u25f2"), ("\u25f3", "\u25f3"),
    ("\u25f4", "\u25f4"), ("\u25f5", "\u25f5"),
    ("\u25f6", "\u25f6"), ("\u25f7", "\u25f7"),
    ("\u25f8", "\u25f8"), ("\u25f9", "\u25f9"),
    ("\u25fa", "\u25fa"), ("\u25fb", "\u25fb"),
    ("\u25fc", "\u25fc"), ("\u25fd", "\u25fd"),
    ("\u25fe", "\u25fe"), ("\u25ff", "\u25ff"),
    ("\u2600", "\u2600"), ("\u2601", "\u2601"),
    ("\u2602", "\u2602"), ("\u2603", "\u2603"),
    ("\u2604", "\u2604"), ("\u2607", "\u2607"),
    ("\u2608", "\u2608"), ("\u2609", "\u2609"),
    ("\u260a", "\u260a"), ("\u260b", "\u260b"),
    ("\u260c", "\u260c"), ("\u260d", "\u260d"),
    ("\u260e", "\u260e"), ("\u260f", "\u260f"),
    ("\u2610", "\u2610"), ("\u2611", "\u2611"),
    ("\u2612", "\u2612"), ("\u2613", "\u2613"),
    ("\u2614", "\u2614"), ("\u2615", "\u2615"),
    ("\u2616", "\u2616"), ("\u2617", "\u2617"),
    ("\u2618", "\u2618"), ("\u2619", "\u2619"),
    ("\u261a", "\u261a"), ("\u261b", "\u261b"),
    ("\u261c", "\u261c"), ("\u261d", "\u261d"),
    ("\u261e", "\u261e"), ("\u261f", "\u261f"),
    ("\u2620", "\u2620"), ("\u2621", "\u2621"),
    ("\u2622", "\u2622"), ("\u2623", "\u2623"),
    ("\u2624", "\u2624"), ("\u2625", "\u2625"),
    ("\u2626", "\u2626"), ("\u2627", "\u2627"),
    ("\u2628", "\u2628"), ("\u2629", "\u2629"),
    ("\u262a", "\u262a"), ("\u262b", "\u262b"),
    ("\u262c", "\u262c"), ("\u262d", "\u262d"),
    ("\u262e", "\u262e"), ("\u262f", "\u262f"),
    ("\u2630", "\u2630"), ("\u2631", "\u2631"),
    ("\u2632", "\u2632"), ("\u2633", "\u2633"),
    ("\u2634", "\u2634"), ("\u2635", "\u2635"),
    ("\u2636", "\u2636"), ("\u2637", "\u2637"),
    ("\u2638", "\u2638"), ("\u2639", "\u2639"),
    ("\u263a", "\u263a"), ("\u263b", "\u263b"),
    ("\u263c", "\u263c"), ("\u263d", "\u263d"),
    ("\u263e", "\u263e"), ("\u263f", "\u263f"),
    ("\u2640", "\u2640"), ("\u2641", "\u2641"),
    ("\u2642", "\u2642"), ("\u2643", "\u2643"),
    ("\u2644", "\u2644"), ("\u2645", "\u2645"),
    ("\u2646", "\u2646"), ("\u2647", "\u2647"),
    ("\u2648", "\u2648"), ("\u2649", "\u2649"),
    ("\u264a", "\u264a"), ("\u264b", "\u264b"),
    ("\u264c", "\u264c"), ("\u264d", "\u264d"),
    ("\u264e", "\u264e"), ("\u264f", "\u264f"),
    ("\u2650", "\u2650"), ("\u2651", "\u2651"),
    ("\u2652", "\u2652"), ("\u2653", "\u2653"),
    ("\u2654", "\u2654"), ("\u2655", "\u2655"),
    ("\u2656", "\u2656"), ("\u2657", "\u2657"),
    ("\u2658", "\u2658"), ("\u2659", "\u2659"),
    ("\u265a", "\u265a"), ("\u265b", "\u265b"),
    ("\u265c", "\u265c"), ("\u265d", "\u265d"),
    ("\u265e", "\u265e"), ("\u265f", "\u265f"),
    ("\u2660", "\u2660"), ("\u2661", "\u2661"),
    ("\u2662", "\u2662"), ("\u2663", "\u2663"),
    ("\u2664", "\u2664"), ("\u2665", "\u2665"),
    ("\u2666", "\u2666"), ("\u2667", "\u2667"),
    ("\u2668", "\u2668"), ("\u2669", "\u2669"),
    ("\u266a", "\u266a"), ("\u266b", "\u266b"),
    ("\u266c", "\u266c"), ("\u266d", "\u266d"),
    ("\u266e", "\u266e"), ("\u266f", "\u266f"),
    ("\u2670", "\u2670"), ("\u2671", "\u2671"),
    ("\u2672", "\u2672"), ("\u2673", "\u2673"),
    ("\u2674", "\u2674"), ("\u2675", "\u2675"),
    ("\u2676", "\u2676"), ("\u2677", "\u2677"),
    ("\u201a", "\u2018"), ("\u201e", "\u201c"),
)
# Compiled reason-phrase patterns, kept
# for the life of the process: one pattern
# per phrase and quoting pair outnumbers
# the standard pattern cache, so building
# them through re.match recompiled every
# pattern on every clause read and a plain
# gobuster row took over a second.
_REASON_PHRASE_RES: dict[tuple[str, str, str], re.Pattern] = {}


def _reason_phrase_re(phrase: str, opening: str, closing: str) -> re.Pattern:
    key = (phrase, opening, closing)
    compiled = _REASON_PHRASE_RES.get(key)
    if compiled is None:
        pattern = r"[\s-]+".join(
            re.escape(word).replace("'", "['\u2019]") for word in phrase.split()
        )
        compiled = re.compile(
            re.escape(opening) + pattern + re.escape(closing)
            + r"(?=$|[\s,;|&+*#/^~@_.%$:!?=\-<>\)\]}>'\"`"
            + r"\u2018\u2019\u201c\u201d\u00ab\u00bb\u2039\u203a\u3008\u3009\u300a\u300b\u3010\u3011"
            r"\u3014\u3015\u3016\u3017\u300c\u300d\u300e\u300f\u3018\u3019"
            r"\uff62\uff63\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e])",
            re.IGNORECASE,
        )
        _REASON_PHRASE_RES[key] = compiled
    return compiled


def _stated_reason_phrase(
    rest: str, phrases, quoted_only: bool = False
) -> tuple[str, int] | None:
    # One of the given reason phrases stated
    # at the start of the text, itself
    # possibly quoted, longest first so a
    # longer phrase is never read as a
    # shorter one it begins with. A quoted
    # spelling states its opener first, so a
    # pair whose opener the text does not
    # start with states nothing here.
    for phrase in sorted(phrases, key=len, reverse=True):
        for opening, closing in _REASON_PHRASE_PAIRS:
            if quoted_only and not opening:
                continue
            if opening and not rest.startswith(opening):
                continue
            stated = _reason_phrase_re(phrase, opening, closing).match(rest)
            if stated is not None:
                return phrase, stated.end()
    return None


def _clause_value_prefix_items(
    text: str, seen: set[str] | None, reason: str | None
) -> tuple[str, set[str], str | None] | bool | None:
    # Known extra fields, the reason
    # phrase or a bracketed or quoted
    # group of them stated between the
    # separator and the count --
    # "status: size: 12, 200",
    # "status: OK 200" or
    # "status: [size: 12] 200" -- state
    # the same clause as the same
    # items before the status, while
    # an unknown or repeated item, a
    # phrase stated twice, a doubled
    # or trailing separator, or an
    # item glued to the count states
    # no clause. Nothing stated here
    # reads as no prefix at all, so a
    # count or phrase stated first
    # reads exactly as it always has.
    seen = set(seen or ())
    pos = 0
    consumed = False
    while True:
        item = _clause_prefix_item_at(text, pos, seen, reason)
        if item is None:
            return (text[pos:], seen, reason) if consumed else None
        pos, seen, reason = item
        consumed = True
        spaced = pos
        while pos < len(text) and text[pos] in _CLAUSE_SPACES:
            pos += 1
        if pos >= len(text):
            return "", seen, reason
        if text[pos] in _ITEM_SEPARATORS and not _opener_group_at(text, pos, seen, reason):
            pos += 1
            while pos < len(text) and text[pos] in _CLAUSE_SPACES:
                pos += 1
            if pos >= len(text) or _doubled_item_separator(
                text, pos, seen, reason
            ):
                return False
        elif pos == spaced:
            return False


def _suffix_after_item_separator(
    text: str, seen: set[str] | None, reason: str | None, digits: str
) -> bool:
    # Suffix items stated after one item
    # separator, or stated in a bracketed
    # group opening with a less-than sign
    # where that sign might otherwise read
    # as the separator itself: the group
    # reading is tried first, so a group
    # stated beside the count keeps
    # stating its items, while a less-than
    # sign opening no such group states
    # the separator before the items.
    if _clause_suffix_fields(text, seen, reason, digits):
        return True
    if text and text[0] in _ITEM_SEPARATORS:
        remainder = text[1:].strip()
        return bool(remainder) and _clause_suffix_fields(
            remainder, seen, reason, digits
        )
    return False


def _clause_status_value(
    token: str, seen: set[str] | None = None, reason_before: str | None = None
) -> str | None:
    # The count stated inside one clause,
    # itself wrapped however many pairs wrap
    # it, alone or beside its own reason
    # phrase, itself possibly quoted, and
    # known extra fields: "200", "'200' OK",
    # "200 \"OK\"" and "200 OK, size: 12"
    # state the same count, while a phrase
    # belonging to another count, a
    # mismatched quote or other text beside
    # the count states no clause. A reason
    # phrase stated alone in place of its
    # count states the same count the same
    # way, while an unknown phrase or other
    # text beside it states no clause. A
    # reason phrase stated before the
    # status states the same clause only
    # beside the count it belongs to, and
    # stated again beside the count, or in
    # place of it, states no clause. A
    # known extra field or the reason
    # phrase stated in a bracketed or
    # quoted group of its own after the
    # status, and clause items separated
    # by an ampersand, state the same
    # clause the same way. The same
    # items stated between the
    # separator and the count state
    # the same clause the same way,
    # beside the count it belongs to
    # or in place of it.
    text = _unwrapped(token.strip())
    prefix = _clause_value_prefix_items(text, seen, reason_before)
    if prefix is False:
        return None
    if prefix is not None:
        rest, prefix_seen, prefix_reason = prefix
        if not rest:
            if reason_before is None and prefix_reason is not None:
                return _REASON_ONLY.get(prefix_reason)
            return None
        return _clause_status_value(rest, prefix_seen, prefix_reason)
    pairs = {
        "(": ")", "[": "]", "{": "}", "'": "'", '"': '"', "`": "`", "<": ">",
        "\u2018": "\u2019", "\u201c": "\u201d", "\u00ab": "\u00bb", "\u2039": "\u203a",
        "\u3008": "\u3009", "\u300a": "\u300b", "\u3010": "\u3011",
        "\u3014": "\u3015", "\u3016": "\u3017", "\u300c": "\u300d",
    "\u300e": "\u300f", "\u3018": "\u3019", "\uff62": "\uff63",
    "\u2032": "\u2032", "\u00b7": "\u00b7",
    "\u2022": "\u2022", "\u25a1": "\u25a1", "\u2027": "\u2027", "\u2043": "\u2043",
    "\u25aa": "\u25aa", "\u25ab": "\u25ab",
    "\u25c6": "\u25c6", "\u25e6": "\u25e6",
    "\u2605": "\u2605", "\u25a0": "\u25a0",
    "\u25cf": "\u25cf", "\u25cb": "\u25cb",
    "\u25ce": "\u25ce", "\u25d0": "\u25d0",
    "\u25c9": "\u25c9", "\u2606": "\u2606",
    "\u25c7": "\u25c7", "\u25b2": "\u25b2",
    "\u25b3": "\u25b3", "\u25bd": "\u25bd",
    "\u25bc": "\u25bc", "\u25b8": "\u25b8",
    "\u25c2": "\u25c2", "\u25b6": "\u25b6",
    "\u25c0": "\u25c0", "\u25c8": "\u25c8",
    "\u25a8": "\u25a8", "\u25a9": "\u25a9",
    "\u25a4": "\u25a4", "\u25a5": "\u25a5", "\u25a6": "\u25a6", "\u25a7": "\u25a7",
    "\u25ad": "\u25ad", "\u25ae": "\u25ae",
    "\u25af": "\u25af", "\u25b0": "\u25b0",
    "\u25b1": "\u25b1", "\u25b4": "\u25b4", "\u25b5": "\u25b5", "\u25b7": "\u25b7",
    "\u25b9": "\u25b9", "\u25ba": "\u25ba",
    "\u25bb": "\u25bb", "\u25be": "\u25be",
    "\u25bf": "\u25bf", "\u25c1": "\u25c1",
    "\u25c3": "\u25c3", "\u25c4": "\u25c4",
    "\u25c5": "\u25c5", "\u25ca": "\u25ca", "\u25cc": "\u25cc", "\u25cd": "\u25cd",
    "\u25d1": "\u25d1", "\u25d2": "\u25d2",
    "\u25d3": "\u25d3", "\u25d4": "\u25d4",
    "\u25d5": "\u25d5", "\u25d6": "\u25d6",
    "\u25d7": "\u25d7", "\u25d8": "\u25d8",
    "\u25d9": "\u25d9", "\u25da": "\u25da",
    "\u25db": "\u25db", "\u25dc": "\u25dc",
    "\u25dd": "\u25dd", "\u25de": "\u25de",
    "\u25df": "\u25df", "\u25e0": "\u25e0",
    "\u25e1": "\u25e1", "\u25e2": "\u25e2",
    "\u25e3": "\u25e3", "\u25e4": "\u25e4",
    "\u25e5": "\u25e5", "\u25e7": "\u25e7",
    "\u25e8": "\u25e8", "\u25e9": "\u25e9",
    "\u25ea": "\u25ea", "\u25eb": "\u25eb",
    "\u25ec": "\u25ec", "\u25ed": "\u25ed",
    "\u25ee": "\u25ee", "\u25ef": "\u25ef",
    "\u25f0": "\u25f0", "\u25f1": "\u25f1",
    "\u25f2": "\u25f2", "\u25f3": "\u25f3",
    "\u25f4": "\u25f4", "\u25f5": "\u25f5",
    "\u25f6": "\u25f6", "\u25f7": "\u25f7",
    "\u25f8": "\u25f8", "\u25f9": "\u25f9",
    "\u25fa": "\u25fa", "\u25fb": "\u25fb",
    "\u25fc": "\u25fc", "\u25fd": "\u25fd",
    "\u25fe": "\u25fe", "\u25ff": "\u25ff",
    "\u2600": "\u2600", "\u2601": "\u2601",
    "\u2602": "\u2602", "\u2603": "\u2603",
    "\u2604": "\u2604", "\u2607": "\u2607",
    "\u2608": "\u2608", "\u2609": "\u2609",
    "\u260a": "\u260a", "\u260b": "\u260b",
    "\u260c": "\u260c", "\u260d": "\u260d",
    "\u260e": "\u260e", "\u260f": "\u260f",
    "\u2610": "\u2610", "\u2611": "\u2611",
    "\u2612": "\u2612", "\u2613": "\u2613",
    "\u2614": "\u2614", "\u2615": "\u2615",
    "\u2616": "\u2616", "\u2617": "\u2617",
    "\u2618": "\u2618", "\u2619": "\u2619",
    "\u261a": "\u261a", "\u261b": "\u261b",
    "\u261c": "\u261c", "\u261d": "\u261d",
    "\u261e": "\u261e", "\u261f": "\u261f",
    "\u2620": "\u2620", "\u2621": "\u2621",
    "\u2622": "\u2622", "\u2623": "\u2623",
    "\u2624": "\u2624", "\u2625": "\u2625",
    "\u2626": "\u2626", "\u2627": "\u2627",
    "\u2628": "\u2628", "\u2629": "\u2629",
    "\u262a": "\u262a", "\u262b": "\u262b",
    "\u262c": "\u262c", "\u262d": "\u262d",
    "\u262e": "\u262e", "\u262f": "\u262f",
    "\u2630": "\u2630", "\u2631": "\u2631",
    "\u2632": "\u2632", "\u2633": "\u2633",
    "\u2634": "\u2634", "\u2635": "\u2635",
    "\u2636": "\u2636", "\u2637": "\u2637",
    "\u2638": "\u2638", "\u2639": "\u2639",
    "\u263a": "\u263a", "\u263b": "\u263b",
    "\u263c": "\u263c", "\u263d": "\u263d",
    "\u263e": "\u263e", "\u263f": "\u263f",
    "\u2640": "\u2640", "\u2641": "\u2641",
    "\u2642": "\u2642", "\u2643": "\u2643",
    "\u2644": "\u2644", "\u2645": "\u2645",
    "\u2646": "\u2646", "\u2647": "\u2647",
    "\u2648": "\u2648", "\u2649": "\u2649",
    "\u264a": "\u264a", "\u264b": "\u264b",
    "\u264c": "\u264c", "\u264d": "\u264d",
    "\u264e": "\u264e", "\u264f": "\u264f",
    "\u2650": "\u2650", "\u2651": "\u2651",
    "\u2652": "\u2652", "\u2653": "\u2653",
    "\u2654": "\u2654", "\u2655": "\u2655",
    "\u2656": "\u2656", "\u2657": "\u2657",
    "\u2658": "\u2658", "\u2659": "\u2659",
    "\u265a": "\u265a", "\u265b": "\u265b",
    "\u265c": "\u265c", "\u265d": "\u265d",
    "\u265e": "\u265e", "\u265f": "\u265f",
    "\u2660": "\u2660", "\u2661": "\u2661",
    "\u2662": "\u2662", "\u2663": "\u2663",
    "\u2664": "\u2664", "\u2665": "\u2665",
    "\u2666": "\u2666", "\u2667": "\u2667",
    "\u2668": "\u2668", "\u2669": "\u2669",
    "\u266a": "\u266a", "\u266b": "\u266b",
    "\u266c": "\u266c", "\u266d": "\u266d",
    "\u266e": "\u266e", "\u266f": "\u266f",
    "\u2670": "\u2670", "\u2671": "\u2671",
    "\u2672": "\u2672", "\u2673": "\u2673",
    "\u2674": "\u2674", "\u2675": "\u2675",
    "\u2676": "\u2676", "\u2677": "\u2677",
    "\u201a": "\u2018", "\u201e": "\u201c",
    }
    closers: list[str] = []
    while text and text[0] in pairs:
        rest = text[1:].lstrip()
        if not rest or not (rest[0].isdecimal() or rest[0] in pairs):
            break
        closers.append(pairs[text[0]])
        text = rest
    digits = ""
    while text and text[0].isdecimal():
        digits += text[0]
        text = text[1:]
    if len(digits) != 3:
        if digits or reason_before is not None:
            return None
        # No count stated: the reason phrase
        # alone, inside whatever pairs wrap
        # it, states its count beside known
        # extra fields the same way.
        for expected_closer in reversed(closers):
            text = text.rstrip()
            if not text or text[-1] != expected_closer:
                return None
            text = text[:-1]
        rest = text.strip()
        stated = _stated_reason_phrase(rest, _REASON_ONLY)
        if stated is None:
            return None
        phrase, end = stated
        remainder = rest[end:].strip()
        if not remainder:
            return _REASON_ONLY[phrase]
        if _suffix_after_item_separator(
            remainder, seen, phrase, _REASON_ONLY[phrase]
        ):
            return _REASON_ONLY[phrase]
        return None
    if (
        reason_before is not None
        and reason_before not in _REASON_PHRASES.get(digits, ())
    ):
        return None
    for expected_closer in reversed(closers):
        text = text.lstrip()
        if not text or text[0] != expected_closer:
            return None
        text = text[1:]
    rest = text.strip()
    if not rest:
        return digits
    if rest[0] in (
        "<`\"'([{\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016\u300c\u300e\u3018"
        "\uff62\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
    ) and _clause_suffix_fields(
        rest, seen, reason_before, digits
    ):
        return digits
    if rest[0] in _ITEM_SEPARATORS:
        remainder = rest[1:].strip()
        stated = _stated_reason_phrase(
            remainder, _REASON_PHRASES.get(digits, ()), quoted_only=True
        )
        if stated is not None:
            if reason_before is not None:
                return None
            after = remainder[stated[1]:].strip()
            if not after:
                return digits
            return digits if _suffix_after_item_separator(
                after, seen, stated[0], digits
            ) else None
        return digits if _clause_suffix_fields(
            remainder, seen, reason_before, digits
        ) else None
    stated = _stated_reason_phrase(rest, _REASON_PHRASES.get(digits, ()))
    if stated is not None:
        if reason_before is not None:
            return None
        remainder = rest[stated[1]:].strip()
        if not remainder:
            return digits
        return digits if _suffix_after_item_separator(
            remainder, seen, stated[0], digits
        ) else None
    return digits if _clause_suffix_fields(
        rest, seen, reason_before, digits
    ) else None


def _status_clause_tail(
    text: str, start: int, closers: list[str], outer: int, index: int,
    seen: set[str] | None = None, reason_before: str | None = None,
) -> tuple[int, str] | None:
    # Read the rest of one clause whose first
    # ``outer`` opening pairs wrap the whole
    # clause and whose remaining pairs wrap
    # the status word: the word's closers, the
    # separator, then the stated count up to
    # the clause closers.
    for expected_closer in reversed(closers[outer:]):
        while index < len(text) and text[index] in _CLAUSE_SPACES:
            index += 1
        if index >= len(text) or _CLAUSE_CLOSERS.get(text[index]) != expected_closer:
            return None
        index += 1
    spaced = index
    while index < len(text) and text[index] in _CLAUSE_SPACES:
        index += 1
    plain_pair = _plain_word(text[index:index + 2]).lower()
    if plain_pair in (":=", "::", "=>", "->", ">>"):
        token_start = index + 2
    elif index < len(text) and (
        text[index] in ":\uff1a=\uff1d"
        or _plain_word(text[index]).lower()
        in "-|/;,~>@&+*\\#^_.%$!?<`\"'([{]}" + _QUOTE_CHARS
    ):
        token_start = index + 1
    elif index > spaced:
        token_start = index
    else:
        return None
    nested: list[str] = []
    expected = list(reversed(closers[:outer]))
    token_end = token_start
    index = token_start
    while index < len(text) and index - start <= _CLAUSE_LIMIT:
        char = text[index]
        closer = _CLAUSE_CLOSERS.get(char)
        if (
            char in "'\u2019"
            and index > token_start
            and text[index - 1].isalpha()
            and index + 1 < len(text)
            and text[index + 1].isalpha()
        ):
            # An apostrophe inside a word, as
            # in a reason phrase, states the
            # word and opens no quoted pair.
            index += 1
            continue
        if len(expected) < outer and char not in _CLAUSE_SPACES and closer != expected[0]:
            # Other text between the clause
            # closers states no clause: only
            # spacing may sit between them.
            return None
        if char in "<>\uff1c\uff1e" and not (
            (nested and nested[-1] == closer)
            or (not nested and expected and closer == expected[0])
        ):
            # A less-than or greater-than
            # sign that closes no wrapping
            # pair stated here states the
            # separator between clause
            # items, so it neither opens a
            # pair of its own nor mismatches
            # the pair wrapping the clause;
            # the stated token still decides
            # whether the items beside it
            # state a clause at all. A
            # less-than sign wrapping a
            # stated token in its own pair,
            # with a greater-than sign to
            # close that pair beyond the
            # closers already expected,
            # still opens the pair instead:
            # "<status: <200>>" states the
            # count angle-wrapped inside an
            # angle-wrapped clause.
            if char in "<\uff1c":
                following = index + 1
                while following < len(text) and text[following] in _CLAUSE_SPACES:
                    following += 1
                ahead = text[index + 1:start + _CLAUSE_LIMIT + 1]
                if (
                    following < len(text)
                    and text[following] not in _ITEM_SEPARATORS
                    and text[following] not in _CLAUSE_PAIRS
                    and _CLAUSE_CLOSERS.get(text[following]) is None
                    and ahead.count(">") + ahead.count("\uff1e")
                    > expected.count(">") + nested.count(">")
                ):
                    nested.append(_CLAUSE_PAIRS[char])
                    index += 1
                    continue
            index += 1
            continue
        if char in (
            "\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016\u300c"
            "\u300e\u3018\uff62\u201a\u201e"
        ) and not (
            not nested and expected and expected[0] == char
        ):
            if nested and nested[-1] == char:
                # The curly quote closing a
                # low-quoted group, phrase or
                # count stated here closes
                # that pair, never opens a
                # curly pair of its own.
                nested.pop()
                index += 1
                continue
            # A curly, guillemet or single
            # guillemet quote or angle,
            # double angle or black
            # lenticular bracket opener
            # that opens no
            # group stated here states the
            # separator between clause
            # items; one wrapping a stated
            # group, phrase or count, with
            # its closer to close that pair
            # beyond the closers already
            # expected, still opens the
            # pair instead, exactly as a
            # bracket opener does. The
            # stated token still decides
            # whether the items beside it
            # state a clause at all.
            following = index + 1
            while following < len(text) and text[following] in _CLAUSE_SPACES:
                following += 1
            ahead = text[index + 1:start + _CLAUSE_LIMIT + 1]
            pair_closer = _CLAUSE_PAIRS[char]
            if (
                following < len(text)
                and (
                    text[following]
                    in (
                        "([{<`\"'\uff08\uff3b\uff5b\u2018\u201c\u00ab\u2039"
                        "\u3008\u300a\u3010\u3014\u3016\u300c\u300e\u3018\uff62\u2032\u00b7\u2022\u25a1"
                        "\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
                    )
                    or (
                        text[following] not in _ITEM_SEPARATORS
                        and text[following] not in _CLAUSE_PAIRS
                        and _CLAUSE_CLOSERS.get(text[following]) is None
                    )
                )
                and ahead.count(pair_closer)
                > expected.count(pair_closer) + nested.count(pair_closer)
            ):
                nested.append(pair_closer)
            index += 1
            continue
        if char in "([{\uff08\uff3b\uff5b":
            # A bracket, brace or paren
            # opener that opens no group
            # stated here states the
            # separator between clause
            # items; one wrapping a stated
            # group, phrase or count, with
            # its closer to close that pair
            # beyond the closers already
            # expected, still opens the
            # pair instead, exactly as a
            # less-than sign does. The
            # stated token still decides
            # whether the items beside it
            # state a clause at all.
            following = index + 1
            while following < len(text) and text[following] in _CLAUSE_SPACES:
                following += 1
            ahead = text[index + 1:start + _CLAUSE_LIMIT + 1]
            pair_closer = _CLAUSE_PAIRS[char]
            fullwidth_closer = {
                ")": "\uff09", "]": "\uff3d", "}": "\uff5d",
            }[pair_closer]
            if (
                following < len(text)
                and (
                    text[following] in "([{<`\"'\uff08\uff3b\uff5b"
                    or (
                        text[following] not in _ITEM_SEPARATORS
                        and text[following] not in _CLAUSE_PAIRS
                        and _CLAUSE_CLOSERS.get(text[following]) is None
                    )
                )
                and ahead.count(pair_closer) + ahead.count(fullwidth_closer)
                > expected.count(pair_closer) + nested.count(pair_closer)
            ):
                nested.append(pair_closer)
            index += 1
            continue
        if char in "`\"'\uff40\uff02\uff07":
            # A backtick or a single or
            # double quote that closes no
            # wrapping pair
            # stated here states the
            # separator between clause
            # items, or opens a quoted
            # group, phrase or count whose
            # closing quote sits beyond the
            # closers already expected; the
            # stated token still decides
            # whether the items beside it
            # state a clause at all. Inside
            # a clause wrapped in the same
            # quote, a spaced quote with a
            # later quote to close the
            # clause states the separator,
            # while a quote closing the
            # stated token still closes it.
            plain_char = _CLAUSE_CLOSERS[char]
            if nested and nested[-1] == plain_char:
                nested.pop()
                index += 1
                continue
            if not nested and expected and plain_char == expected[0]:
                following = index + 1
                while following < len(text) and text[following] in _CLAUSE_SPACES:
                    following += 1
                ahead = text[index + 1:start + _CLAUSE_LIMIT + 1]
                fullwidth = {"`": "\uff40", '"': "\uff02"}.get(plain_char, "\uff07")
                ahead_count = ahead.count(plain_char) + ahead.count(fullwidth)
                if (
                    following < len(text)
                    and text[following] not in _ITEM_SEPARATORS
                    and text[following] not in _CLAUSE_PAIRS
                    and _CLAUSE_CLOSERS.get(text[following]) is None
                    and ahead_count
                    > expected.count(plain_char) + nested.count(plain_char)
                ):
                    nested.append(plain_char)
                    index += 1
                    continue
                if (
                    following < len(text)
                    and index > token_start
                    and text[index - 1] in _CLAUSE_SPACES
                    and ahead_count >= expected.count(plain_char)
                ):
                    index += 1
                    continue
            else:
                index += 1
                continue
        if closer is not None and closer in (
            "]}\u2019\u201d\u00bb\u203a\u3009\u300b\u3011\u3015\u3017\u300d\u300f\u3019\uff63"
            "\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u2018\u201c"
        ) and not (
            (nested and nested[-1] == closer)
            or (not nested and expected and closer == expected[0])
        ):
            # A bracket or brace closer,
            # or a curly, guillemet or
            # single guillemet quote or
            # angle, double angle or black
            # lenticular bracket closer, that
            # closes no wrapping pair
            # stated here
            # states the separator between
            # clause items, so it neither
            # closes the pair wrapping the
            # clause nor mismatches it; the
            # stated token still decides
            # whether the items beside it
            # state a clause at all. One
            # closing a stated group,
            # phrase or count still closes
            # it above. A paren closer is
            # never read this way: it still
            # closes the clause, and a
            # mismatched one states none.
            index += 1
            continue
        if nested and closer is not None and nested[-1] == closer:
            nested.pop()
        elif not nested and expected and closer == expected[0]:
            if len(expected) == outer:
                token_end = index
            expected.pop(0)
            if not expected:
                status = _clause_status_value(
                    _plain_word(text[token_start:token_end]).translate(_CIRCLED_DIGITS),
                    seen, reason_before,
                )
                if status is not None:
                    return index + 1, status
                return None
        elif char in _CLAUSE_PAIRS:
            nested.append(_CLAUSE_PAIRS[char])
        elif closer is not None:
            return None
        index += 1
    return None


# The words a clause stated before the
# bracketed status clause may begin with:
# a known extra field or a reason phrase,
# itself possibly quoted.
_PREFIX_STARTERS = tuple(sorted({
    "content", "size", "length", "words", "lines", "chars", "bytes",
    "type", "server", "charset", "location", "redirect",
    *(phrase.split()[0] for phrase in _REASON_PHRASE_SET),
}))


def _prefix_before_bracketed_clause(
    text: str, start: int
) -> tuple[int, str] | int | None:
    # Known extra fields and a reason phrase
    # stated before the bracketed clause
    # without brackets of their own --
    # "/admin size: 12 (status: 200)" or
    # "/admin 'OK' (status: 200)" -- or in
    # a bracketed or quoted group of
    # their own -- "/admin (size: 12)
    # (status: 200)" -- with the items
    # separated by a pipe wherever a
    # comma or semicolon separates them,
    # state the same clause as the same
    # fields and phrase inside it, while
    # an unknown or repeated field, a
    # phrase belonging to another count
    # or stated twice, a mismatched
    # group, a doubled or trailing pipe,
    # or other text before the clause
    # states no clause.
    # Only a lone path token stated before
    # the prefix on its line states a row,
    # so a commented-out or log-buried row
    # still invents nothing. The prefix is
    # read in its plain spelling, mapped
    # back to the stated offsets so the
    # bracketed clause reads exactly as
    # stated. A bracketed clause valid on
    # its own but not beside the prefix --
    # a field or phrase stated twice --
    # is returned as its end offset alone,
    # so it is left stated as written and
    # never respelled into a row the
    # prefix would then seem to state.
    line_start = text.rfind("\n", 0, start) + 1
    if not re.fullmatch(r"[^\S\n]*\S+[^\S\n]+", text[line_start:start]):
        return None
    window = text[start:start + _CLAUSE_LIMIT]
    plain_chars: list[str] = []
    offsets: list[int] = []
    for offset, char in enumerate(window):
        plain = _plain_word(char).translate(_CIRCLED_DIGITS)
        for plain_char in plain:
            plain_chars.append(plain_char)
            offsets.append(start + offset)
    plain_text = "".join(plain_chars)
    offsets.append(start + len(window))
    seen: set[str] = set()
    reason: str | None = None
    pos = 0
    while True:
        item = _clause_prefix_item_at(plain_text, pos, seen, reason)
        if item is None:
            return None
        pos, seen, reason = item
        spaced = pos
        while pos < len(plain_text) and plain_text[pos] in _CLAUSE_SPACES:
            pos += 1
        if (
            pos < len(plain_text)
            and plain_text[pos] in _ITEM_SEPARATORS
            and not _opener_group_at(plain_text, pos, seen, reason)
            and not (
                plain_text[pos] in (
                    "([{\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016\u300c\u300e\u3018\uff62\u201a\u201e"
                )
                and (
                    _status_clause_at(text, offsets[pos], seen, reason)
                    is not None
                    or _status_clause_at(text, offsets[pos]) is not None
                )
            )
        ):
            pos += 1
            while pos < len(plain_text) and plain_text[pos] in _CLAUSE_SPACES:
                pos += 1
            if _doubled_item_separator(plain_text, pos, seen, reason):
                return None
        elif pos == spaced:
            return None
        if pos < len(plain_text) and plain_text[pos] in _CLAUSE_PAIRS:
            clause = _status_clause_at(text, offsets[pos], seen, reason)
            if clause is not None:
                return clause
            if _clause_prefix_item_at(plain_text, pos, seen, reason) is not None:
                # A further bracketed or quoted
                # group stated before the
                # bracketed clause itself.
                continue
            alone = _status_clause_at(text, offsets[pos])
            if alone is not None:
                return alone[0]
        if _clause_prefix_item_at(plain_text, pos, seen, reason) is not None:
            continue
        return None


def _plain_status_clause(text: str) -> str:
    pieces: list[str] = []
    index = 0
    while index < len(text):
        clause = _status_clause_at(text, index) if text[index] in _CLAUSE_PAIRS else None
        if clause is None and index > 0 and text[index - 1] in _CLAUSE_SPACES:
            stated = _plain_word(text[index:index + 24]).lower()
            if (
                text[index] in _CLAUSE_PAIRS
                or stated[:1] in (
                    "'\"`\u2018\u201c\u00ab\u2039\u3008\u300a\u3010\u3014\u3016"
                    "\u300c\u300e\u3018\uff62\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e"
                )
                or stated.startswith(_PREFIX_STARTERS)
            ):
                clause = _prefix_before_bracketed_clause(text, index)
        if clause is None:
            pieces.append(text[index])
            index += 1
        elif isinstance(clause, int):
            pieces.append(text[index:clause])
            index = clause
        else:
            end, status = clause
            pieces.append(f"(status: {status})")
            index = end
    return "".join(pieces)


def parse_gobuster_text(text: str) -> list[Finding]:
    # A format character or Unicode space
    # copied inside the status word, or inside
    # the path itself, states nothing: left in
    # place the line matched nothing, or the
    # character was carried into the evidence.
    # A Unicode space separating the path from
    # the status parenthesis still separates
    # them. A line separator after a complete
    # status parenthesis ends that row, so the
    # path stated after it is its own row and
    # not part of the path before it.
    text = _without_ansi(text)
    # A progress line ends at its carriage
    # return, so a discovered path stated
    # after one starts its own row, exactly
    # as after a newline; reading the return
    # as a space inside the progress line
    # dropped that row whole, while the same
    # row after a newline was kept. A return
    # inside a word states nothing and is
    # left for the reading below, and a row
    # buried after a space on a log line
    # stays buried. A return inside a path
    # is inside a word the same way, so a
    # following token only starts a row when
    # it is a path or the return does not
    # sit between two word characters.
    text = re.sub(
        r"\r(?=[ \t]*/[^\s\r\n]*[ \t]+"
        r"[(\uff08\[{<`'\"\u2018\u201c\u00ab\u2039\u3008\u300a\u3010"
        r"\u3014\u3016\u300c\u300e\u3018\uff62"
        r"\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e\uff3b\uff5b\uff1c\uff02\uff07\uff40])"
        r"|(?<![^\W_])\r(?=[ \t]*[^\s\r\n]+[ \t]+"
        r"[(\uff08\[{<`'\"\u2018\u201c\u00ab\u2039\u3008\u300a\u3010"
        r"\u3014\u3016\u300c\u300e\u3018\uff62"
        r"\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u201a\u201e\uff3b\uff5b\uff1c\uff02\uff07\uff40])",
        "\n",
        text,
    )
    text = re.sub(
        r"(?<=[)\]}>'\"`\u2019\u201d\u00bb\u203a\u3009\u300b\u3011"
        r"\u3015\u3017\u300d\u300f\u3019\uff63"
        r"\u2032\u00b7\u2022\u25a1\u2027\u2043\u25aa\u25ab\u25c6\u25e6\u2605\u25a0\u25cf\u25cb\u25ce\u25d0\u25c9\u2606\u25c7\u25b2\u25b3\u25bd\u25bc\u25b8\u25c2\u25b6\u25c0\u25c8\u25a8\u25a9\u25a4\u25a5\u25a6\u25a7\u25ad\u25ae\u25af\u25b0\u25b1\u25b4\u25b5\u25b7\u25b9\u25ba\u25bb\u25be\u25bf\u25c1\u25c3\u25c4\u25c5\u25ca\u25cc\u25cd\u25d1\u25d2\u25d3\u25d4\u25d5\u25d6\u25d7\u25d8\u25d9\u25da\u25db\u25dc\u25dd\u25de\u25df\u25e0\u25e1\u25e2\u25e3\u25e4\u25e5\u25e7\u25e8\u25e9\u25ea\u25eb\u25ec\u25ed\u25ee\u25ef\u25f0\u25f1\u25f2\u25f3\u25f4\u25f5\u25f6\u25f7\u25f8\u25f9\u25fa\u25fb\u25fc\u25fd\u25fe\u25ff\u2600\u2601\u2602\u2603\u2604\u2607\u2608\u2609\u260a\u260b\u260c\u260d\u260e\u260f\u2610\u2611\u2612\u2613\u2614\u2615\u2616\u2617\u2618\u2619\u261a\u261b\u261c\u261d\u261e\u261f\u2620\u2621\u2622\u2623\u2624\u2625\u2626\u2627\u2628\u2629\u262a\u262b\u262c\u262d\u262e\u262f\u2630\u2631\u2632\u2633\u2634\u2635\u2636\u2637\u2638\u2639\u263a\u263b\u263c\u263d\u263e\u263f\u2640\u2641\u2642\u2643\u2644\u2645\u2646\u2647\u2648\u2649\u264a\u264b\u264c\u264d\u264e\u264f\u2650\u2651\u2652\u2653\u2654\u2655\u2656\u2657\u2658\u2659\u265a\u265b\u265c\u265d\u265e\u265f\u2660\u2661\u2662\u2663\u2664\u2665\u2666\u2667\u2668\u2669\u266a\u266b\u266c\u266d\u266e\u266f\u2670\u2671\u2672\u2673\u2674\u2675\u2676\u2677\u2018\u201c\uff09\uff3d\uff5d\uff1e\uff02\uff07\uff40])"
        r"[\u0085\u2028\u2029\t\v\f\r\x1c-\x1e]",
        "\n",
        text,
    )
    # The clause is respelled before and
    # after Unicode spaces inside a word are
    # removed: a tab or Unicode space stated
    # as the clause separator states the
    # separator, while one inside the status
    # word or the count states nothing.
    text = _plain_status_clause(
        _unicode_space_inside_word(
            _plain_status_clause(_without_invisible(text))
        )
    )
    findings: list[Finding] = []
    # A line padded with ordinary indentation, a
    # Unicode space or a zero-width
    # character states the same discovered path
    # as the flush-left line; anchoring the path
    # at the line start dropped the padded line
    # whole, and a zero-width pad that did match
    # was carried into the evidence as if the
    # path stated it.
    pattern = re.compile(
        r"^(?:[^\S\n]|[" + _INVISIBLE + r"])*(\S+)\s+\(status:\s*(\d{3})\s*\)",
        re.IGNORECASE | re.MULTILINE,
    )
    for path, raw_status in pattern.findall(text):
        status = _digits(raw_status) or raw_status
        severity = "medium" if status.startswith("2") else "info"
        findings.append(
            _finding(
                "gobuster",
                f"Discovered path returned HTTP {status}",
                severity,
                f"{path} status={status}",
                "Confirm the path is intended and in scope; remove or protect unintended exposed content.",
                0.58,
            )
        )
    return findings


def parse_nikto(text: str) -> list[Finding]:
    # A format character copied inside a text
    # row states nothing: left in place it was
    # carried into the title and evidence, and
    # inside the Target or Start Time wording
    # it hid the banner row from the guard that
    # keeps banners out of the findings, so a
    # banner was reported as a finding. The
    # whole output is read cleaned, in the JSON
    # and text spellings alike. A terminal
    # sequence in a text row states nothing
    # either: its parameters were carried into
    # the title and evidence, and one around
    # the row marker dropped the row whole.
    text = _without_invisible(_without_bom(_without_ansi(text)))
    # JSONL rows, a JSON document beside log
    # lines, and several JSON documents
    # concatenated in one file state the same
    # findings as the lone document; parsing the
    # whole file as one document dropped every
    # finding in those spellings and the text
    # fallback never saw them either. Each
    # scanned document is judged on its own
    # shape, so a log line or an unrelated object
    # invents no finding; with no JSON finding
    # stated, the plain text spelling is judged
    # exactly as before.
    rows: list = []
    for data in _json_documents(text):
        if isinstance(data, list):
            rows.extend(data)
        elif isinstance(data, dict):
            rows.extend(
                _aliased_rows(
                    data,
                    ("vulnerabilities", "findings"),
                    {"msg", "message", "title", "url", "uri", "evidence"},
                )
            )
    findings = []
    for row in rows:
        if isinstance(row, dict):
            title = _first_string(row, ("msg", "message", "title")) or "Nikto finding"
            findings.append(
                _finding(
                    "nikto",
                    title,
                    _severity(row.get("severity"), "low"),
                    _first_string(row, ("url", "uri", "evidence")),
                    "Validate manually in scope and apply the vendor/configuration fix.",
                    0.55,
                )
            )
    if findings:
        return findings
    # A line separator ahead of the next row
    # marker ends the row before it, exactly
    # as a newline does; one inside a row is
    # read with the row below, so the banner
    # guard judges the whole stated row and
    # not the fragment before the separator.
    # The ASCII separators read the same way:
    # splitting on every one cut a banner row
    # carrying one inside its Target wording
    # into a fragment the guard never saw.
    text = re.sub(
        r"[\u0085\u2028\u2029\v\f\r\x1c-\x1e](?=[ \t]*\+)", "\n", text
    )
    findings = []
    for line in re.split(r"\r\n|\n", text):
        # Padding ahead of the marker, zero-width
        # characters included, is not content: a
        # padded text row states the same finding
        # as the flush-left row. A Unicode space
        # separating the title's words reads as
        # the space it states, and the banner
        # guard judges the joined spelling too:
        # one copied inside the Target or Start
        # Time wording hid the banner row from
        # the guard, so the banner was reported
        # as a finding while the plain spelling
        # was kept out.
        clean = line.strip().lstrip(_INVISIBLE).strip()
        spaced = _unicode_spaces_as_space(clean)
        joined = _without_unicode_spaces(clean)
        # The banner wording stated in small
        # capitals respells lowercase, so the
        # guard judges it in any case: a
        # banner is a banner however its
        # wording was copied.
        plain_joined = _plain_word(joined).lower()
        banner = (
            "target" in plain_joined
            or "start time" in plain_joined
            or "starttime" in plain_joined
        )
        if (
            spaced[:1] in ("+", "\uff0b")
            and len(spaced) > 3
            and not banner
        ):
            findings.append(
                _finding(
                    "nikto",
                    spaced[1:].strip(),
                    "low",
                    spaced,
                    "Validate manually in scope and apply the vendor/configuration fix.",
                    0.5,
                )
            )
    return findings


def _flexible_word(word: str) -> str:
    # A Unicode space copied inside a stated
    # word states nothing, so the word is
    # matched with one allowed between any two
    # of its letters; an ordinary space inside
    # it is a different spelling and stays
    # unjudged, exactly as before.
    gap = "[" + _UNICODE_SPACES + "]*"
    return gap.join(re.escape(char) for char in word)


# The stated phrases, each word allowed to
# carry a copied Unicode space inside it and
# the words separated by ordinary or Unicode
# space alike. The separator is
# still required, so a squashed spelling the
# output never stated invents no finding.
_SQLMAP_VULNERABLE = re.compile(
    r"\bis[^\S\n]+" + _flexible_word("vulnerable") + r"\b", re.IGNORECASE
)
_SQLMAP_INJECTION = re.compile(
    r"\bsql[^\S\n]+" + _flexible_word("injection") + r"\b", re.IGNORECASE
)
_SQLMAP_DBMS = re.compile(
    _flexible_word("back") + "[" + _UNICODE_SPACES + "]?-"
    + "[" + _UNICODE_SPACES + "]?" + _flexible_word("end")
    + r"[^\S\n]+" + _flexible_word("dbms") + r"\b",
    re.IGNORECASE,
)


def _sqlmap_evidence(line: str) -> str:
    # Evidence reads as the plain spelling
    # states it: the copied character leaves
    # the phrase it split, and a Unicode space
    # separating words reads as space.
    def respell(match: re.Match, split: int) -> str:
        stated = _without_unicode_spaces(match.group(0))
        return stated[:split].rstrip() + " " + stated[split:].lstrip()

    line = _SQLMAP_VULNERABLE.sub(lambda match: respell(match, 2), line)
    line = _SQLMAP_INJECTION.sub(lambda match: respell(match, 3), line)
    line = _SQLMAP_DBMS.sub(lambda match: respell(match, -4), line)
    return _unicode_spaces_as_space(line).strip()


def parse_sqlmap_text(text: str) -> list[Finding]:
    # A format character copied inside the
    # vulnerable, injection or back-end phrase
    # states nothing: left in place no phrase
    # matched and the stated finding was lost.
    # A Unicode space copied inside a word of
    # the phrase, or separating its words, lost
    # it the same way. A line separator ahead
    # of the next stated line ends the line
    # before it; one inside a phrase is read
    # with the phrase, so the evidence states
    # the whole line and not a fragment of it.
    # A fullwidth spelling of a stated phrase
    # states the same phrase, exactly as a
    # fullwidth key or severity does.
    text = _plain_word(_without_invisible(_without_ansi(text)))
    text = re.sub(
        r"[\u0085\u2028\u2029\v\f\r\x1c-\x1e](?=[ \t]*(?:\[|(?i:parameter|back-end|sqlmap)\b))",
        "\n",
        text,
    )
    lines = re.split(r"\r\n|\n", text)
    findings: list[Finding] = []
    vulnerable = bool(_SQLMAP_VULNERABLE.search(text))
    if vulnerable or _SQLMAP_INJECTION.search(text):
        title = "Possible SQL injection reported by supplied sqlmap output"
        severity = "high" if vulnerable else "medium"
        evidence_lines = [
            _sqlmap_evidence(line)
            for line in lines
            if "vulnerable" in _without_unicode_spaces(line.lower())
            or "parameter" in line.lower()
        ]
        findings.append(
            _finding(
                "sqlmap",
                title,
                severity,
                " | ".join(evidence_lines[:3]) or "SQL injection indicator present in supplied output",
                "Use parameterized queries/prepared statements, validate manually with safe lab data, and retest.",
                0.72,
            )
        )
    if _SQLMAP_DBMS.search(text):
        line = next(
            (_sqlmap_evidence(item) for item in lines if _SQLMAP_DBMS.search(item)),
            "",
        )
        findings.append(
            _finding(
                "sqlmap",
                "Database technology disclosed in supplied output",
                "info",
                line,
                "Avoid unnecessary technology disclosure in errors and banners.",
                0.65,
            )
        )
    return findings


def detect_import_format(text: str) -> str:
    # Routing reads the same cleaned spelling
    # the parsers do, so a format character or
    # Unicode space inside template-id, the
    # status word or the tool name routes by
    # what is stated. The text markers are read
    # on the joined spelling, where a Unicode
    # space inside a word states nothing; the
    # documents are judged on their cleaned
    # shape below. Terminal sequences are
    # read whole for the text markers, and
    # inside a document judged cleaned the
    # same way by the document scan below.
    joined = _plain_word(
        _plain_status_clause(
            _unicode_space_inside_word(
                _plain_status_clause(
                    _without_invisible(_without_bom(_without_ansi(text)))
                )
            )
        )
    ).lower()
    text = _without_invisible(_without_bom(text))
    if '"template-id"' in joined or '"matched-at"' in joined:
        return "nuclei"
    # A results document beside log lines, or
    # concatenated with the next run's document,
    # is still ffuf output; requiring the file to
    # open with the document routed it to Nikto,
    # which dropped every route. The scanned
    # documents are judged on shape, so a Nikto
    # message merely mentioning results, and a
    # bare or top-level ffuf row carrying a
    # status and no message, route by what they
    # state rather than by where they sit.
    documents = _json_documents(text)
    dict_rows = [
        row
        for document in documents
        for row in _rows(document)
        if isinstance(row, dict)
    ]
    # A key stated with the character escaped
    # only reads as template-id once decoded,
    # so the cleaned documents route it too.
    if any({"template-id", "matched-at"} & row.keys() for row in dict_rows):
        return "nuclei"
    if any(isinstance(document, dict) and isinstance(document.get("results"), (list, dict)) for document in documents):
        return "ffuf"
    if dict_rows and all(
        ("status" in row or "length" in row) and not ({"msg", "message", "title"} & row.keys())
        for row in dict_rows
    ):
        return "ffuf"
    if "(status:" in joined:
        return "gobuster"
    if "sqlmap" in joined or "back-end dbms" in joined or "back-enddbms" in joined:
        return "sqlmap"
    return "nikto"


def import_output(text: str, tool: str = "auto") -> list[Finding]:
    chosen = detect_import_format(text) if tool == "auto" else tool.lower()
    parsers = {
        "nuclei": parse_nuclei_jsonl,
        "ffuf": parse_ffuf_json,
        "gobuster": parse_gobuster_text,
        "nikto": parse_nikto,
        "sqlmap": parse_sqlmap_text,
    }
    if chosen not in parsers:
        raise ValueError(f"unknown import tool: {tool}")
    return parsers[chosen](text)
