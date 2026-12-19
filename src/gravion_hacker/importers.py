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


def _severity(value: object, default: str = "info") -> str:
    return _SEVERITY_MAP.get(str(value or "").strip().lower(), default)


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
        digits = _digits(value.strip())
        if digits:
            return digits.lstrip("0") or "0"
    return ""


def _digits(text: str) -> str:
    # A count stated in fullwidth or other
    # Unicode decimal digits states the same
    # count: isdigit() accepted "２００" yet the
    # 2xx check missed it and buried the route
    # at info, while superscript "²⁰⁰" is not a
    # decimal count at all and stays unjudged.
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


def _is_separator(char: str) -> bool:
    # Unicode whitespace (a non-breaking space
    # included) and invisible format characters
    # separate documents and pad lines exactly
    # as an ordinary space does; treating only
    # ASCII padding as a separator dropped the
    # document or row stated right after them.
    return char.isspace() or char in _INVISIBLE


def _without_invisible(text: str) -> str:
    # The same characters copied inside a word
    # state nothing either: left in place they
    # split a JSON key, a status or severity
    # value, the gobuster status word and the
    # sqlmap phrases into spellings no parser
    # recognised, dropping or burying the
    # finding they sat inside.
    return "".join(char for char in text if char not in _INVISIBLE)


def _clean_json(value: object) -> object:
    # A format character escaped in the file
    # only appears once the JSON is decoded, in
    # a key or a string value, so decoded
    # documents are cleaned the same way the
    # literal spelling is before parsing.
    # Walked with a stack, not recursion, so a
    # deeply nested document the parser accepted
    # is cleaned, not crashed on.
    if isinstance(value, str):
        return _without_invisible(value)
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
                child = _without_invisible(item)
            else:
                child = item
            if isinstance(target, list):
                target.append(child)
            else:
                target[_without_invisible(str(key))] = child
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
    # and are removed before parsing; a log
    # line burying a document stays a log line,
    # so no row is invented from inside one.
    text = _without_invisible(_without_bom(text))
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
            # and a non-breaking or zero-width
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
                # input, not a crash.
                newline = text.find("\n", pos)
                if newline == -1:
                    break
                pos = newline + 1
                continue
            documents.append(_clean_json(data))
            continue
        newline = text.find("\n", pos)
        if newline == -1:
            break
        pos = newline + 1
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


def parse_gobuster_text(text: str) -> list[Finding]:
    # A format character copied inside the
    # status word, or inside the path itself,
    # states nothing: left in place the line
    # matched nothing, or the character was
    # carried into the evidence.
    text = _without_invisible(text)
    findings: list[Finding] = []
    # A line padded with ordinary indentation, a
    # non-breaking space or a zero-width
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
    text = _without_bom(text)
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
    findings = []
    for line in text.splitlines():
        # Padding ahead of the marker, zero-width
        # characters included, is not content: a
        # padded text row states the same finding
        # as the flush-left row.
        clean = line.strip().lstrip(_INVISIBLE).strip()
        if clean.startswith("+") and len(clean) > 3 and "Target" not in clean and "Start Time" not in clean:
            findings.append(
                _finding(
                    "nikto",
                    clean[1:].strip(),
                    "low",
                    clean,
                    "Validate manually in scope and apply the vendor/configuration fix.",
                    0.5,
                )
            )
    return findings


def parse_sqlmap_text(text: str) -> list[Finding]:
    # A format character copied inside the
    # vulnerable, injection or back-end phrase
    # states nothing: left in place no phrase
    # matched and the stated finding was lost.
    text = _without_invisible(text)
    findings: list[Finding] = []
    lower = text.lower()
    if "is vulnerable" in lower or "sql injection" in lower:
        title = "Possible SQL injection reported by supplied sqlmap output"
        severity = "high" if "is vulnerable" in lower else "medium"
        evidence_lines = [
            line.strip() for line in text.splitlines() if "vulnerable" in line.lower() or "parameter" in line.lower()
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
    if "back-end dbms" in lower:
        line = next((item.strip() for item in text.splitlines() if "back-end dbms" in item.lower()), "")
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
    # the parsers do, so a format character
    # inside template-id, the status word or
    # the tool name routes by what is stated.
    text = _without_invisible(_without_bom(text))
    if '"template-id"' in text or '"matched-at"' in text:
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
    if any(isinstance(document, dict) and isinstance(document.get("results"), (list, dict)) for document in documents):
        return "ffuf"
    if dict_rows and all(
        ("status" in row or "length" in row) and not ({"msg", "message", "title"} & row.keys())
        for row in dict_rows
    ):
        return "ffuf"
    if "(status:" in text.lower():
        return "gobuster"
    if "sqlmap" in text.lower() or "back-end dbms" in text.lower():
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
