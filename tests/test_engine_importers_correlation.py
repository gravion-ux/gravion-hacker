import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker.cache import AnalysisCache
from gravion_hacker.cli import main
from gravion_hacker.correlate import correlate_findings
from gravion_hacker.engine import PRESETS, LocalAnalysisEngine, benchmark_synthetic
from gravion_hacker.findings import Finding
from gravion_hacker.importers import import_output
from gravion_hacker.report import report_json, report_markdown


class ImporterTests(unittest.TestCase):
    def test_nuclei_jsonl_import(self):
        text = json.dumps(
            {
                "template-id": "missing-hsts",
                "info": {"name": "Missing HSTS", "severity": "medium"},
                "matched-at": "https://lab.example",
            }
        )
        findings = import_output(text, "nuclei")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(findings[0].sources, ["nuclei"])

    def test_nuclei_top_level_list_keeps_every_finding(self):
        # Rows stated as one top-level JSON list
        # were read line by line, so the whole list
        # failed to parse as a row and every genuine
        # finding in it was dropped.
        rows = [
            {
                "template-id": "missing-hsts",
                "info": {"name": "Missing HSTS", "severity": "medium"},
                "matched-at": "https://lab.example",
            },
            {
                "template-id": "exposed-panel",
                "info": {"name": "Exposed Panel", "severity": "high"},
                "matched-at": "https://lab.example/admin",
            },
        ]
        for text in (json.dumps(rows), json.dumps(rows, indent=2)):
            findings = import_output(text, "nuclei")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [
                    ("Missing HSTS", "medium", "missing-hsts https://lab.example"),
                    ("Exposed Panel", "high", "exposed-panel https://lab.example/admin"),
                ],
                text,
            )
            self.assertEqual(
                [f.title for f in import_output(text)],
                ["Missing HSTS", "Exposed Panel"],
                text,
            )
        # Garbage entries and an empty list invent
        # no finding; a real row beside garbage in
        # the same list is still kept.
        self.assertEqual(import_output("[1, \"x\", null, true]", "nuclei"), [])
        self.assertEqual(import_output("[]", "nuclei"), [])
        mixed = import_output(json.dumps([1, rows[0], "x"]), "nuclei")
        self.assertEqual([f.title for f in mixed], ["Missing HSTS"])

    def test_nuclei_pretty_printed_object_keeps_the_finding(self):
        # One finding pretty-printed across lines
        # was read line by line, so no single line
        # parsed as a row and the finding was
        # dropped whole.
        row = {
            "template-id": "exposed-panel",
            "info": {"name": "Exposed Panel", "severity": "high"},
            "matched-at": "https://lab.example/admin",
        }
        for text in (json.dumps(row, indent=2), json.dumps(row, indent=4)):
            findings = import_output(text, "nuclei")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Exposed Panel", "high", "exposed-panel https://lab.example/admin")],
                text,
            )
            self.assertEqual(import_output(text)[0].sources, ["nuclei"], text)
        # Plain JSONL still reads row by row, and
        # garbage lines beside a real row invent
        # nothing and lose nothing.
        jsonl = "\n".join((json.dumps(row), "not json", json.dumps(row)))
        self.assertEqual(len(import_output(jsonl, "nuclei")), 2)
        self.assertEqual(import_output("not json\n{broken", "nuclei"), [])
        self.assertEqual(import_output("", "nuclei"), [])

    def test_nuclei_concatenated_objects_keep_every_finding(self):
        # Pretty-printed objects concatenated in
        # one file parsed neither as one whole
        # document nor line by line, so every
        # genuine finding in the file was dropped.
        rows = [
            {
                "template-id": "exposed-panel",
                "info": {"name": "Exposed Panel", "severity": "high"},
                "matched-at": "https://lab.example/admin",
            },
            {
                "template-id": "missing-hsts",
                "info": {"name": "Missing HSTS", "severity": "medium"},
                "matched-at": "https://lab.example",
            },
        ]
        expected = [
            ("Exposed Panel", "high", "exposed-panel https://lab.example/admin"),
            ("Missing HSTS", "medium", "missing-hsts https://lab.example"),
        ]
        for text in (
            json.dumps(rows[0], indent=2) + "\n" + json.dumps(rows[1], indent=2),
            json.dumps(rows[0]) + json.dumps(rows[1]),
            json.dumps([rows[0]], indent=2) + "\n" + json.dumps(rows[1], indent=2),
        ):
            findings = import_output(text, "nuclei")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                expected,
                text,
            )
            self.assertEqual(
                [f.title for f in import_output(text)],
                ["Exposed Panel", "Missing HSTS"],
                text,
            )
        # Garbage or a broken object beside real
        # rows invents nothing and loses nothing;
        # an object buried inside a garbage line
        # is not a stated row.
        mixed = "\n".join(
            (json.dumps(rows[0], indent=2), "not json", "{broken", json.dumps(rows[1], indent=2))
        )
        self.assertEqual(
            [f.title for f in import_output(mixed, "nuclei")],
            ["Exposed Panel", "Missing HSTS"],
        )
        self.assertEqual(import_output("not json " + json.dumps(rows[0]), "nuclei"), [])
        self.assertEqual(import_output("not json\n{broken", "nuclei"), [])
        self.assertEqual(import_output("", "nuclei"), [])

    def test_bom_prefixed_imports_keep_the_finding(self):
        # A UTF-8 byte-order mark saved at the
        # head of the file stopped the Nuclei,
        # ffuf and Nikto parsers from ever seeing
        # the finding stated right after it, and
        # auto-detection misrouted ffuf output.
        bom = "\ufeff"
        nuclei = {
            "template-id": "exposed-panel",
            "info": {"name": "Exposed Panel", "severity": "high"},
            "matched-at": "https://lab.example/admin",
        }
        for text in (
            bom + json.dumps(nuclei),
            bom + json.dumps(nuclei, indent=2),
            bom + json.dumps([nuclei]),
        ):
            self.assertEqual(
                [f.title for f in import_output(text, "nuclei")],
                ["Exposed Panel"],
                text,
            )
            self.assertEqual(import_output(text)[0].sources, ["nuclei"], text)
        ffuf = bom + json.dumps(
            {"results": [{"url": "https://lab.example/admin", "status": 200, "length": 123}]}
        )
        for tool in ("ffuf", "auto"):
            findings = import_output(ffuf, tool)
            self.assertEqual(
                [(f.severity, f.sources) for f in findings],
                [("medium", ["ffuf"])],
                tool,
            )
        nikto = bom + json.dumps(
            {"vulnerabilities": [{"msg": "Server header leaks", "url": "https://lab.example"}]}
        )
        for tool in ("nikto", "auto"):
            self.assertEqual(
                [f.title for f in import_output(nikto, tool)],
                ["Server header leaks"],
                tool,
            )
        self.assertEqual(
            [f.title for f in import_output(bom + "+ Server header leaks version", "nikto")],
            ["Server header leaks version"],
        )
        # A byte-order mark alone, or ahead of
        # garbage, invents no finding anywhere.
        for tool in ("nuclei", "ffuf", "nikto"):
            self.assertEqual(import_output(bom, tool), [], tool)
            self.assertEqual(import_output(bom + "not json", tool), [], tool)
            self.assertEqual(import_output("", tool), [], tool)

    def test_ffuf_and_nikto_json_beside_log_lines_and_concatenated_kept(self):
        # A results or vulnerabilities document
        # sitting beside log lines, or concatenated
        # with the next run's document, parsed
        # neither as one whole document nor as
        # text, so every genuine route and finding
        # was dropped; auto-detection also routed
        # the ffuf spelling to Nikto because the
        # file did not open with the document.
        ffuf_docs = [
            {"results": [{"url": "https://lab.example/admin", "status": 200, "length": 123}]},
            {"results": [{"url": "https://lab.example/backup", "status": 403, "length": 45}]},
        ]
        ffuf_expected = [
            ("Discovered route returned HTTP 200", "medium", "https://lab.example/admin status=200 length=123"),
            ("Discovered route returned HTTP 403", "info", "https://lab.example/backup status=403 length=45"),
        ]
        for text in (
            "starting scan\n" + json.dumps(ffuf_docs[0]) + "\n" + json.dumps(ffuf_docs[1]) + "\ndone",
            json.dumps(ffuf_docs[0]) + json.dumps(ffuf_docs[1]),
            json.dumps(ffuf_docs[0], indent=2) + "\n" + json.dumps(ffuf_docs[1], indent=2),
        ):
            for tool in ("ffuf", "auto"):
                findings = import_output(text, tool)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    ffuf_expected,
                    (tool, text),
                )
                self.assertEqual([f.sources for f in findings], [["ffuf"], ["ffuf"]], (tool, text))
        nikto_docs = [
            {"vulnerabilities": [{"msg": "Server header leaks", "url": "https://lab.example"}]},
            {"vulnerabilities": [{"msg": "X-Frame-Options missing", "url": "https://lab.example/login"}]},
        ]
        for text in (
            "scan start\n" + json.dumps(nikto_docs[0]) + "\n" + json.dumps(nikto_docs[1]) + "\ndone",
            json.dumps(nikto_docs[0]) + json.dumps(nikto_docs[1]),
            json.dumps(nikto_docs[0], indent=2) + "\n" + json.dumps(nikto_docs[1], indent=2),
        ):
            for tool in ("nikto", "auto"):
                findings = import_output(text, tool)
                self.assertEqual(
                    [f.title for f in findings],
                    ["Server header leaks", "X-Frame-Options missing"],
                    (tool, text),
                )
                self.assertEqual([f.sources for f in findings], [["nikto"], ["nikto"]], (tool, text))
        # Garbage, an unrelated object, or a
        # document buried inside a log line invents
        # nothing and loses nothing beside real
        # documents.
        for tool, doc in (("ffuf", ffuf_docs[0]), ("nikto", nikto_docs[0])):
            self.assertEqual(import_output("not json\n{broken", tool), [], tool)
            self.assertEqual(import_output("", tool), [], tool)
            self.assertEqual(import_output("log\n" + json.dumps({"foo": 1}), tool), [], tool)
            self.assertEqual(import_output("not json " + json.dumps(doc), tool), [], tool)
            mixed = "\n".join((json.dumps(doc), "not json", "{broken"))
            self.assertEqual(len(import_output(mixed, tool)), 1, tool)

    def test_nikto_jsonl_rows_keep_every_finding(self):
        # One bare row per line stated the same
        # findings as the vulnerabilities
        # container, but the whole file parsed as
        # neither one document nor text, so every
        # row was dropped.
        rows = [
            {"msg": "Server header leaks", "url": "https://lab.example"},
            {"msg": "X-Frame-Options missing", "url": "https://lab.example/login"},
        ]
        for text in (
            "\n".join(json.dumps(row) for row in rows),
            "\n".join(json.dumps({"vulnerabilities": [row]}) for row in rows),
            json.dumps(rows[0], indent=2) + "\n" + json.dumps(rows[1], indent=2),
        ):
            for tool in ("nikto", "auto"):
                findings = import_output(text, tool)
                self.assertEqual(
                    [(f.title, f.evidence) for f in findings],
                    [
                        ("Server header leaks", "https://lab.example"),
                        ("X-Frame-Options missing", "https://lab.example/login"),
                    ],
                    (tool, text),
                )
        # The plain text spelling still reads, an
        # empty JSON container beside text rows
        # buries nothing, and garbage or empty
        # input invents no finding.
        self.assertEqual(
            [f.title for f in import_output("+ Target IP: 192.0.2.1\n+ Server header leaks", "nikto")],
            ["Server header leaks"],
        )
        self.assertEqual(
            [f.title for f in import_output(json.dumps({"vulnerabilities": []}) + "\n+ Server header leaks", "nikto")],
            ["Server header leaks"],
        )
        self.assertEqual(import_output("not json\n{broken", "nikto"), [])
        self.assertEqual(import_output("", "nikto"), [])

    def test_invisible_and_nonbreaking_separators_keep_json_documents(self):
        # A zero-width character copied ahead of a
        # JSON document dropped it whole, and a
        # non-breaking or zero-width separator
        # between concatenated documents or ahead
        # of a JSONL row dropped every document
        # after it, while the same output with an
        # ordinary space kept every finding.
        zwsp = "\u200b"
        nbsp = "\u00a0"
        cases = (
            (
                "ffuf",
                {"results": [{"url": "https://lab.example/admin", "status": 200, "length": 123}]},
                "https://lab.example/admin status=200 length=123",
            ),
            (
                "nuclei",
                {
                    "template-id": "missing-hsts",
                    "info": {"name": "Missing HSTS", "severity": "medium"},
                    "matched-at": "https://lab.example",
                },
                "missing-hsts https://lab.example",
            ),
            (
                "nikto",
                {"vulnerabilities": [{"msg": "Server header leaks", "url": "https://lab.example"}]},
                "https://lab.example",
            ),
        )
        for tool, doc, evidence in cases:
            text = json.dumps(doc)
            for spelling in (zwsp + text, zwsp * 2 + text, nbsp + text):
                for chosen in (tool, "auto"):
                    findings = import_output(spelling, chosen)
                    self.assertEqual([f.evidence for f in findings], [evidence], (tool, chosen, spelling))
            spellings = (text + nbsp + text, text + zwsp + text, text + "\n" + nbsp + text, text + "\n" + zwsp + text)
            for spelling in spellings:
                findings = import_output(spelling, tool)
                self.assertEqual([f.evidence for f in findings], [evidence, evidence], (tool, spelling))
            # The separator alone, ahead of garbage,
            # or burying a document inside a log line
            # invents no finding.
            for spelling in (zwsp, nbsp, zwsp + "not json", nbsp + "{broken", "log line " + zwsp + text):
                self.assertEqual(import_output(spelling, tool), [], (tool, spelling))

    def test_padded_text_lines_keep_gobuster_and_nikto_findings(self):
        # A gobuster line padded with indentation,
        # a non-breaking space or a zero-width
        # character was dropped whole (or carried
        # the pad into the evidence), and a Nikto
        # text row padded the same way after the
        # first line was dropped, while the
        # flush-left spellings were kept.
        zwsp = "\u200b"
        nbsp = "\u00a0"
        for pad in ("  ", "\t", nbsp, zwsp, nbsp + zwsp):
            findings = import_output(pad + "/admin (status: 200)", "gobuster")
            self.assertEqual(
                [(f.title, f.evidence) for f in findings],
                [("Discovered path returned HTTP 200", "/admin status=200")],
                repr(pad),
            )
            self.assertEqual(len(import_output(pad + "/admin (status: 200)")), 1, repr(pad))
        findings = import_output("/admin (status: 200)\n" + nbsp + "/backup (status: 403)", "gobuster")
        self.assertEqual([f.evidence for f in findings], ["/admin status=200", "/backup status=403"])
        findings = import_output("+ Server header leaks\n" + zwsp + "+ X-Frame-Options missing", "nikto")
        self.assertEqual([f.title for f in findings], ["Server header leaks", "X-Frame-Options missing"])
        # Padding alone or ahead of garbage invents
        # no finding in either text spelling.
        for spelling in (zwsp, nbsp, zwsp + "not a path", nbsp + "+ "):
            self.assertEqual(import_output(spelling, "gobuster"), [], repr(spelling))
            self.assertEqual(import_output(spelling, "nikto"), [], repr(spelling))

    def test_invisible_inside_json_keys_and_values_keeps_findings(self):
        # A zero-width or format character copied
        # inside a JSON key or string value split
        # it into a spelling no parser recognised:
        # a results or msg key dropped the finding
        # whole, a status or severity key or value
        # buried it at info, and auto-detection
        # lost the template-id route, while the
        # same output without the character kept
        # every finding at its stated severity.
        zwsp = "\u200b"
        fmt = "\u2060"
        ffuf = (
            '{"res' + zwsp + 'ults":[{"ur' + zwsp + 'l":"/ad' + zwsp
            + 'min","sta' + zwsp + 'tus":"2' + zwsp + '00","length":10}]}'
        )
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        escaped = (
            r'{"results":[{"url":"/admin",'
            r'"sta\u200btus":"2\u200b00","length":10}]}'
        )
        for spelling in (ffuf, escaped):
            for chosen in ("ffuf", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, spelling),
                )
        nuclei = (
            '{"template' + zwsp + '-id":"exposed-panel","info":'
            '{"name":"Panel","seve' + fmt + 'rity":"hi' + zwsp
            + 'gh"},"matched-at":"https://lab.example/admin"}'
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Panel", "high",
                  "exposed-panel https://lab.example/admin")],
                chosen,
            )
        nikto = (
            '{"vulner' + zwsp + 'abilities":[{"ms' + zwsp
            + 'g":"Real issue","url":"/x","severity":"hi'
            + zwsp + 'gh"}]}'
        )
        findings = import_output(nikto, "nikto")
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("Real issue", "high", "/x")],
        )
        # Garbage, empty and log-buried spellings
        # carrying the character invent nothing.
        for tool in ("ffuf", "nuclei", "nikto"):
            for spelling in ("", zwsp, "gar" + zwsp + "bage",
                             "log line " + ffuf, "log line " + nuclei):
                self.assertEqual(
                    import_output(spelling, tool), [], (tool, spelling)
                )
        self.assertEqual(
            import_output('{"res' + zwsp + 'ults":[]}', "ffuf"), []
        )

    def test_invisible_inside_gobuster_and_sqlmap_words_keeps_findings(self):
        # A zero-width or format character copied
        # inside the gobuster status word matched
        # nothing, and inside the sqlmap phrases
        # lost the stated finding, while both
        # plain spellings were kept; auto-detection
        # routed both spellings away as well.
        zwsp = "\u200b"
        fmt = "\u2060"
        shy = "\u00ad"
        gobuster = "/ad" + zwsp + "min (st" + fmt + "at" + shy + "us: 200)"
        for chosen in ("gobuster", "auto"):
            findings = import_output(gobuster, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered path returned HTTP 200",
                  "medium", "/admin status=200")],
                chosen,
            )
        sqlmap = (
            "sql" + zwsp + "map output\n"
            "Parameter 'id' is vul" + zwsp + "nerable\n"
            "back-end DB" + zwsp + "MS: MySQL"
        )
        for chosen in ("sqlmap", "auto"):
            findings = import_output(sqlmap, chosen)
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("high", "Parameter 'id' is vulnerable"),
                 ("info", "back-end DBMS: MySQL")],
                chosen,
            )
        injection = import_output(
            "possible SQL inj" + zwsp + "ection found", "sqlmap"
        )
        self.assertEqual([f.severity for f in injection], ["medium"])
        # Garbage and log-buried spellings carrying
        # the character invent no finding.
        self.assertEqual(
            import_output("gar" + zwsp + "bage (sta" + zwsp + "tus: abc)",
                          "gobuster"),
            [],
        )
        self.assertEqual(
            import_output("log /admin (sta" + zwsp + "tus: 200)",
                          "gobuster"),
            [],
        )
        self.assertEqual(
            import_output("nothing vul" + zwsp + "nerable-ish", "sqlmap"),
            [],
        )
        self.assertEqual(import_output(zwsp, "sqlmap"), [])

    def test_invisible_inside_nikto_text_title_and_banner_guard(self):
        # A zero-width or format character copied
        # inside a Nikto text row was carried into
        # the title and evidence, and inside the
        # Target or Start Time wording it hid the
        # banner row from the guard that keeps
        # banners out of the findings, so the
        # banner was reported as a finding while
        # the plain spelling was kept out.
        for char in ("\u200b", "\u2060", "\u00ad"):
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now\n"
                "+ " + char + "X-Frame-Options missing"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low", "+ Server header leaks"),
                     ("X-Frame-Options missing", "low",
                      "+ X-Frame-Options missing")],
                    (chosen, repr(char)),
                )
            # Banner rows alone, garbage, empty and
            # log-buried spellings carrying the
            # character invent no finding.
            for spelling in (
                "+ Tar" + char + "get IP: 192.0.2.1",
                "+ Start" + char + " Time: now",
                "", char, "gar" + char + "bage",
                "log line + Ser" + char + "ver header leaks",
            ):
                self.assertEqual(
                    import_output(spelling, "nikto"), [], repr(spelling)
                )

    def test_nbsp_bidi_and_variation_selectors_inside_words_keep_findings(self):
        # A non-breaking space, bidi control or
        # variation selector copied inside a JSON
        # key or token value, the gobuster status
        # word or the sqlmap phrases split it into
        # a spelling no parser recognised, dropping
        # or burying the finding, while the plain
        # spelling was kept at its stated severity.
        # A non-breaking space separating words or
        # tokens still separates them.
        chars = ("\u00a0", "\u202e", "\u2066", "\u200e", "\ufe0f", "\U000e0100")
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish", "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u00a0", r"\u202e", r"\ufe0f"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )
        # A non-breaking space separating words or
        # tokens is the space it states: the path
        # and status parenthesis, the sqlmap phrase
        # words, a free-text title and the JSON
        # tokens around a document all read plain.
        nbsp = "\u00a0"
        findings = import_output(
            "/admin" + nbsp + "(status:" + nbsp + "200)", "gobuster"
        )
        self.assertEqual([f.evidence for f in findings], ["/admin status=200"])
        sqlmap = (
            "Parameter 'id' is" + nbsp + "vul" + nbsp + "nerable\n"
            "back-end" + nbsp + "DBMS: MySQL\n"
            "possible SQL" + nbsp + "inj" + nbsp + "ection found"
        )
        findings = import_output(sqlmap, "sqlmap")
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable"),
             ("info", "back-end DBMS: MySQL")],
        )
        findings = import_output(
            '{"vulnerabilities":[{"msg":"Real' + nbsp
            + 'issue here","url":"/x"}]}',
            "nikto",
        )
        self.assertEqual([f.title for f in findings], ["Real issue here"])
        findings = import_output(
            '{"results":' + nbsp + '[{"url":"/a","status":200}]}', "ffuf"
        )
        self.assertEqual([f.severity for f in findings], ["medium"])
        # A squashed or ordinarily split phrase
        # the output never stated invents nothing.
        self.assertEqual(import_output("isvulnerable", "sqlmap"), [])
        self.assertEqual(import_output("is vul nerable", "sqlmap"), [])

    def test_unicode_spaces_inside_nikto_text_title_and_banner_guard(self):
        # A non-breaking or other Unicode space
        # copied inside the Target or Start Time
        # wording hid the banner row from the
        # guard that keeps banners out of the
        # findings, so the banner was reported
        # as a finding while the plain spelling
        # was kept out, and one separating the
        # title's words was carried into the
        # title and evidence as stated.
        for char in ("\u00a0", "\u2003", "\u202f", "\u3000"):
            text = (
                "+ Server" + char + "header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + "Time: now\n"
                "+ Sta" + char + "rt Time: now\n"
                "+ X-Frame-Options" + char + "missing"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks"),
                     ("X-Frame-Options missing", "low",
                      "+ X-Frame-Options missing")],
                    (chosen, repr(char)),
                )
            # Banner rows alone, garbage, empty
            # and log-buried spellings carrying
            # the character invent no finding.
            for spelling in (
                "+ Tar" + char + "get IP: 192.0.2.1",
                "+ Start" + char + "Time: now",
                "+ Sta" + char + "rt Time: now",
                "", char, "gar" + char + "bage",
                "log line + Server" + char + "header leaks",
            ):
                self.assertEqual(
                    import_output(spelling, "nikto"), [], repr(spelling)
                )

    def test_other_unicode_spaces_inside_words_keep_findings(self):
        # An em, thin, narrow, ideographic or
        # ogham space copied inside a JSON key
        # or token value, the gobuster status
        # word or the sqlmap phrases split it
        # into a spelling no parser recognised:
        # the finding dropped, or a severity
        # carrying one buried it at info, while
        # the non-breaking and plain spellings
        # were kept at their stated severity.
        # Between words or tokens the same
        # character still separates them.
        chars = ("\u2003", "\u2009", "\u202f", "\u3000", "\u1680")
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real' + char + 'issue here","url":"/x",'
                '"severity":"hi' + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue here", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u2003", r"\u202f", r"\u3000"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )
        # A Unicode space separating words or
        # tokens is the space it states: the path
        # and status parenthesis, the sqlmap
        # phrase words and the JSON tokens around
        # a document all read plain.
        em = "\u2003"
        findings = import_output(
            "/admin" + em + "(status:" + em + "200)", "gobuster"
        )
        self.assertEqual([f.evidence for f in findings],
                         ["/admin status=200"])
        sqlmap = (
            "Parameter 'id' is" + em + "vul" + em + "nerable\n"
            "back-end" + em + "DBMS: MySQL\n"
            "possible SQL" + em + "inj" + em + "ection found"
        )
        findings = import_output(sqlmap, "sqlmap")
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable"),
             ("info", "back-end DBMS: MySQL")],
        )
        findings = import_output(
            '{"results":' + em + '[{"url":"/a","status":200}]}', "ffuf"
        )
        self.assertEqual([f.severity for f in findings], ["medium"])
        # A squashed or ordinarily split phrase
        # the output never stated invents nothing.
        self.assertEqual(import_output("isvulnerable", "sqlmap"), [])
        self.assertEqual(import_output("is vul nerable", "sqlmap"), [])

    def test_tag_alm_invisible_operators_and_cgj_inside_words(self):
        # A tag character, the Arabic letter
        # mark, an invisible operator or the
        # combining grapheme joiner copied
        # inside a JSON key or token value, the
        # gobuster status word or the sqlmap
        # phrases split it into a spelling no
        # parser recognised: the finding dropped,
        # or a severity carrying one buried it at
        # info, and inside the Nikto Target or
        # Start Time wording it hid the banner
        # row from its guard, while the plain
        # spelling was kept at its stated
        # severity with the banner kept out.
        chars = (
            "\U000e0001", "\U000e0041", "\U000e007f",
            "\u061c", "\u2061", "\u2062", "\u2063",
            "\u2064", "\u034f",
        )
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u061c", r"\u2061", r"\u034f",
                       r"\udb40\udc41"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )

    def test_line_separators_inside_words_keep_findings(self):
        # A line or paragraph separator or the
        # next line character copied inside a
        # JSON key or token value, the gobuster
        # status word or the sqlmap phrases
        # split it into a spelling no parser
        # recognised: the finding dropped, or a
        # severity carrying one buried it at
        # info, and inside a Nikto text row it
        # cut the row into a fragment title and
        # hid the banner wording from its guard,
        # while the plain spelling was kept at
        # its stated severity. Between words or
        # tokens the same character still
        # separates them, and between rows it
        # still ends the row before it.
        for char in ("\u2028", "\u2029", "\u0085"):
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real' + char + 'issue here","url":"/x",'
                '"severity":"hi' + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue here", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Server" + char + "header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + "Time: now\n"
                "+ X-Frame-Options" + char + "missing"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks"),
                     ("X-Frame-Options missing", "low",
                      "+ X-Frame-Options missing")],
                    (chosen, repr(char)),
                )
            # Between rows the character ends the
            # row before it, in every spelling.
            findings = import_output(
                "+ One issue here" + char + "+ Two issue here", "nikto"
            )
            self.assertEqual(
                [f.title for f in findings],
                ["One issue here", "Two issue here"],
                repr(char),
            )
            findings = import_output(
                "/admin (status: 200)" + char + "/login (status: 403)",
                "gobuster",
            )
            self.assertEqual(
                [f.evidence for f in findings],
                ["/admin status=200", "/login status=403"],
                repr(char),
            )
            findings = import_output(
                "Parameter 'id' is vulnerable" + char
                + "back-end DBMS: MySQL",
                "sqlmap",
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("high", "Parameter 'id' is vulnerable"),
                 ("info", "back-end DBMS: MySQL")],
                repr(char),
            )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u2028", r"\u2029", r"\u0085"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )
        # A line separator separating words or
        # tokens is the separator it states: the
        # path and status parenthesis, the
        # sqlmap phrase words and the JSON
        # tokens around a document all read
        # plain.
        line = "\u2028"
        findings = import_output(
            "/admin" + line + "(status:" + line + "200)", "gobuster"
        )
        self.assertEqual([f.evidence for f in findings],
                         ["/admin status=200"])
        sqlmap = (
            "Parameter 'id' is" + line + "vul" + line + "nerable\n"
            "back-end" + line + "DBMS: MySQL\n"
            "possible SQL" + line + "inj" + line + "ection found"
        )
        findings = import_output(sqlmap, "sqlmap")
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable"),
             ("info", "back-end DBMS: MySQL")],
        )
        findings = import_output(
            '{"results":' + line + '[{"url":"/a","status":200}]}', "ffuf"
        )
        self.assertEqual([f.severity for f in findings], ["medium"])
        # A squashed or ordinarily split phrase
        # the output never stated invents nothing.
        self.assertEqual(import_output("isvulnerable", "sqlmap"), [])
        self.assertEqual(import_output("is vul nerable", "sqlmap"), [])

    def test_fullwidth_gobuster_status_clause_keeps_finding(self):
        # Fullwidth parentheses, colon, status
        # letters or digits copied into the
        # gobuster status clause matched nothing
        # and dropped the discovered path, in
        # the named and auto spellings alike,
        # while the plain clause was kept at its
        # stated severity. Only a clause that
        # reads as a status clause once respelled
        # is respelled: the path states what it
        # stated, and a log-buried, squashed or
        # non-status clause invents no finding.
        spellings = (
            "/admin \uff08status\uff1a 200\uff09",
            "/admin (\uff53\uff54\uff41\uff54\uff55\uff53: 200)",
            "/admin \uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a \uff12\uff10\uff10\uff09",
            "/admin \uff08\uff33\uff34\uff21\uff34\uff35\uff33"
            "\uff1a 200\uff09 \uff3bSize\uff1a 123\uff3d",
        )
        for spelling in spellings:
            for chosen in ("gobuster", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(spelling)),
                )
        # A fullwidth letter inside the path is
        # carried as stated, like the path below.
        findings = import_output(
            "/ad\uff4din (st\uff41tus\uff1a 200)", "gobuster"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/ad\uff4din status=200")],
        )
        # A non-2xx fullwidth clause keeps its
        # stated severity, and a fullwidth path
        # is carried as stated.
        findings = import_output(
            "/login \uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a 403\uff09",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("info", "/login status=403")],
        )
        findings = import_output(
            "\uff0f\uff41\uff44\uff4d\uff49\uff4e "
            "\uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a \uff12\uff10\uff10\uff09",
            "auto",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium",
              "\uff0f\uff41\uff44\uff4d\uff49\uff4e status=200")],
        )
        for spelling in (
            "log /admin \uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a 200\uff09",
            "/admin\uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a200\uff09",
            "/admin \uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a abc\uff09",
            "/admin \uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a 20\uff09",
            "/admin \uff08\uff53\uff49\uff5a\uff45\uff1a 200\uff09",
            "", "\uff08\uff53\uff54\uff41\uff54\uff55\uff53"
            "\uff1a 200\uff09",
        ):
            self.assertEqual(
                import_output(spelling, "gobuster"), [], repr(spelling)
            )

    def test_other_format_and_blank_characters_inside_words(self):
        # A deprecated format character, an
        # interlinear annotation mark, a
        # shorthand or musical format character,
        # a Khmer inherent vowel, a blank Hangul
        # or braille filler or the object
        # replacement character copied inside a
        # JSON key or token value, the gobuster
        # status word or the sqlmap phrases split
        # it into a spelling no parser recognised:
        # the finding dropped, or a severity
        # carrying one buried it at info, and
        # inside the Nikto Target or Start Time
        # wording it hid the banner row from its
        # guard, while the plain spelling was
        # kept at its stated severity with the
        # banner kept out.
        chars = (
            "\u206a", "\u206b", "\u206c", "\u206d", "\u206e",
            "\u206f", "\u17b4", "\u17b5", "\u115f", "\u1160",
            "\u3164", "\uffa0", "\u2800", "\ufffc", "\ufff9",
            "\ufffa", "\ufffb", "\U0001bca0", "\U0001d173",
        )
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding, and one squashing
            # two stated words together states no
            # phrase the output never stated.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(
                import_output("Parameter 'id' is" + char + "vulnerable",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u206a", r"\u17b4", r"\u115f", r"\u2800",
                       r"\ufffc", r"\ufff9", r"\ud82f\udca0",
                       r"\ud834\udd73"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )

    def test_ascii_separators_inside_words_keep_findings(self):
        # A tab, vertical tab, form feed,
        # carriage return or file, group or
        # record separator copied inside a JSON
        # key or token value, the gobuster
        # status word or the sqlmap phrases
        # split it into a spelling no parser
        # recognised: the finding dropped, a
        # severity carrying one buried it at
        # info, a literal one inside a JSON
        # string broke the document whole, and
        # inside the Nikto Target wording it
        # cut the banner row into a fragment
        # the guard never saw, so the banner
        # was reported as a finding. Between
        # words each is the separator it looks
        # like, and after a complete row each
        # ends the row, while the plain
        # spelling was kept at its stated
        # severity with the banner kept out.
        chars = ("\t", "\v", "\f", "\r", "\x1c", "\x1d", "\x1e")
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            rows = "/a (status: 200)" + char + "/b (status: 301)"
            findings = import_output(rows, "gobuster")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/a status=200"), ("info", "/b status=301")],
                repr(char),
            )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Ser ver header leaks", "low",
                      "+ Ser ver header leaks")],
                    (chosen, repr(char)),
                )
            if char != "\t":
                # A tab pads a row; the other
                # separators end it ahead of the
                # next row marker.
                findings = import_output(
                    "+ Server header leaks" + char
                    + "+ X-Frame-Options missing",
                    "nikto",
                )
                self.assertEqual(
                    [f.title for f in findings],
                    ["Server header leaks", "X-Frame-Options missing"],
                    repr(char),
                )
            # Garbage, empty and log-buried
            # spellings carrying the separator
            # invent no finding.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # A run of separators inside a word
        # states nothing as a run, and the
        # escaped spelling, which only appears
        # once the JSON is decoded, reads the
        # same. A squashed phrase the output
        # never stated still invents nothing.
        findings = import_output("/admin (sta\v\ftus: 200)", "gobuster")
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )
        findings = import_output(
            "Parameter 'id' is vul\v\fnerable", "sqlmap"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable")],
        )
        for escape in (r"\u0009", r"\u000b", r"\u000c", r"\u000d",
                       r"\u001c", r"\u001d", r"\u001e"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )
        self.assertEqual(
            import_output("Parameter 'id' isvulnerable", "sqlmap"), []
        )
        self.assertEqual(import_output("/admin(status: 200)", "gobuster"), [])

    def test_remaining_format_characters_inside_words(self):
        # The last format characters still
        # splitting a word -- the Arabic and
        # Kaithi number signs, the end-of-ayah
        # and abbreviation marks and the
        # Egyptian hieroglyph format controls --
        # copied inside a JSON key or token
        # value, the gobuster status word or
        # the sqlmap phrases dropped or buried
        # the finding, and inside the Nikto
        # Target or Start Time wording hid the
        # banner row from its guard, while the
        # plain spelling was kept at its stated
        # severity with the banner kept out.
        chars = (
            "\u0600", "\u0601", "\u0602", "\u0603", "\u0604",
            "\u0605", "\u06dd", "\u070f", "\u0890", "\u0891",
            "\u08e2", "\U000110bd", "\U000110cd", "\U00013430",
            "\U00013438", "\U0001343f",
        )
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad' + char
                + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence) for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding, and one squashing
            # two stated words together states no
            # phrase the output never stated.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output("log /admin (sta" + char + "tus: 200)",
                              "gobuster"),
                [],
            )
            self.assertEqual(
                import_output("nothing vul" + char + "nerable-ish",
                              "sqlmap"),
                [],
            )
            self.assertEqual(
                import_output("Parameter 'id' is" + char + "vulnerable",
                              "sqlmap"),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u0600", r"\u06dd", r"\u070f", r"\u0890",
                       r"\u08e2", r"\ud804\udcbd", r"\ud80d\udc30"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )

    def test_fullwidth_keys_severity_and_phrases_keep_findings(self):
        # Fullwidth spellings past the gobuster
        # clause -- a results, template-id or
        # vulnerabilities key, a status or
        # severity key or value, the sqlmap
        # phrases and the Nikto row marker --
        # matched nothing and dropped or buried
        # the finding, and a fullwidth Target or
        # Start Time wording hid the banner row
        # from its guard, while the plain
        # spelling was kept at its stated
        # severity with the banner kept out.
        def fw(text):
            return text.translate({
                ord(char): (
                    chr(0xFF01 + ord(char) - 0x21)
                    if 0x21 <= ord(char) <= 0x7E else 0x3000
                )
                for char in set(text) if char != "\n"
            })

        ffuf = (
            '{"' + fw("results") + '":[{"' + fw("url") + '":"'
            + fw("https://lab.example/admin") + '","'
            + fw("status") + '":200,"' + fw("length") + '":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium",
                  "https://lab.example/admin status=200 length=10")],
                chosen,
            )
        nuclei = (
            '{"' + fw("template-id") + '":"' + fw("exposed-panel")
            + '","' + fw("info") + '":{"' + fw("name")
            + '":"Panel","' + fw("severity") + '":"' + fw("high")
            + '"},"' + fw("matched-at")
            + '":"https://lab.example/admin"}'
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Panel", "high",
                  "exposed-panel https://lab.example/admin")],
                chosen,
            )
        nikto = (
            '{"' + fw("vulnerabilities") + '":[{"' + fw("msg")
            + '":"Real issue","' + fw("url") + '":"/x","'
            + fw("severity") + '":"' + fw("high") + '"}]}'
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                chosen,
            )
        sqlmap = fw(
            "sqlmap output\nParameter 'id' is vulnerable\n"
            "back-end DBMS: MySQL"
        )
        for chosen in ("sqlmap", "auto"):
            findings = import_output(sqlmap, chosen)
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("high", "Parameter 'id' is vulnerable"),
                 ("info", "back-end DBMS: MySQL")],
                chosen,
            )
        text = (
            fw("+ Server header leaks") + "\n"
            "+ " + fw("Target IP") + ": 192.0.2.1\n"
            "+ " + fw("Start Time") + ": now"
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(text, chosen)
            self.assertEqual(
                [(f.title, f.severity) for f in findings],
                [(fw("Server") + " " + fw("header") + " "
                      + fw("leaks"), "low")],
                chosen,
            )
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        escaped = (
            r'{"\uff52\uff45\uff53\uff55\uff4c\uff54\uff53":'
            r'[{"url":"/admin","status":200,"length":10}]}'
        )
        findings = import_output(escaped, "ffuf")
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200 length=10")],
        )
        # Garbage, empty, log-buried and squashed
        # spellings invent no finding.
        self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
        self.assertEqual(
            import_output('{"' + fw("results") + '":[]}', "ffuf"), []
        )
        self.assertEqual(
            import_output(fw("Parameter 'id' isvulnerable"), "sqlmap"),
            [],
        )
        self.assertEqual(import_output(fw("garbage"), "auto"), [])

    def test_c0_controls_and_del_inside_words_keep_findings(self):
        # The remaining C0 controls and DEL --
        # every control beside the separators and
        # the newline -- copied inside a JSON key
        # or token value, the gobuster status
        # word or the sqlmap phrases dropped or
        # buried the finding, a literal one inside
        # a JSON string broke the document whole,
        # and one inside the Nikto Target or Start
        # Time wording hid the banner row from its
        # guard, while the plain spelling was kept
        # at its stated severity, banner kept out.
        chars = [chr(cp) for cp in range(0x09)]
        chars += [chr(cp) for cp in range(0x0E, 0x1C)]
        chars += ["\x1f", "\x7f"]
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad'
                + char + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding, and one squashing
            # two stated words together states no
            # phrase the output never stated.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output(
                    "Parameter 'id' is" + char + "vulnerable", "sqlmap"
                ),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u0000", r"\u0007", r"\u001b", r"\u001f"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )

    def test_c1_controls_inside_words_keep_findings(self):
        # The C1 controls beside the next-line
        # character, copied inside a JSON key or
        # token value, the gobuster status word
        # or the sqlmap phrases, dropped or
        # buried the finding, and one inside the
        # Nikto Target or Start Time wording hid
        # the banner row from its guard, while
        # the plain spelling was kept at its
        # stated severity, banner kept out.
        chars = [chr(cp) for cp in range(0x80, 0xA0) if cp != 0x85]
        for char in chars:
            ffuf = (
                '{"res' + char + 'ults":[{"ur' + char + 'l":"/ad'
                + char + 'min","sta' + char + 'tus":"2' + char
                + '00","length":10}]}'
            )
            for chosen in ("ffuf", "auto"):
                findings = import_output(ffuf, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(char)),
                )
            nuclei = (
                '{"template' + char + '-id":"exposed-panel","info":'
                '{"name":"Panel","seve' + char + 'rity":"hi' + char
                + 'gh"},"mat' + char + 'ched-at":'
                '"https://lab.example/admin"}'
            )
            for chosen in ("nuclei", "auto"):
                findings = import_output(nuclei, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(char)),
                )
            nikto = (
                '{"vulner' + char + 'abilities":[{"ms' + char
                + 'g":"Real issue","url":"/x","severity":"hi'
                + char + 'gh"}]}'
            )
            findings = import_output(nikto, "nikto")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Real issue", "high", "/x")],
                repr(char),
            )
            gobuster = "/ad" + char + "min (sta" + char + "tus: 200)"
            for chosen in ("gobuster", "auto"):
                findings = import_output(gobuster, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered path returned HTTP 200",
                      "medium", "/admin status=200")],
                    (chosen, repr(char)),
                )
            sqlmap = (
                "sql" + char + "map output\n"
                "Parameter 'id' is vul" + char + "nerable\n"
                "back-end DB" + char + "MS: MySQL"
            )
            for chosen in ("sqlmap", "auto"):
                findings = import_output(sqlmap, chosen)
                self.assertEqual(
                    [(f.severity, f.evidence) for f in findings],
                    [("high", "Parameter 'id' is vulnerable"),
                     ("info", "back-end DBMS: MySQL")],
                    (chosen, repr(char)),
                )
            text = (
                "+ Ser" + char + "ver header leaks\n"
                "+ Tar" + char + "get IP: 192.0.2.1\n"
                "+ Start" + char + " Time: now"
            )
            for chosen in ("nikto", "auto"):
                findings = import_output(text, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Server header leaks", "low",
                      "+ Server header leaks")],
                    (chosen, repr(char)),
                )
            # Garbage, empty and log-buried
            # spellings carrying the character
            # invent no finding, and one squashing
            # two stated words together states no
            # phrase the output never stated.
            self.assertEqual(import_output("log line " + ffuf, "ffuf"), [])
            self.assertEqual(
                import_output('{"res' + char + 'ults":[]}', "ffuf"), []
            )
            self.assertEqual(
                import_output(
                    "Parameter 'id' is" + char + "vulnerable", "sqlmap"
                ),
                [],
            )
            self.assertEqual(import_output(char, "auto"), [])
        # The escaped spelling only appears once
        # the JSON is decoded, and reads the same.
        for escape in (r"\u0080", r"\u009b", r"\u009f"):
            escaped = (
                r'{"results":[{"url":"/admin","sta' + escape
                + r'tus":"2' + escape + r'00","length":10}]}'
            )
            findings = import_output(escaped, "ffuf")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                escape,
            )

    def test_ansi_sequences_in_text_output_keep_findings(self):
        # Terminal colour and hyperlink
        # sequences in copied gobuster and
        # sqlmap text split the status word and
        # clause and the stated phrases, or were
        # carried into the evidence as bracketed
        # parameters, while the plain spelling
        # was kept at its stated severity with
        # clean evidence.
        esc = "\x1b"
        gobuster = (
            esc + "[32m/admin" + esc + "[0m (" + esc + "[1mStatus"
            + esc + "[0m: " + esc + "[32m200" + esc + "[0m)"
        )
        for chosen in ("gobuster", "auto"):
            findings = import_output(gobuster, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered path returned HTTP 200",
                  "medium", "/admin status=200")],
                chosen,
            )
        findings = import_output(
            "/admin (Status: " + esc + "[33m403" + esc + "[0m)",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("info", "/admin status=403")],
        )
        # A hyperlink sequence states its link
        # text and nothing else, and the single
        # character control introducer with
        # parameters stated reads the same way.
        linked = (
            esc + "]8;;https://lab.example/admin" + esc + "\\/admin"
            + esc + "]8;;" + esc + "\\ (Status: 200)"
        )
        single = (
            "\u009b32m/admin\u009b0m (Status: \u009b32m200\u009b0m)"
        )
        for text in (linked, single):
            findings = import_output(text, "gobuster")
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200")],
                repr(text),
            )
        sqlmap = (
            esc + "[1msqlmap" + esc + "[0m output\n"
            + esc + "[31mParameter 'id' is " + esc + "[1mvul"
            + esc + "[31mnerable" + esc + "[0m\n"
            "back-" + esc + "[32mend DBMS: " + esc + "[32mMySQL"
            + esc + "[0m"
        )
        for chosen in ("sqlmap", "auto"):
            findings = import_output(sqlmap, chosen)
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("high", "Parameter 'id' is vulnerable"),
                 ("info", "back-end DBMS: MySQL")],
                chosen,
            )
        findings = import_output(
            "\u009b31mParameter 'id' is \u009b1mvulnerable\u009b0m",
            "sqlmap",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable")],
        )
        # Garbage, empty, log-buried and
        # squashed spellings invent no finding,
        # and an unterminated sequence swallows
        # no finding stated before it.
        self.assertEqual(
            import_output(esc + "[31mhello world" + esc + "[0m",
                          "gobuster"),
            [],
        )
        self.assertEqual(
            import_output(esc + "[31mhello" + esc + "[0m", "sqlmap"),
            [],
        )
        self.assertEqual(
            import_output(esc + "[31m" + esc + "[0m", "auto"), []
        )
        self.assertEqual(
            import_output("log " + gobuster, "gobuster"), []
        )
        self.assertEqual(
            import_output(
                "Parameter 'id' is" + esc + "[31mvulnerable",
                "sqlmap",
            ),
            [],
        )
        self.assertEqual(import_output(esc + "[31", "auto"), [])
        findings = import_output(
            "/admin (Status: 200) " + esc + "]8;;https://lab.example",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )

    def test_ansi_sequences_in_nikto_and_json_keep_findings(self):
        # Terminal sequences in Nikto text rows
        # were read one character at a time: the
        # parameters were carried into the title
        # and evidence, one around the row marker
        # dropped the row whole, and a charset
        # switch left its set name behind. Inside
        # a JSON key or severity value, literal
        # or escaped, the parameters split the
        # word and buried the finding at the
        # default severity, while the plain
        # spelling was kept at its stated one.
        esc = "\x1b"
        text = (
            esc + "[32m+" + esc + "[0m " + esc + "[31m/ad"
            + esc + "[31mmin" + esc + "(B: Directory indexing"
            + esc + "[0m\n"
            "+ Tar" + esc + "[31mget IP: 192.0.2.1" + esc + "[0m\n"
            "+ " + esc + "]8;;https://lab.example/x\x07/server-status"
            + esc + "]8;;\x07: Status page found"
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(text, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("/admin: Directory indexing", "low",
                  "+ /admin: Directory indexing"),
                 ("/server-status: Status page found", "low",
                  "+ /server-status: Status page found")],
                chosen,
            )
        nuclei = (
            '{"templ' + esc + '[31mate-id":"exposed-panel","info":'
            '{"name":"Panel","seve' + esc + '[31mrity":"hi'
            + esc + '[31mgh"},"matched-at":'
            '"https://lab.example/admin"}'
        )
        escaped = (
            r'{"templ\u001b[31mate-id":"exposed-panel","info":'
            r'{"name":"Panel","seve\u001b[31mrity":"hi'
            r'\u001b[31mgh"},"matched-at":'
            r'"https://lab.example/admin"}'
        )
        for spelling in (nuclei, escaped):
            for chosen in ("nuclei", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(spelling)),
                )
        ffuf = (
            r'{"results":[{"url":"/admin",'
            r'"sta\u001b[31mtus":"2\u001b[31m00","length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nikto = (
            r'{"vulnerabilities":[{"msg":"Real '
            r'\u001b[31missue\u001b[0m","url":"/x",'
            r'"severity":"hi\u001b[31mgh"}]}'
        )
        findings = import_output(nikto, "nikto")
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("Real issue", "high", "/x")],
        )
        # Garbage, empty, log-buried and banner
        # spellings invent no finding, and a
        # sequence left unterminated on the
        # banner row swallows no finding stated
        # on the row after it.
        self.assertEqual(
            import_output(esc + "[31mhello world" + esc + "[0m",
                          "nikto"),
            [],
        )
        self.assertEqual(
            import_output(esc + "[31m" + esc + "[0m", "auto"), []
        )
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )
        self.assertEqual(
            import_output(
                "+ " + esc + "[31mTarget IP: 192.0.2.1" + esc + "[0m",
                "nikto",
            ),
            [],
        )
        findings = import_output(
            "+ Target: lab " + esc + "]8;;https://lab.example\n"
            "+ /admin: found\x07",
            "nikto",
        )
        self.assertEqual(
            [(f.title, f.evidence) for f in findings],
            [("/admin: found", "+ /admin: found")],
        )

    def test_fullwidth_json_structure_keeps_findings(self):
        # Fullwidth structural punctuation in a
        # copied JSON document -- braces,
        # brackets, colon, comma, the quote
        # delimiting a string and the digits of
        # a number between tokens -- failed the
        # whole parse, so every finding in the
        # document dropped, while the plain
        # spelling was kept at its stated
        # severity. Inside a string the same
        # characters are stated text and stay.
        ffuf = (
            "｛＂results＂：［｛＂url＂：＂/admin＂，"
            "＂status＂：２００，＂length＂：１０｝］｝"
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nuclei = (
            "｛\"template-id\"：\"exposed-panel\"，\"info\"："
            "｛\"name\"：\"Panel\"，\"severity\"：\"high\"｝，"
            "\"matched-at\"：\"https://lab.example/admin\"｝"
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Panel", "high",
                  "exposed-panel https://lab.example/admin")],
                chosen,
            )
        nikto = (
            "｛\"vulnerabilities\"：［｛\"msg\"：\"a：b，｛c｝\"，"
            "\"url\"：\"/x\"，\"severity\"：\"high\"｝］｝"
        )
        findings = import_output(nikto, "nikto")
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("a：b，｛c｝", "high", "/x")],
        )
        # A document beside log lines states the
        # same routes; garbage, empty and
        # log-buried spellings invent nothing.
        findings = import_output(
            "starting scan\n" + ffuf + "\ndone", "ffuf"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200 length=10")],
        )
        self.assertEqual(import_output("｛hello｝", "auto"), [])
        self.assertEqual(
            import_output("｛＂results＂：［］｝", "ffuf"), []
        )
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )

    def test_decorative_letters_in_keys_and_severity_keep_findings(self):
        # Mathematical bold and circled letters
        # copied into a JSON key or severity
        # value matched nothing: a results or
        # template key dropped the finding and a
        # stated high severity was buried at the
        # default, while the plain spelling was
        # kept at its stated severity. The same
        # spelling in the gobuster status word
        # and the sqlmap phrases dropped those
        # findings, and in the Nikto Target
        # wording hid the banner row from its
        # guard. Free text and paths state what
        # they stated and stay as stated.
        ffuf = (
            '{"ⓡⓔⓢⓤⓛⓣⓢ":[{"url":"/admin",'
            '"𝐬𝐭𝐚𝐭𝐮𝐬":200,"length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nuclei = (
            '{"𝐭𝐞𝐦𝐩𝐥𝐚𝐭𝐞-𝐢𝐝":"exposed-panel","info":'
            '{"name":"Panel","severity":"ⓗⓘⓖⓗ"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        escaped = (
            r'{"template-id":"exposed-panel","info":'
            r'{"name":"Panel","severity":'
            r'"\u24d7\u24d8\u24d6\u24d7"},'
            r'"matched-at":"https://lab.example/admin"}'
        )
        for spelling in (nuclei, escaped):
            for chosen in ("nuclei", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(spelling)),
                )
        nikto = (
            '{"vulnerabilities":[{"msg":"𝐑𝐞𝐚𝐥 issue",'
            '"url":"/x","severity":"𝐡𝐢𝐠𝐡"}]}'
        )
        findings = import_output(nikto, "nikto")
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("𝐑𝐞𝐚𝐥 issue", "high", "/x")],
        )
        for chosen in ("gobuster", "auto"):
            findings = import_output(
                "/𝐚𝐝𝐦𝐢𝐧 (𝐬𝐭𝐚𝐭𝐮𝐬: 200)", chosen
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/𝐚𝐝𝐦𝐢𝐧 status=200")],
                chosen,
            )
        sqlmap = (
            "Parameter: id is 𝐯𝐮𝐥𝐧𝐞𝐫𝐚𝐛𝐥𝐞. "
            "back-end DBMS: MySQL"
        )
        for chosen in ("sqlmap", "auto"):
            findings = import_output(sqlmap, chosen)
            self.assertEqual(
                [f.severity for f in findings],
                ["high", "info"],
                chosen,
            )
        text = (
            "+ 𝐓𝐚𝐫𝐠𝐞𝐭 IP: 192.0.2.1\n"
            "+ /admin: Directory indexing"
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(text, chosen)
            self.assertEqual(
                [(f.title, f.severity) for f in findings],
                [("/admin: Directory indexing", "low")],
                chosen,
            )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no
        # finding, and a superscript digit
        # states no count and is never respelled
        # into one.
        self.assertEqual(import_output("𝐡𝐞𝐥𝐥𝐨", "auto"), [])
        self.assertEqual(
            import_output('{"ⓡⓔⓢⓤⓛⓣⓢ":[]}', "ffuf"), []
        )
        self.assertEqual(import_output("log " + ffuf, "ffuf"), [])
        self.assertEqual(
            import_output(
                "Parameter: id is𝐯𝐮𝐥𝐧𝐞𝐫𝐚𝐛𝐥𝐞", "sqlmap"
            ),
            [],
        )
        self.assertEqual(
            import_output("+ 𝐓𝐚𝐫𝐠𝐞𝐭 IP: 192.0.2.1", "nikto"),
            [],
        )
        superscript = import_output(
            '{"results":[{"url":"/a","status":"²⁰⁰"}]}', "ffuf"
        )
        self.assertEqual(
            (superscript[0].title, superscript[0].severity),
            ("Discovered route returned HTTP", "info"),
        )

    def test_combining_marks_inside_words_keep_findings(self):
        # A combining mark copied inside a word
        # split a JSON key, a severity or status
        # value, the gobuster status word and
        # the sqlmap phrases into spellings no
        # parser recognised, dropping or burying
        # the finding, and one inside the Nikto
        # Target wording hid the banner row from
        # its guard, while the plain spelling
        # was kept at its stated severity. A mark
        # closing a word in free text is part of
        # its last letter and stays as stated.
        mark = "\u0301"
        ffuf = (
            '{"resu' + mark + 'lts":[{"url":"/admin",'
            '"sta' + mark + 'tus":"2' + mark + '00",'
            '"length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nuclei = (
            '{"templ' + mark + 'ate-id":"exposed-panel",'
            '"info":{"name":"Panel","seve' + mark
            + 'rity":"hi' + mark + 'gh"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        escaped = (
            r'{"templ\u0301ate-id":"exposed-panel",'
            r'"info":{"name":"Panel",'
            r'"severity":"hi\u0301gh"},'
            r'"matched-at":"https://lab.example/admin"}'
        )
        for spelling in (nuclei, escaped):
            for chosen in ("nuclei", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(spelling)),
                )
        nikto = (
            '{"vulnerabilities":[{"msg":"Cafe' + mark
            + ' issue","url":"/x","severity":"hi'
            + mark + 'gh"}]}'
        )
        findings = import_output(nikto, "nikto")
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("Cafe" + mark + " issue", "high", "/x")],
        )
        for chosen in ("gobuster", "auto"):
            findings = import_output(
                "/ad" + mark + "min (sta" + mark + "tus: 200)",
                chosen,
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/ad" + mark + "min status=200")],
                chosen,
            )
        sqlmap = (
            "Parameter: id is vulnera" + mark + "ble. "
            "back-e" + mark + "nd DBMS: MySQL"
        )
        for chosen in ("sqlmap", "auto"):
            findings = import_output(sqlmap, chosen)
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("high",
                  "Parameter: id is vulnerable. "
                  "back-end DBMS: MySQL"),
                 ("info",
                  "Parameter: id is vulnerable. "
                  "back-end DBMS: MySQL")],
                chosen,
            )
        text = (
            "+ Tar" + mark + "get IP: 192.0.2.1\n"
            "+ /admin: Directory indexing"
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(text, chosen)
            self.assertEqual(
                [(f.title, f.severity) for f in findings],
                [("/admin: Directory indexing", "low")],
                chosen,
            )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no finding.
        self.assertEqual(
            import_output("hel" + mark + "lo", "auto"), []
        )
        self.assertEqual(
            import_output(
                '{"resu' + mark + 'lts":[]}', "ffuf"
            ),
            [],
        )
        self.assertEqual(import_output("log " + ffuf, "ffuf"), [])
        self.assertEqual(
            import_output(
                "Parameter: id isvulnera" + mark + "ble",
                "sqlmap",
            ),
            [],
        )
        self.assertEqual(
            import_output(
                "+ Tar" + mark + "get IP: 192.0.2.1", "nikto"
            ),
            [],
        )

    def test_carriage_return_progress_line_keeps_findings(self):
        # A progress line ends at its carriage
        # return, so the row or document stated
        # after one starts its own line, exactly
        # as after a newline. Reading the return
        # as a space buried a gobuster row inside
        # the progress line and dropped every
        # ffuf, nuclei and Nikto finding in a
        # document stated after one, while the
        # same spellings after a newline were
        # kept at their stated severity.
        gobuster = (
            "Progress: 10/100\rProgress: 50/100\r"
            "/admin (Status: 200)\n"
        )
        for chosen in ("gobuster", "auto"):
            findings = import_output(gobuster, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered path returned HTTP 200",
                  "medium", "/admin status=200")],
                chosen,
            )
        ffuf = (
            'Progress: 1/2\r{"results":[{"url":"/admin",'
            '"status":200,"length":10}]}\n'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nuclei = (
            'progress\r{"template-id":"exposed-panel",'
            '"info":{"name":"Panel","severity":"high"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Panel", "high",
                  "exposed-panel https://lab.example/admin")],
                chosen,
            )
        nikto = (
            'progress\r{"vulnerabilities":[{"msg":"Real issue",'
            '"url":"/x","severity":"high"}]}'
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Real issue", "high", "/x")],
                chosen,
            )
        # A return inside a word still states
        # nothing, and a carriage-return line
        # ending still ends its row.
        findings = import_output(
            "/ad\rmin (Status: 200)", "gobuster"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )
        findings = import_output(
            "/admin (Sta\rtus: 200)", "gobuster"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )
        findings = import_output(
            "Progress: 10\r\n/admin (Status: 200)\r\n",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no finding:
        # a row or document buried after a space
        # on the same line stays buried.
        self.assertEqual(
            import_output("Progress: 10/100\rhello", "auto"), []
        )
        self.assertEqual(import_output("\r", "auto"), [])
        self.assertEqual(
            import_output(
                "log /admin (Status: 200)", "gobuster"
            ),
            [],
        )
        self.assertEqual(
            import_output(
                'log {"results":[{"url":"/admin",'
                '"status":200}]}',
                "ffuf",
            ),
            [],
        )
        self.assertEqual(
            import_output(
                "Parameter: id isvulnerable", "sqlmap"
            ),
            [],
        )
        self.assertEqual(
            import_output(
                "progress\r+ Target IP: 192.0.2.1", "nikto"
            ),
            [],
        )

    def test_ligature_letters_in_keys_keep_findings(self):
        # A ligature letter copied into a judged
        # word states the letters it joins:
        # left in place a findings key dropped
        # the Nikto finding whole and a status
        # key or status word buried or dropped
        # the route, while the plain spelling
        # was kept at its stated severity. Free
        # text and paths state what they stated
        # and stay as stated.
        nikto = (
            '{"\ufb01ndings":[{"msg":"\ufb01le issue",'
            '"url":"/x","severity":"high"}]}'
        )
        escaped = (
            r'{"\ufb01ndings":[{"msg":"Real issue",'
            r'"url":"/x","severity":"high"}]}'
        )
        for spelling, title in (
            (nikto, "\ufb01le issue"),
            (escaped, "Real issue"),
        ):
            for chosen in ("nikto", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [(title, "high", "/x")],
                    (chosen, repr(spelling)),
                )
        ffuf = (
            '{"results":[{"url":"/admin",'
            '"\ufb06atus":200,"length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        for chosen in ("gobuster", "auto"):
            findings = import_output(
                "/\ufb01le (\ufb06atus: 200)", chosen
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/\ufb01le status=200")],
                chosen,
            )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no
        # finding, a superscript digit states no
        # count, and a symbol whose plain form
        # spells a word states no severity.
        self.assertEqual(
            import_output("\ufb01le hello", "auto"), []
        )
        self.assertEqual(
            import_output('{"\ufb01ndings":[]}', "nikto"), []
        )
        self.assertEqual(
            import_output("log " + nikto, "nikto"), []
        )
        self.assertEqual(
            import_output(
                "Parameter: id isvulnerable", "sqlmap"
            ),
            [],
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"),
            [],
        )
        superscript = import_output(
            '{"results":[{"url":"/a","status":"\u00b2\u2070\u2070"}]}',
            "ffuf",
        )
        self.assertEqual(
            (superscript[0].title, superscript[0].severity),
            ("Discovered route returned HTTP", "info"),
        )
        symbol = import_output(
            '{"template-id":"t","info":{"name":"X",'
            '"severity":"\u2122"}}',
            "nuclei",
        )
        self.assertEqual(symbol[0].severity, "info")

    def test_single_character_terminal_sequences_keep_findings(self):
        # A single-character terminal sequence
        # -- a reset or a line move -- was read
        # one character at a time: removing the
        # escape alone left its final letter
        # ahead of the status word, a severity,
        # the sqlmap phrases and the Nikto row
        # marker, and ahead of the Target
        # wording it hid the banner row from
        # its guard, so a banner was reported
        # as a finding, while the plain
        # spelling was kept at its stated
        # severity.
        esc = "\x1b"
        for chosen in ("gobuster", "auto"):
            findings = import_output(
                "/admin (" + esc + "cStatus: 200)", chosen
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200")],
                chosen,
            )
        findings = import_output(
            esc + "c/admin" + esc + "D (Status" + esc + "c: 200)",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )
        findings = import_output(
            "Parameter 'id' is " + esc + "cvulnerable\n"
            "back-" + esc + "cend DBMS: MySQL",
            "sqlmap",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable"),
             ("info", "back-end DBMS: MySQL")],
        )
        findings = import_output(
            "+ " + esc + "cTarget IP: 192.0.2.1\n"
            + esc + "c+ /admin: found",
            "nikto",
        )
        self.assertEqual(
            [(f.title, f.severity, f.evidence) for f in findings],
            [("/admin: found", "low", "+ /admin: found")],
        )
        nuclei = (
            '{"template-id":"exposed-panel","info":'
            '{"name":"Panel","severity":"' + esc + 'chigh"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        escaped = (
            r'{"template-id":"exposed-panel","info":'
            r'{"name":"Panel","severity":"\u001bchigh"},'
            r'"matched-at":"https://lab.example/admin"}'
        )
        for spelling in (nuclei, escaped):
            for chosen in ("nuclei", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "exposed-panel https://lab.example/admin")],
                    (chosen, repr(spelling)),
                )
        ffuf = (
            r'{"\u001bcresults":[{"url":"/admin",'
            r'"status":200,"length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium", "/admin status=200 length=10")],
                chosen,
            )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no
        # finding, and a bare escape copied
        # inside a word, whose next letter
        # states the word, still states
        # nothing on its own.
        self.assertEqual(
            import_output(esc + "chello world", "gobuster"), []
        )
        self.assertEqual(import_output(esc + "c", "auto"), [])
        self.assertEqual(
            import_output(
                "log /admin (" + esc + "cStatus: 200)", "gobuster"
            ),
            [],
        )
        self.assertEqual(
            import_output(
                "Parameter 'id' is" + esc + "cvulnerable",
                "sqlmap",
            ),
            [],
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"), []
        )
        findings = import_output(
            "/admin (Sta" + esc + "tus: 2" + esc + "00)",
            "gobuster",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200")],
        )

    def test_single_quoted_and_trailing_comma_json_keep_findings(self):
        # A document copied with single-quoted
        # strings, or a comma trailing the last
        # member or element, failed the whole
        # parse, so every finding in it dropped,
        # while the plain spelling was kept at
        # its stated severity. An apostrophe or
        # a comma inside a string is stated
        # text and stays.
        ffuf = (
            "{'results':[{'url':'/admin','status':200,"
            "'length':10}]}"
        )
        trailing = (
            '{\n "results": [\n'
            '  {"url": "/admin", "status": 200, "length": 10,},\n'
            " ],\n}"
        )
        for spelling in (ffuf, trailing):
            for chosen in ("ffuf", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(spelling)),
                )
        nuclei = (
            "{'template-id':'exposed-panel','info':"
            "{'name':'Panel','severity':'high'},"
            "'matched-at':'https://lab.example/admin',}"
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Panel", "high",
                  "exposed-panel https://lab.example/admin")],
                chosen,
            )
        nikto = (
            r"{'vulnerabilities':[{'msg':'It\'s real',"
            r"'url':'/x','severity':'high',}]}"
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("It's real", "high", "/x")],
                chosen,
            )
        findings = import_output(
            '{"results":[{"url":"/admin, }","status":200}],'
            '"note":"it\'s fine"}',
            "ffuf",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin, } status=200 length=")],
        )
        # Garbage, empty, log-buried and
        # banner spellings invent no finding,
        # and a doubled or leading comma, a
        # missing comma, an unquoted key or a
        # literal the grammar never stated
        # still states no document.
        self.assertEqual(
            import_output("{'hello':'world'}", "auto"), []
        )
        self.assertEqual(
            import_output('{"hello":"world",}', "auto"), []
        )
        self.assertEqual(import_output("{'results':[]}", "auto"), [])
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )
        self.assertEqual(
            import_output(
                "log " + trailing.replace("\n", " "), "ffuf"
            ),
            [],
        )
        self.assertEqual(
            import_output(
                "don't " + trailing.replace("\n", " ") + " can't",
                "ffuf",
            ),
            [],
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"), []
        )
        for spelling in (
            '{"results":[{"url":"/admin",,"status":200}]}',
            '{"results":[,{"url":"/admin","status":200}]}',
            '{"results":[{"url":"/admin" "status":200}]}',
            "{results:[{url:'/admin',status:200}]}",
            "{'results':[{'url':'/admin','status':200,"
            "'ok':undefined}]}",
        ):
            self.assertEqual(
                import_output(spelling, "ffuf"), [], repr(spelling)
            )

    def test_small_capital_words_keep_findings(self):
        # A small capital letter copied into a
        # judged word states its letter: left in
        # place a results, findings or template
        # key dropped the finding whole, a high
        # or critical severity was buried at the
        # default, the gobuster status word and
        # the sqlmap phrase matched nothing, and
        # the banner wording hid its row from
        # the guard, while the plain spelling
        # was kept at its stated severity. Free
        # text and paths state what they stated
        # and stay as stated.
        ffuf = (
            '{"\u0280\u1d07\ua731\u1d1c\u029f\u1d1b\ua731":'
            '[{"url":"/admin","status":200,"length":10}]}'
        )
        for chosen in ("ffuf", "auto"):
            findings = import_output(ffuf, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Discovered route returned HTTP 200",
                  "medium", "/admin status=200 length=10")],
                chosen,
            )
        nikto = (
            '{"\ua730\u026a\u0274\u1d05\u026a\u0274\u0262\ua731":'
            '[{"msg":"\ua730\u026a\u029f\u1d07 issue",'
            '"url":"/x","severity":'
            '"\u1d04\u0280\u026a\u1d1b\u026a\u1d04\u1d00\u029f"}]}'
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("\ua730\u026a\u029f\u1d07 issue",
                  "critical", "/x")],
                chosen,
            )
        nuclei = (
            '{"\u1d1b\u1d07\u1d0d\u1d18\u029f\u1d00\u1d1b\u1d07-id":"t",'
            '"info":{"name":"Panel","severity":'
            '"\u029c\u026a\u0262\u029c"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        escaped = (
            r'{"\u1d1bemplate-id":"t","info":'
            r'{"name":"Panel","severity":"\u029cigh"},'
            r'"matched-at":"https://lab.example/admin"}'
        )
        for spelling in (nuclei, escaped):
            for chosen in ("nuclei", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Panel", "high",
                      "t https://lab.example/admin")],
                    (chosen, repr(spelling)),
                )
        for chosen in ("gobuster", "auto"):
            findings = import_output(
                "/\ua730\u026a\u029f\u1d07 "
                "(\ua731\u1d1b\u1d00\u1d1b\u1d1c\ua731: 200)",
                chosen,
            )
            self.assertEqual(
                [(f.severity, f.evidence) for f in findings],
                [("medium",
                  "/\ua730\u026a\u029f\u1d07 status=200")],
                chosen,
            )
        findings = import_output(
            "Parameter 'id' is "
            "\u1d20\u1d1c\u029f\u0274\u1d07\u0280\u1d00"
            "\u0299\u029f\u1d07",
            "sqlmap",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("high", "Parameter 'id' is vulnerable")],
        )
        findings = import_output(
            "+ \u1d1b\u1d00\u0280\u0262\u1d07\u1d1b "
            "Host: example\n"
            "+ \ua731\u1d1b\u1d00\u0280\u1d1b "
            "\u1d1b\u026a\u1d0d\u1d07: now\n"
            "+ /admin: found",
            "nikto",
        )
        self.assertEqual(
            [(f.title, f.severity, f.evidence)
             for f in findings],
            [("/admin: found", "low", "+ /admin: found")],
        )
        # Garbage, empty, log-buried, squashed
        # and banner spellings invent no
        # finding, and a hooked small capital
        # states no plain letter.
        self.assertEqual(
            import_output(
                "\u029c\u1d07\u029f\u029f\u1d0f world", "auto"
            ),
            [],
        )
        self.assertEqual(
            import_output(
                '{"\ua730\u026a\u0274\u1d05\u026a\u0274'
                '\u0262\ua731":[]}',
                "nikto",
            ),
            [],
        )
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )
        self.assertEqual(
            import_output(
                "Parameter 'id' is"
                "\u1d20\u1d1c\u029f\u0274\u1d07\u0280\u1d00"
                "\u0299\u029f\u1d07",
                "sqlmap",
            ),
            [],
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"),
            [],
        )
        hooked = import_output(
            '{"template-id":"t","info":{"name":"X",'
            '"severity":"\u029c\u026a\u029b\u029c"}}',
            "nuclei",
        )
        self.assertEqual(hooked[0].severity, "info")

    def test_curly_quoted_json_keeps_findings(self):
        # A document copied with curly quotes
        # delimiting its strings failed the
        # whole parse, so every ffuf, nuclei
        # and Nikto finding in it dropped,
        # while the plain spelling was kept at
        # its stated severity. A curly quote or
        # an apostrophe inside a string is
        # stated text and stays.
        ffuf = (
            "{\u201cresults\u201d:[{\u201curl\u201d:"
            "\u201c/admin\u201d,\u201cstatus\u201d:200,"
            "\u201clength\u201d:10}]}"
        )
        single = (
            "{\u2018results\u2019:[{\u2018url\u2019:"
            "\u2018/admin\u2019,\u2018status\u2019:200,"
            "\u2018length\u2019:10}]}"
        )
        for spelling in (ffuf, single):
            for chosen in ("ffuf", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(spelling)),
                )
        nuclei = (
            "{\u201ctemplate-id\u201d:\u201ct\u201d,"
            "\u201cinfo\u201d:{\u201cname\u201d:"
            "\u201cPanel\u201d,\u201cseverity\u201d:"
            "\u201chigh\u201d},\u201cmatched-at\u201d:"
            "\u201chttps://lab.example/admin\u201d}"
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Panel", "high",
                  "t https://lab.example/admin")],
                chosen,
            )
        nikto = (
            "{\u2018vulnerabilities\u2019:"
            "[{\u2018msg\u2019:\u2018don\u2019t panic\u2019,"
            "\u2018url\u2019:\u2018/x\u2019,"
            "\u2018severity\u2019:\u2018high\u2019}]}"
        )
        quoted = (
            "{\u201cvulnerabilities\u201d:"
            "[{\u201cmsg\u201d:\u201csay \u2018hi\u2019 "
            "now\u201d,\u201curl\u201d:\u201c/x\u201d,"
            "\u201cseverity\u201d:\u201chigh\u201d}]}"
        )
        escaped = (
            "{\u201cvulnerabilities\u201d:"
            "[{\u201cmsg\u201d:\u201ca\\\u201db\u201d,"
            "\u201curl\u201d:\u201c/x\u201d,"
            "\u201cseverity\u201d:\u201chigh\u201d}]}"
        )
        for spelling, title in (
            (nikto, "don\u2019t panic"),
            (quoted, "say \u2018hi\u2019 now"),
            (escaped, "a\u201db"),
        ):
            for chosen in ("nikto", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [(title, "high", "/x")],
                    (chosen, repr(spelling)),
                )
        findings = import_output(
            '{"vulnerabilities":[{"msg":'
            '"don\u2019t panic \u201cnow\u201d",'
            '"url":"/x","severity":"high"}]}',
            "nikto",
        )
        self.assertEqual(
            [(f.title, f.severity, f.evidence)
             for f in findings],
            [("don\u2019t panic \u201cnow\u201d", "high", "/x")],
        )
        # A stray curly quote on a log line
        # swallows no document stated after it.
        findings = import_output(
            "\u201cunclosed log line\n" + ffuf, "auto"
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200 length=10")],
        )
        # Garbage, empty, log-buried and
        # banner spellings invent no finding,
        # and a doubled or missing comma or an
        # unquoted key still states no
        # document.
        self.assertEqual(
            import_output(
                "{\u201chello\u201d:\u201cworld\u201d}", "auto"
            ),
            [],
        )
        self.assertEqual(
            import_output("{\u201cresults\u201d:[]}", "auto"),
            [],
        )
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )
        self.assertEqual(
            import_output(
                "say \u201chi\u201d " + ffuf, "ffuf"
            ),
            [],
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"),
            [],
        )
        for spelling in (
            "{\u201cresults\u201d:[{\u201curl\u201d:"
            "\u201c/admin\u201d,,\u201cstatus\u201d:200}]}",
            "{\u201cresults\u201d:[{\u201curl\u201d:"
            "\u201c/admin\u201d \u201cstatus\u201d:200}]}",
            "{results:[{\u201curl\u201d:\u201c/admin\u201d,"
            "\u201cstatus\u201d:200}]}",
        ):
            self.assertEqual(
                import_output(spelling, "ffuf"), [],
                repr(spelling),
            )

    def test_commented_json_keeps_findings(self):
        # A line or block comment stated
        # between tokens dropped the whole
        # document, while the plain spelling
        # was kept at its stated severity.
        ffuf = (
            '{"results": /* routes */ [{"url":'
            '"/admin", // hit\n"status":200,'
            '"length":10}]}'
        )
        for spelling in (
            ffuf,
            "/* run */ " + ffuf,
            "// run\n" + ffuf,
            '{"results":[{"url":"/admin",'
            '"status":200,"length":10, /*x*/}]}',
        ):
            for chosen in ("ffuf", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(spelling)),
                )
        nuclei = (
            '// run\n{"template-id":"t","info":'
            '{"name":"Panel","severity":"high"},'
            '"matched-at":"https://lab.example/admin"}'
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Panel", "high",
                  "t https://lab.example/admin")],
                chosen,
            )
        # A comment marker inside a string is
        # stated text and stays verbatim.
        nikto = (
            '{"vulnerabilities":[{"msg":'
            '"see http://lab.example // note /*x*/",'
            '"url":"/x","severity":"high"}]}'
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("see http://lab.example // note /*x*/",
                  "high", "/x")],
                chosen,
            )
        # An unterminated block comment
        # swallows no document stated after it.
        findings = import_output(
            "/* open\n"
            '{"results":[{"url":"/admin",'
            '"status":200,"length":10}]}',
            "auto",
        )
        self.assertEqual(
            [(f.severity, f.evidence) for f in findings],
            [("medium", "/admin status=200 length=10")],
        )
        # Garbage, empty, commented-out,
        # log-buried and banner spellings
        # invent no finding.
        plain = (
            '{"results":[{"url":"/admin",'
            '"status":200,"length":10}]}'
        )
        self.assertEqual(import_output("/*x*/", "auto"), [])
        self.assertEqual(
            import_output('{"results":[]} /*x*/', "auto"), []
        )
        self.assertEqual(import_output("// " + plain, "ffuf"), [])
        self.assertEqual(
            import_output("/* " + plain + " */", "ffuf"), []
        )
        self.assertEqual(
            import_output("log /*x*/ " + plain, "ffuf"), []
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"), []
        )

    def test_capitalised_literal_json_keeps_findings(self):
        # A True, False or None literal stated
        # between tokens dropped the whole
        # document, while the plain spelling
        # was kept at its stated severity.
        ffuf = (
            '{"results":[{"url":"/admin",'
            '"status":200,"length":10,'
            '"ok":True,"bad":False,"note":None}]}'
        )
        single = (
            "{'results':[{'url':'/admin',"
            "'status':200,'length':10,"
            "'ok':True,'note':None}]}"
        )
        for spelling in (ffuf, single):
            for chosen in ("ffuf", "auto"):
                findings = import_output(spelling, chosen)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence)
                     for f in findings],
                    [("Discovered route returned HTTP 200",
                      "medium", "/admin status=200 length=10")],
                    (chosen, repr(spelling)),
                )
        nuclei = (
            '{"template-id":"t","info":'
            '{"name":"Panel","severity":"high"},'
            '"matched-at":"https://lab.example/admin",'
            '"verified":True,"note":None}'
        )
        for chosen in ("nuclei", "auto"):
            findings = import_output(nuclei, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("Panel", "high",
                  "t https://lab.example/admin")],
                chosen,
            )
        # The same word inside a string is
        # stated text and stays verbatim, and
        # a None severity states no severity,
        # so the default stands.
        nikto = (
            '{"vulnerabilities":[{"msg":'
            '"True None False","url":"/x",'
            '"severity":None}]}'
        )
        for chosen in ("nikto", "auto"):
            findings = import_output(nikto, chosen)
            self.assertEqual(
                [(f.title, f.severity, f.evidence)
                 for f in findings],
                [("True None False", "low", "/x")],
                chosen,
            )
        # Garbage, empty, log-buried and
        # banner spellings invent no finding,
        # and a longer word carrying the
        # literal, or an unquoted key, still
        # states no document.
        self.assertEqual(
            import_output('{"hello":True}', "auto"), []
        )
        self.assertEqual(
            import_output('{"results":[],"ok":True}', "auto"),
            [],
        )
        self.assertEqual(
            import_output("log " + ffuf, "ffuf"), []
        )
        self.assertEqual(
            import_output("+ Target IP: 192.0.2.1", "nikto"), []
        )
        for spelling in (
            '{"results":[{"url":"/admin",'
            '"status":200,"ok":Truex}]}',
            '{"results":[{"url":"/admin",'
            '"status":200,"ok":xNone}]}',
            '{results:[{"url":"/admin",'
            '"status":200,"ok":True}]}',
        ):
            self.assertEqual(
                import_output(spelling, "ffuf"), [],
                repr(spelling),
            )

    def test_ffuf_and_gobuster_imports(self):
        ffuf = json.dumps({"results": [{"url": "https://lab.example/admin", "status": 200, "length": 123}]})
        self.assertEqual(import_output(ffuf, "ffuf")[0].severity, "medium")
        gobuster = "/admin (Status: 200) [Size: 123]"
        self.assertEqual(import_output(gobuster, "gobuster")[0].sources, ["gobuster"])

    def test_nikto_and_sqlmap_imports(self):
        self.assertTrue(import_output("+ /admin/: Admin login page found", "nikto"))
        sqlmap = "Parameter: id (GET) is vulnerable. back-end DBMS: MySQL"
        findings = import_output(sqlmap, "sqlmap")
        self.assertTrue(any(f.severity == "high" for f in findings))

    def test_nikto_non_string_title_and_url_invent_no_repr_finding(self):
        # str() coercion turned msg 123, ["a"], true
        # and url {"u": 1}, 456 into repr titles and
        # evidence the output never stated, and a
        # non-string first alias shadowed a real later
        # spelling. Only strings name a title/location.
        for row in (
            {"msg": 123, "url": "/x"},
            {"msg": ["a"], "url": {"u": 1}},
            {"msg": True, "url": 456},
            {"title": {"t": 1}},
        ):
            findings = import_output(json.dumps([row]), "nikto")
            self.assertEqual(findings[0].title, "Nikto finding", repr(row))
            self.assertNotIn("123", findings[0].evidence)
            self.assertNotIn("{", findings[0].evidence)
            self.assertNotIn("[", findings[0].evidence)
        real = import_output(
            json.dumps([{"msg": 123, "message": "Real msg", "url": 123, "uri": "/real"}]),
            "nikto",
        )
        self.assertEqual((real[0].title, real[0].evidence), ("Real msg", "/real"))
        kept = import_output(json.dumps([{"msg": "Real", "url": "/admin"}]), "nikto")
        self.assertEqual((kept[0].title, kept[0].evidence), ("Real", "/admin"))

    def test_nuclei_non_string_name_template_target_invent_no_repr_finding(self):
        # str()/f-string coercion turned name 123,
        # template ["tpl"], target {"u": 1} and true
        # into repr titles/evidence the output never
        # stated, and a non-string first alias
        # shadowed a real later spelling.
        for row in (
            {"info": {"name": 123, "severity": "high"}, "template-id": ["tpl"], "matched-at": {"u": 1}},
            {"info": {"name": True}, "templateID": 789, "matched-at": 1011},
            {"info": {"name": {"n": 1}}, "template-id": 456, "host": ["h"]},
        ):
            findings = import_output(json.dumps(row), "nuclei")
            self.assertEqual(findings[0].title, "Nuclei finding", repr(row))
            self.assertEqual(findings[0].evidence, "", repr(row))
        real = import_output(
            json.dumps(
                {
                    "info": {"name": 123, "severity": 999},
                    "template-id": ["tpl"],
                    "templateID": "real-tpl",
                    "severity": "medium",
                    "matched-at": {"u": 1},
                    "host": 456,
                    "url": "https://lab.example/x",
                }
            ),
            "nuclei",
        )
        self.assertEqual((real[0].title, real[0].severity), ("real-tpl", "medium"))
        self.assertEqual(real[0].evidence, "real-tpl https://lab.example/x")
        kept = import_output(
            json.dumps(
                {
                    "template-id": "missing-hsts",
                    "info": {"name": "Missing HSTS", "severity": "high"},
                    "matched-at": "https://lab.example",
                }
            ),
            "nuclei",
        )
        self.assertEqual((kept[0].title, kept[0].severity), ("Missing HSTS", "high"))
        self.assertEqual(kept[0].evidence, "missing-hsts https://lab.example")

    def test_ffuf_non_string_url_invents_no_repr_finding(self):
        # f-string coercion turned url 123, ["/admin"]
        # and input {"FUZZ": "admin"} into repr
        # evidence, and a non-string url shadowed a
        # real input spelling.
        for row in (
            {"url": 123, "status": 200, "length": 10},
            {"url": ["/admin"], "status": 200},
            {"input": {"FUZZ": "admin"}, "status": 200},
            {"url": True, "status": 403},
        ):
            findings = import_output(json.dumps({"results": [row]}), "ffuf")
            self.assertTrue(findings[0].evidence.startswith("discovered path status="), repr(row))
            self.assertNotIn("{", findings[0].evidence)
            self.assertNotIn("[", findings[0].evidence)
        real = import_output(
            json.dumps({"results": [{"url": ["/admin"], "input": "/real", "status": 200, "length": 5}]}),
            "ffuf",
        )
        self.assertEqual(real[0].evidence, "/real status=200 length=5")
        self.assertEqual(real[0].severity, "medium")
        kept = import_output(
            json.dumps({"results": [{"url": "https://lab.example/admin", "status": 403, "length": 7}]}),
            "ffuf",
        )
        self.assertEqual(kept[0].evidence, "https://lab.example/admin status=403 length=7")

    def test_ffuf_non_integer_status_and_length_invent_no_repr_finding(self):
        # str() coercion turned status ["200"], true
        # and 200.0 and length {"n": 1}, [5] and 12.5
        # into repr titles/evidence, and a padded
        # " 200 " failed the 2xx check, burying a
        # discovered route at info. Only a real count
        # (int or digit string) names either field.
        for row in (
            {"url": "/a", "status": ["200"], "length": {"n": 1}},
            {"url": "/b", "status": True, "length": [5]},
            {"url": "/c", "status": 200.0, "length": 12.5},
            {"url": "/d", "status": -200, "length": -1},
        ):
            findings = import_output(json.dumps({"results": [row]}), "ffuf")
            self.assertEqual(findings[0].title, "Discovered route returned HTTP", repr(row))
            self.assertEqual(findings[0].severity, "info", repr(row))
            self.assertEqual(findings[0].evidence, f"{row['url']} status= length=", repr(row))
        for status, length in ((" 200 ", " 42 "), ("0200", "042"), ("200", "42"), (200, 42)):
            findings = import_output(
                json.dumps({"results": [{"url": "/admin", "status": status, "length": length}]}),
                "ffuf",
            )
            self.assertEqual(findings[0].title, "Discovered route returned HTTP 200", repr(status))
            self.assertEqual(findings[0].severity, "medium", repr(status))
            self.assertEqual(findings[0].evidence, "/admin status=200 length=42", repr(status))
        kept = import_output(
            json.dumps({"results": [{"url": "/admin", "status": 403, "length": 7}]}),
            "ffuf",
        )
        self.assertEqual((kept[0].severity, kept[0].evidence), ("info", "/admin status=403 length=7"))

    def test_single_dict_import_containers_keep_the_finding(self):
        # A container holding one finding as a bare
        # object was iterated by key, so every row
        # was a string and the genuine finding was
        # dropped; a garbage first alias also
        # shadowed a real later spelling.
        nikto = import_output(
            json.dumps({"vulnerabilities": {"msg": "Real", "url": "/admin"}}),
            "nikto",
        )
        self.assertEqual([(f.title, f.evidence) for f in nikto], [("Real", "/admin")])
        nikto_alias = import_output(
            json.dumps({"findings": {"msg": "Real2", "url": "/x"}}),
            "nikto",
        )
        self.assertEqual([(f.title, f.evidence) for f in nikto_alias], [("Real2", "/x")])
        nikto_shadowed = import_output(
            json.dumps({"vulnerabilities": "junk", "findings": [{"msg": "Real3", "url": "/y"}]}),
            "nikto",
        )
        self.assertEqual([(f.title, f.evidence) for f in nikto_shadowed], [("Real3", "/y")])
        ffuf = import_output(
            json.dumps({"results": {"url": "/admin", "status": 200, "length": 9}}),
            "ffuf",
        )
        self.assertEqual(ffuf[0].severity, "medium")
        self.assertEqual(ffuf[0].evidence, "/admin status=200 length=9")
        self.assertEqual(import_output(json.dumps({"results": "junk"}), "ffuf"), [])
        kept = import_output(
            json.dumps({"vulnerabilities": [{"msg": "Real", "url": "/admin"}]}),
            "nikto",
        )
        self.assertEqual([(f.title, f.evidence) for f in kept], [("Real", "/admin")])

    def test_bare_and_top_level_import_rows_keep_the_finding(self):
        # ffuf rows stated as a top-level list or a
        # bare row, and a Nikto finding stated bare,
        # were dropped for want of their container;
        # auto-detect also routed ffuf rows to Nikto.
        row = {"url": "/admin", "status": 200, "length": 10}
        for text in (json.dumps([row]), json.dumps(row), json.dumps({"results": "junk", **row})):
            findings = import_output(text, "ffuf")
            self.assertEqual(findings[0].severity, "medium", text)
            self.assertEqual(findings[0].evidence, "/admin status=200 length=10", text)
            self.assertEqual(import_output(text)[0].sources, ["ffuf"], text)
        nikto = import_output(json.dumps({"msg": "Real", "url": "/x", "severity": "high"}), "nikto")
        self.assertEqual([(f.title, f.severity, f.evidence) for f in nikto], [("Real", "high", "/x")])
        self.assertEqual(import_output(json.dumps({"msg": "Real", "url": "/x"}))[0].sources, ["nikto"])
        # No finding fields, or an explicit empty
        # container, invents no bare row.
        self.assertEqual(import_output('{"foo": 1}', "ffuf"), [])
        self.assertEqual(import_output('{"foo": 1}', "nikto"), [])
        self.assertEqual(import_output(json.dumps({"results": [], **row}), "ffuf"), [])
        self.assertEqual(import_output(json.dumps({"vulnerabilities": [], "msg": "Real"}), "nikto"), [])

    def test_unicode_digit_and_lowercase_status_still_flag(self):
        # A status stated in fullwidth or other
        # Unicode decimal digits passed isdigit()
        # yet failed the 2xx check, burying the
        # route at info; lowercase or padded
        # gobuster status lines matched nothing and
        # auto-detect routed them away entirely.
        for status in ("２００", "٢٠٠", "२००", "2٠٠"):
            findings = import_output(
                json.dumps({"results": [{"url": "/a", "status": status, "length": "１０"}]}),
                "ffuf",
            )
            self.assertEqual(findings[0].title, "Discovered route returned HTTP 200", repr(status))
            self.assertEqual(findings[0].severity, "medium", repr(status))
            self.assertEqual(findings[0].evidence, "/a status=200 length=10", repr(status))
        for line in ("/admin (status: 200)", "/admin (STATUS:  200 )", "/admin (Status: ٢٠٠)"):
            findings = import_output(line, "gobuster")
            self.assertEqual(findings[0].title, "Discovered path returned HTTP 200", line)
            self.assertEqual(findings[0].severity, "medium", line)
            self.assertEqual(import_output(line)[0].sources, ["gobuster"], line)
        # Superscript digits are not a decimal
        # count, and a non-3-digit status is no
        # status: both stay unjudged, never flagged.
        superscript = import_output(
            json.dumps({"results": [{"url": "/a", "status": "²⁰⁰"}]}),
            "ffuf",
        )
        self.assertEqual((superscript[0].title, superscript[0].severity), ("Discovered route returned HTTP", "info"))
        self.assertEqual(import_output("/a (status: 20)\n/b (status: 2000)", "gobuster"), [])
        kept = import_output("/a (status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))

    def test_circled_digit_status_keeps_findings(self):
        # A status stated in circled digits
        # matched no count: the gobuster row
        # dropped whole and the ffuf route was
        # buried at info with no status stated,
        # while the plain spelling was kept at
        # medium. A circled digit states the
        # digit it circles, alone or mixed with
        # plain digits, in the named and auto
        # spellings alike.
        for status in ("②00", "②⓪⓪"):
            findings = import_output(
                json.dumps(
                    {"results": [{"url": "/admin", "status": status, "length": "①②"}]}
                ),
                "ffuf",
            )
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium", "/admin status=200 length=12")],
                repr(status),
            )
            auto = import_output(
                json.dumps({"results": [{"url": "/admin", "status": status}]})
            )
            self.assertEqual(auto[0].severity, "medium")
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = (
                    import_output(line, tool) if tool != "auto" else import_output(line)
                )
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        kept = import_output("/admin (Status: ④⓪③)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A circled digit in the path states
        # what it stated and is kept as stated.
        path = import_output("/②admin (Status: 200)", "gobuster")
        self.assertEqual(path[0].evidence, "/②admin status=200")
        # Garbage, empty, commented-out and
        # log-buried spellings still invent
        # nothing, and a superscript, subscript,
        # parenthesised or full-stop digit, or a
        # circled number stating two digits at
        # once, is no plain count.
        for text in (
            "",
            "garbage",
            "# /admin (Status: ②⓪⓪)",
            "log line /admin (Status: ②⓪⓪)",
            "/admin (Status: ②⓪)",
            "/admin (Status: ②⓪⓪⓪)",
            "/admin (Status: ²⁰⁰)",
            "/admin (Status: ₂₀₀)",
            "/admin (Status: ⑵⓪⓪)",
            "/admin (Status: ⒉⓪⓪)",
            "/admin (Status: ⑩⓪)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        for status in ("²⁰⁰", "₂₀₀", "⑵⓪⓪", "⒉⓪⓪", "⑩⓪"):
            findings = import_output(
                json.dumps({"results": [{"url": "/a", "status": status}]}), "ffuf"
            )
            self.assertEqual(
                (findings[0].title, findings[0].severity),
                ("Discovered route returned HTTP", "info"),
                repr(status),
            )

    def test_bracketed_severity_keeps_findings(self):
        # A severity stated parenthesised or
        # bracketed matched no severity word,
        # so the finding was buried at the
        # default while the plain spelling was
        # kept at its stated severity. Only a
        # matching pair wrapping the whole word
        # is unwrapped, in the named and auto
        # spellings alike.
        for severity, expected in (
            ("(high)", "high"),
            ("[critical]", "critical"),
            ("{medium}", "medium"),
            ("((high))", "high"),
            ("([high])", "high"),
            ("( high )", "high"),
            ("（high）", "high"),
            ("［low］", "low"),
        ):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, expected, severity)
            self.assertEqual(import_output(nuclei)[0].severity, expected, severity)
            nikto = json.dumps(
                {"vulnerabilities": [{"msg": "X", "severity": severity, "url": "/x"}]}
            )
            self.assertEqual(import_output(nikto, "nikto")[0].severity, expected, severity)
            self.assertEqual(import_output(nikto)[0].severity, expected, severity)
        # An unbalanced or mismatched spelling,
        # an empty pair, an unknown word, or a
        # bracketed word beside other text
        # states no severity and keeps the
        # default; garbage and empty input
        # still invent nothing.
        for severity in (
            "(high",
            "high)",
            "[high)",
            "(high]",
            "()",
            "(severe)",
            "(high) extra",
            "extra (high)",
            "<high]",
        ):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, "info", severity)
            nikto = json.dumps(
                {"vulnerabilities": [{"msg": "X", "severity": severity, "url": "/x"}]}
            )
            self.assertEqual(import_output(nikto, "nikto")[0].severity, "low", severity)
        self.assertEqual(import_output("", "nuclei"), [])
        self.assertEqual(import_output("garbage", "nikto"), [])
        self.assertEqual(
            import_output('// {"template-id": "t1", "info": {"severity": "(high)"}}', "nuclei"),
            [],
        )

    def test_quoted_severity_and_wrapped_status_keep_findings(self):
        # A severity stated quoted matched no
        # severity word and a status stated
        # wrapped matched no count: the nuclei
        # and Nikto findings were buried at the
        # default, the ffuf route was buried at
        # info with no status stated and the
        # gobuster row dropped whole, while the
        # plain spellings were kept. Only a
        # matching pair wrapping the whole token
        # is unwrapped, in the named and auto
        # spellings alike.
        for severity, expected in (
            ("'high'", "high"),
            ('"critical"', "critical"),
            ("‘medium’", "medium"),
            ("“low”", "low"),
            ("«high»", "high"),
            ("'(high)'", "high"),
        ):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, expected, severity)
            self.assertEqual(import_output(nuclei)[0].severity, expected, severity)
            nikto = json.dumps(
                {"vulnerabilities": [{"msg": "X", "severity": severity, "url": "/x"}]}
            )
            self.assertEqual(import_output(nikto, "nikto")[0].severity, expected, severity)
            self.assertEqual(import_output(nikto)[0].severity, expected, severity)
        for status in ("(200)", "[200]", "{200}", "'200'", '"200"', "((200))", "‘200’"):
            findings = import_output(
                json.dumps(
                    {"results": [{"url": "/admin", "status": status, "length": "[12]"}]}
                ),
                "ffuf",
            )
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium", "/admin status=200 length=12")],
                repr(status),
            )
            auto = import_output(json.dumps({"results": [{"url": "/admin", "status": status}]}))
            self.assertEqual(auto[0].severity, "medium", repr(status))
            if status == "((200))":
                continue
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        # An unbalanced or mismatched spelling,
        # an empty pair, an unknown word, or a
        # wrapped token beside other text keeps
        # the default; garbage, empty,
        # commented-out and log-buried spellings
        # still invent nothing.
        for severity in ("'high", "high'", "''", "'severe'", "'high' extra"):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, "info", severity)
        for text in (
            "",
            "garbage",
            "# /admin (Status: (200))",
            "log line /admin (Status: (200))",
            "/admin (Status: [200))",
            "/admin (Status: (200])",
            "/admin (Status: '200)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        for status in ("(200]", "[200)", "''", "(garbage)"):
            findings = import_output(
                json.dumps({"results": [{"url": "/a", "status": status}]}), "ffuf"
            )
            self.assertEqual(
                (findings[0].title, findings[0].severity),
                ("Discovered route returned HTTP", "info"),
                repr(status),
            )

    def test_double_circled_digit_status_keeps_findings(self):
        # A status stated in double-circled
        # digits matched no count: the gobuster
        # row dropped whole and the ffuf route
        # was buried at info with no status
        # stated, while the plain and circled
        # spellings were kept at medium. A
        # double-circled digit states the digit
        # it circles, alone or mixed with plain
        # or circled digits, in the named and
        # auto spellings alike.
        for status in ("⓶00", "⓶⓪⓪"):
            findings = import_output(
                json.dumps(
                    {"results": [{"url": "/admin", "status": status, "length": "⓵⓶"}]}
                ),
                "ffuf",
            )
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium", "/admin status=200 length=12")],
                repr(status),
            )
            auto = import_output(json.dumps({"results": [{"url": "/admin", "status": status}]}))
            self.assertEqual(auto[0].severity, "medium", repr(status))
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        kept = import_output("/admin (Status: ⓸⓪⓷)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # Garbage, empty, commented-out and
        # log-buried spellings still invent
        # nothing, and the double-circled ten
        # stating two digits at once or the
        # negative circled zero is no plain
        # count.
        for text in (
            "",
            "garbage",
            "# /admin (Status: ⓶⓪⓪)",
            "log line /admin (Status: ⓶⓪⓪)",
            "/admin (Status: ⓾⓪)",
            "/admin (Status: ⓿⓪⓪)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        for status in ("⓾⓪", "⓿⓪⓪"):
            findings = import_output(
                json.dumps({"results": [{"url": "/a", "status": status}]}), "ffuf"
            )
            self.assertEqual(
                (findings[0].title, findings[0].severity),
                ("Discovered route returned HTTP", "info"),
                repr(status),
            )

    def test_backtick_and_angle_wrapped_severity_and_status_keep_findings(self):
        # A severity or status stated backtick-
        # or angle-wrapped, copied from markdown
        # or a placeholder, matched no word or
        # count: the nuclei and Nikto findings
        # were buried at the default, the ffuf
        # route was buried at info with no
        # status stated and the gobuster row
        # dropped whole, while the plain and
        # quoted spellings were kept. Only a
        # matching pair wrapping the whole token
        # is unwrapped, in the named and auto
        # spellings alike.
        for severity, expected in (
            ("`high`", "high"),
            ("<critical>", "critical"),
            ("``medium``", "medium"),
            ("<`low`>", "low"),
        ):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, expected, severity)
            self.assertEqual(import_output(nuclei)[0].severity, expected, severity)
            nikto = json.dumps(
                {"vulnerabilities": [{"msg": "X", "severity": severity, "url": "/x"}]}
            )
            self.assertEqual(import_output(nikto, "nikto")[0].severity, expected, severity)
            self.assertEqual(import_output(nikto)[0].severity, expected, severity)
        for status in ("`200`", "<200>", "``200``", "<`200`>"):
            findings = import_output(
                json.dumps(
                    {"results": [{"url": "/admin", "status": status, "length": "`12`"}]}
                ),
                "ffuf",
            )
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium", "/admin status=200 length=12")],
                repr(status),
            )
            auto = import_output(json.dumps({"results": [{"url": "/admin", "status": status}]}))
            self.assertEqual(auto[0].severity, "medium", repr(status))
            if status not in ("`200`", "<200>"):
                continue
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        # A mismatched pair, an empty pair, an
        # unknown word or a wrapped token beside
        # other text keeps the default, and
        # garbage, commented-out and log-buried
        # spellings still invent nothing.
        for severity in ("`high>", "<high`", "<>", "<unknownx>", "<high> extra"):
            nuclei = json.dumps(
                {
                    "template-id": "t1",
                    "info": {"name": "X", "severity": severity},
                    "matched-at": "https://lab.example",
                }
            )
            self.assertEqual(import_output(nuclei, "nuclei")[0].severity, "info", severity)
        for text in (
            "",
            "garbage",
            "# /admin (Status: `200`)",
            "log line /admin (Status: <200>)",
            "/admin (Status: `200>)",
            "/admin (Status: <20x>)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_dingbat_circled_digit_status_keeps_findings(self):
        # A status stated in dingbat circled
        # digits -- negative, sans-serif or
        # negative sans-serif -- matched no
        # count: the gobuster row dropped whole
        # and the ffuf route was buried at info
        # with no status stated, while the
        # plain, circled and double-circled
        # spellings were kept at medium. A
        # dingbat circled digit states the digit
        # it circles, alone or mixed with plain
        # or circled digits, in the named and
        # auto spellings alike.
        for status in ("❷00", "➁⓪⓪", "➋00"):
            findings = import_output(
                json.dumps(
                    {"results": [{"url": "/admin", "status": status, "length": "➀➁"}]}
                ),
                "ffuf",
            )
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered route returned HTTP 200", "medium", "/admin status=200 length=12")],
                repr(status),
            )
            auto = import_output(json.dumps({"results": [{"url": "/admin", "status": status}]}))
            self.assertEqual(auto[0].severity, "medium", repr(status))
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        kept = import_output("/admin (Status: ❹⓪➂)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # Garbage, empty, commented-out and
        # log-buried spellings still invent
        # nothing, and a dingbat ten stating two
        # digits at once is no plain count.
        for text in (
            "",
            "garbage",
            "# /admin (Status: ❷00)",
            "log line /admin (Status: ➁⓪⓪)",
            "/admin (Status: ❿0)",
            "/admin (Status: ➉0)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        for status in ("❿0", "➉0"):
            findings = import_output(
                json.dumps({"results": [{"url": "/a", "status": status}]}), "ffuf"
            )
            self.assertEqual(
                (findings[0].title, findings[0].severity),
                ("Discovered route returned HTTP", "info"),
                repr(status),
            )

    def test_nested_wrapped_gobuster_status_keeps_findings(self):
        # A gobuster status stated wrapped in
        # nested matching pairs inside the clause
        # matched no count and the row dropped
        # whole, while the same nested spelling
        # in a judged ffuf count field and the
        # singly wrapped clause spelling were
        # kept at medium. However many matching
        # pairs wrap the stated count, it states
        # that count, in the named and auto
        # spellings alike.
        for status in (
            "((200))",
            "([200])",
            "[(200)]",
            "``200``",
            "<<200>>",
            "(`200`)",
            "['200']",
            "{[(200)]}",
            "(((200)))",
            "（（200））",
            "((②⓪⓪))",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin (Status: {status})"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, status),
                )
        kept = import_output("/admin (Status: ((403)))", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A mismatched or unbalanced pair, a
        # count of the wrong length, an unknown
        # word or a wrapped token beside other
        # text states no count, and garbage,
        # commented-out and log-buried spellings
        # still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (Status: ((200)))",
            "log line /admin (Status: ([200]))",
            "/admin (Status: ([200)])",
            "/admin (Status: ((200))",
            "/admin (Status: ((9999)))",
            "/admin (Status: ((20)))",
            "/admin (Status: ((abc)))",
            "/admin (Status: ((200) x))",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_wrapped_gobuster_status_clause_keeps_findings(self):
        # A gobuster status clause itself stated
        # bracketed, braced or wrapped in further
        # matching pairs matched no clause and
        # the row dropped whole, routed away
        # from gobuster in the auto spelling too,
        # while the plain parenthesised clause
        # was kept at medium. A matching pair
        # wrapping the whole clause states the
        # same clause, however many pairs wrap
        # it, in the named and auto spellings
        # alike.
        for clause in (
            "((status: 200))",
            "[status: 200]",
            "{status: 200}",
            "[[status: 200]]",
            "([status: 200])",
            "［status：200］",
            "((status: ((200))))",
            "[status: [200]]",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin [status: 403]", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A mismatched or unbalanced clause
        # pair, other text inside the clause or
        # a different word states no clause, and
        # garbage, commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin [status: 200]",
            "log line /admin ((status: 200))",
            "/admin ((status: 200]",
            "/admin [status: 200)",
            "/admin (status-page: 200)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_quote_angle_wrapped_gobuster_status_clause_keeps_findings(self):
        # A gobuster status clause itself stated
        # quoted, backticked or angle-wrapped
        # matched no clause and the row dropped
        # whole, routed away from gobuster in
        # the auto spelling too, while the plain
        # parenthesised clause was kept at
        # medium. A matching pair wrapping the
        # whole clause states the same clause,
        # however many pairs wrap it and however
        # they combine, in the named and auto
        # spellings alike, after a progress
        # return and before a line separator
        # alike.
        for clause in (
            "`(status: 200)`",
            "'(status: 200)'",
            '"(status: 200)"',
            "<status: 200>",
            "<(status: 200)>",
            "``(status: 200)``",
            "<<status: 200>>",
            "‘(status: 200)’",
            "“(status: 200)”",
            "«(status: 200)»",
            "`[status: 200]`",
            "'<status: 200>'",
            "'status: 200'",
            "`(status: `200`)`",
            "<status: <200>>",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin <status: 403>", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        after_return = import_output("progress\r/admin `(status: 200)`", "gobuster")
        self.assertEqual([f.evidence for f in after_return], ["/admin status=200"])
        before_separator = import_output(
            "/admin `(status: 200)`\u2028/other (status: 403)", "gobuster"
        )
        self.assertEqual(
            [f.evidence for f in before_separator],
            ["/admin status=200", "/other status=403"],
        )
        # A mismatched or unbalanced clause
        # pair, other text inside the wrapping
        # pair or a different word states no
        # clause, and garbage, commented-out
        # and log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin `(status: 200)`",
            "log line /admin `(status: 200)`",
            "/admin `(status: 200)'",
            "/admin '(status: 200)`",
            "/admin <status: 200)",
            "/admin (status: 200>",
            "/admin `(status: 200) extra`",
            "/admin <state: 200>",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_equals_space_and_quoted_key_gobuster_clause_keeps_findings(self):
        # A gobuster status stated after an
        # equals sign or a space instead of a
        # colon, or with the status word itself
        # quoted or wrapped, matched no clause
        # and the row dropped whole, routed
        # away from gobuster in the auto
        # spelling too, while the plain colon
        # spelling was kept at medium. The
        # separator and the wrapping spelling
        # of the word state the same clause, in
        # the named and auto spellings alike.
        for clause in (
            "(status=200)",
            "(status 200)",
            "(status\t200)",
            "(status\u00a0200)",
            "(status = 200)",
            "('status': 200)",
            '("status": 200)',
            "(`status`: 200)",
            "(<status>: 200)",
            "[status=200]",
            "{status 200}",
            "((status=200))",
            "('status' = 200)",
            "('status' 200)",
            "((status): 200)",
            "([status]: 200)",
            "(``status``: 200)",
            "(status＝200)",
            "（status＝200）",
            "`(status=200)`",
            "<status=200>",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (status=403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # Another separator, no separator, a
        # mismatched word pair, a count of the
        # wrong length or other text inside
        # the clause states no clause, and
        # garbage, commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status=200)",
            "log line /admin (status=200)",
            "/admin (status==200)",
            "/admin (status\n200)",
            "/admin ('status\": 200)",
            "/admin (<status]: 200)",
            "/admin (status)",
            "/admin ('status'200)",
            "/admin (status=20)",
            "/admin (status=200 extra)",
            "/admin status=200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_compound_separator_gobuster_clause_keeps_findings(self):
        # A gobuster status stated after a
        # compound separator, or after a
        # hyphen, pipe or slash instead of a
        # colon, matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the plain colon spelling was
        # kept at medium. The separator
        # spelling states the same clause, in
        # the named and auto spellings alike.
        for clause in (
            "(status:=200)",
            "(status::200)",
            "(status-200)",
            "(status|200)",
            "(status/200)",
            "(status := 200)",
            "(status :: 200)",
            "(status - 200)",
            "(status | 200)",
            "(status / 200)",
            "(status：＝200)",
            "(status：：200)",
            "(status－200)",
            "(status｜200)",
            "(status／200)",
            "[status-200]",
            "{status|200}",
            "<status/200>",
            "`(status:=200)`",
            "('status-200')",
            "('status'-200)",
            "(status-'200')",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (status-403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled or reversed separator, a
        # count of the wrong length or other
        # text inside the clause states no
        # clause, and garbage, commented-out
        # and log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status-200)",
            "log line /admin (status:=200)",
            "/admin (status==200)",
            "/admin (status=:200)",
            "/admin (status--200)",
            "/admin (status||200)",
            "/admin (status//200)",
            "/admin (status:=99)",
            "/admin (status::2000)",
            "/admin (status-abc)",
            "/admin (status|20)",
            "/admin (status/2000)",
            "/admin (status-200 extra)",
            "/admin (status-200-300)",
            "/admin status-200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_status_key_variant_gobuster_clause_keeps_findings(self):
        # A gobuster status stated under a
        # status-code or http-status key
        # variant instead of the plain status
        # word matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the plain spelling was kept at
        # medium. The key spelling states the
        # same clause, in the named and auto
        # spellings alike.
        for clause in (
            "(status_code: 200)",
            "(status-code: 200)",
            "(http-status: 200)",
            "(status_code=200)",
            "(status-code 200)",
            "(http-status:=200)",
            "(STATUS_CODE: 200)",
            "('status-code': 200)",
            "('http-status' = 200)",
            "[status_code: 200]",
            "<http-status: 200>",
            "`(status-code: 200)`",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (http-status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown key variant, a count of
        # the wrong length or other text
        # inside the clause states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status_code: 200)",
            "log line /admin (http-status: 200)",
            "/admin (status_codex: 200)",
            "/admin (status_codes: 200)",
            "/admin (xstatus_code: 200)",
            "/admin (status-codes: 200)",
            "/admin (http-statusx: 200)",
            "/admin (status-code-code: 200)",
            "/admin (status_code: abc)",
            "/admin (status-code: 99)",
            "/admin (http-status: 2000)",
            "/admin (status_code: 200 extra)",
            "/admin status_code: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_reason_phrase_and_extra_field_gobuster_clause_keeps_findings(self):
        # A gobuster status stated with its
        # reason phrase, or with a known numeric
        # extra field beside it, matched no
        # clause and the row dropped whole,
        # routed away from gobuster in the auto
        # spelling too, while the bare count was
        # kept at medium. The phrase and field
        # state the same clause, in the named
        # and auto spellings alike.
        for clause in (
            "(status: 200 OK)",
            "(status: 200 ok)",
            "(status: 200, size: 12)",
            "(status: 200 OK, size: 12)",
            "(status: 200; length: 12, words: 3)",
            "(status: 200, content-length: 12)",
            "(status: '200' OK)",
            "[status: 200 OK]",
            "(status： 200 OK)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (status: 403 Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A phrase belonging to another count,
        # an unknown extra field, a non-numeric
        # or repeated extra value, a trailing
        # separator or other text inside the
        # clause states no clause, and garbage,
        # commented-out and log-buried spellings
        # still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200 OK)",
            "log line /admin (status: 200 OK)",
            "/admin (status: 200 banana)",
            "/admin (status: 200 Forbidden)",
            "/admin (status: 403 OK)",
            "/admin (status: 999 OK)",
            "/admin (status: 200, banana: 1)",
            "/admin (status: 200, size: abc)",
            "/admin (status: 200, size:)",
            "/admin (status: 200, size: 12, size: 13)",
            "/admin (status: 200,)",
            "/admin (status: 200 OK,)",
            "/admin (status: 200, OK)",
            "/admin (status: 99 OK)",
            "/admin (status: 2000 OK)",
            "/admin status: 200 OK",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_underscore_camel_key_and_arrow_separator_gobuster_clause_keeps_findings(self):
        # A gobuster status stated under an
        # underscore or camel-case key variant,
        # or after an arrow, semicolon or comma
        # separator, matched no clause and the
        # row dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the plain spelling was kept at
        # medium. The key and separator
        # spellings state the same clause, in
        # the named and auto spellings alike.
        for clause in (
            "(http_status: 200)",
            "(statusCode: 200)",
            "(statuscode: 200)",
            "(httpStatus: 200)",
            "(HTTP_STATUS: 200)",
            "(status => 200)",
            "(status -> 200)",
            "(status; 200)",
            "(status, 200)",
            "(status=>200)",
            "(status->200)",
            "(status;200)",
            "(status,200)",
            "(http_status=>200)",
            "(statusCode->200)",
            "(status_code;200)",
            "(http-status,200)",
            "(status＝＞200)",
            "(status－＞200)",
            "(status；200)",
            "(status，200)",
            "[http_status: 200]",
            "<statusCode: 200>",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (http_status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown key variant, a doubled or
        # reversed separator or other text
        # inside the clause states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (http_status: 200)",
            "log line /admin (status => 200)",
            "/admin (http_statusx: 200)",
            "/admin (statuscodes: 200)",
            "/admin (xhttp_status: 200)",
            "/admin (httpstatusx: 200)",
            "/admin (status == 200)",
            "/admin (status >= 200)",
            "/admin (status ;; 200)",
            "/admin (status ,, 200)",
            "/admin (status = > 200)",
            "/admin (status ->> 200)",
            "/admin (status --> 200)",
            "/admin (http_status: 200 extra)",
            "/admin http_status: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_extra_field_before_status_gobuster_clause_keeps_findings(self):
        # A gobuster status stated after a
        # known numeric extra field inside the
        # clause matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the same field after the count
        # was kept at medium. The field states
        # the same clause before the status, in
        # the named and auto spellings alike.
        for clause in (
            "(size: 12, status: 200)",
            "(size: 12; status: 200)",
            "(size: 12 status: 200)",
            "(length: 5, words: 2, status: 200)",
            "(size: 12, status: 200 OK)",
            "[size: 12, status: 200]",
            "(size: 12, status: 200, length: 5)",
            "(content-length: 12, status: 200)",
            "(size: '12', status: 200)",
            "(size: 12 bytes, status: 200)",
            "(size=12; status=200)",
            "(size: 12, 'status': 200)",
            "(size: 12, http-status-code: 200)",
            "\uff08\uff53\uff49\uff5a\uff45\uff1a 12\uff0c "
            "\uff53\uff54\uff41\uff54\uff55\uff53\uff1a 200\uff09",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (length: 5, words: 2, status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown, repeated or non-numeric
        # field before the status, a field
        # repeated across the count, a trailing
        # separator or other text inside the
        # clause states no clause, and garbage,
        # commented-out and log-buried spellings
        # still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (size: 12, status: 200)",
            "log line /admin (size: 12, status: 200)",
            "/admin (foo: 12, status: 200)",
            "/admin (size: unknown, status: 200)",
            "/admin (size: 1, size: 2, status: 200)",
            "/admin (size: 12, status: 200, size: 13)",
            "/admin (size: 12, status: 200,)",
            "/admin (size: 12)",
            "/admin (size: 12 banana status: 200)",
            "/admin (size: 12,, status: 200)",
            "/admin (size: 12, status: 20)",
            "/admin (size: 12 status: 200 extra)",
            "/admin (size: 12, status: 200, banana: 1)",
            "/admin size: 12, status: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_long_key_variant_and_tilde_separator_gobuster_clause_keeps_findings(self):
        # A gobuster status stated under an
        # http-status-code or response-code key
        # variant, or after a tilde separator,
        # matched no clause and the row dropped
        # whole, routed away from gobuster in
        # the auto spelling too, while the plain
        # spelling was kept at medium. The key
        # and separator spellings state the
        # same clause, in the named and auto
        # spellings alike.
        for clause in (
            "(http-status-code: 200)",
            "(http_status_code: 200)",
            "(httpStatusCode: 200)",
            "(httpstatuscode: 200)",
            "(response_code: 200)",
            "(response-code: 200)",
            "(responseCode: 200)",
            "(responsecode: 200)",
            "(status ~ 200)",
            "(status~200)",
            "(status~ 200)",
            "(status ~200)",
            "(status \uff5e 200)",
            "(response_code~200)",
            "(http-status-code ~ 200)",
            "[response_code: 200]",
            "('response-code': 200)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (response_code: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown key variant, a doubled or
        # compound tilde, a greater-than sign or
        # other text inside the clause states
        # no clause, and garbage, commented-out
        # and log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (response_code: 200)",
            "log line /admin (status ~ 200)",
            "/admin (code: 200)",
            "/admin (response: 200)",
            "/admin (http-status-codex: 200)",
            "/admin (xresponse_code: 200)",
            "/admin (response_codes: 200)",
            "/admin (status ~~ 200)",
            "/admin (status ~> 200)",
            "/admin (status ~)",
            "/admin (http-status-code: 20)",
            "/admin (response_code: 2000)",
            "/admin (response_code: 200 extra)",
            "/admin response_code: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_quoted_reason_phrase_gobuster_clause_keeps_findings(self):
        # A gobuster count stated with its
        # reason phrase quoted matched no
        # clause and the row dropped whole,
        # routed away from gobuster in the
        # auto spelling too, while the same
        # phrase unquoted was kept at medium.
        # The quoted phrase states the same
        # clause, in the named and auto
        # spellings alike.
        for clause in (
            '(status: 200 "OK")',
            "(status: 200 'OK')",
            "(status: 200 `OK`)",
            "(status: 200 \u201cOK\u201d)",
            "(status: 200 \u2018OK\u2019)",
            "(status: 200 \u00abOK\u00bb)",
            '(status: 200 "OK", size: 12)',
            '(status: 200 "OK" size: 12)',
            '(status: 200 "ok")',
            "('status': 200 \"OK\")",
            '[status: 200 "OK"]',
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output('/admin (status: 404 "Not Found")', "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 404", "info"))
        # A quoted phrase belonging to another
        # count, a mismatched or empty quote,
        # a trailing separator or other text
        # inside the clause states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            '# /admin (status: 200 "OK")',
            'log line /admin (status: 200 "OK")',
            '/admin (status: 200 "Not Found")',
            '/admin (status: 404 "OK")',
            "/admin (status: 200 \"OK')",
            "/admin (status: 200 'OK\")",
            '/admin (status: 200 "")',
            '/admin (status: 200 "OK" extra)',
            '/admin (status: 200 "OK",)',
            '/admin (status: 200 "OK" banana: 1)',
            '/admin (status: 20 "OK")',
            '/admin status: 200 "OK"',
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_non_numeric_extra_field_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a known
        # non-numeric extra field, on either
        # side of the status, matched no
        # clause and the row dropped whole,
        # routed away from gobuster in the
        # auto spelling too, while a numeric
        # field beside the count was kept at
        # medium. The field states the same
        # clause, in the named and auto
        # spellings alike.
        for clause in (
            "(status: 200, type: html)",
            "(status: 200, server: nginx)",
            "(type: html, status: 200)",
            "(server: nginx, status: 200)",
            "(status: 200, content-type: text/html)",
            "(content_type: text/html; status: 200)",
            "(status: 200 OK, type: html, size: 12)",
            "(type: html, size: 12, status: 200, server: nginx)",
            "(status: 200, server: nginx/1.24)",
            '(status: 200, type: "html")',
            "(status: 200, server: 'nginx 1.24')",
            "(status=200, type=html)",
            "[type: html, status: 200]",
            "(type: html bytes: 12, status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (server: nginx, status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown or repeated field, an
        # empty or purely numeric value for a
        # word field, a word value for a
        # numeric field, a unit after a word
        # value, a trailing separator or other
        # text inside the clause states no
        # clause, and garbage, commented-out
        # and log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200, type: html)",
            "log line /admin (type: html, status: 200)",
            "/admin (status: 200, foo: bar)",
            "/admin (foo: bar, status: 200)",
            "/admin (status: 200, type: )",
            "/admin (status: 200, type: 123)",
            "/admin (type: 123, status: 200)",
            "/admin (status: 200, size: unknown)",
            "/admin (size: unknown, status: 200)",
            "/admin (status: 200, server: nginx, server: apache)",
            "/admin (server: nginx, status: 200, server: apache)",
            "/admin (status: 200, server: nginx extra)",
            "/admin (status: 200, type: html bytes)",
            '/admin (status: 200, type: "")',
            "/admin (status: 200, type: html,)",
            "/admin (status: 20, type: html)",
            "/admin (type: html)",
            "/admin type: html, status: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_reason_only_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # reason phrase alone in place of
        # the count matched no clause and
        # the row dropped whole, routed
        # away from gobuster in the auto
        # spelling too, while the same
        # phrase beside its count was kept
        # at medium. The phrase alone
        # states its count, in the named
        # and auto spellings alike.
        for clause in (
            "(status: OK)",
            '(status: "OK")',
            "(status: 'OK')",
            "(status: OK, size: 12)",
            "(status: OK size: 12)",
            "(size: 12, status: OK)",
            "(type: html, status: OK)",
            "[status: OK]",
            "(status=OK)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        for clause, title in (
            ("(status: Not Found)", "Discovered path returned HTTP 404"),
            ("(status: Not-Found)", "Discovered path returned HTTP 404"),
            ("(status: Moved Permanently)", "Discovered path returned HTTP 301"),
            ("(status: Internal Server Error)", "Discovered path returned HTTP 500"),
        ):
            kept = import_output(f"/admin {clause}", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), (title, "info"), clause)
        # An unknown phrase, a mismatched
        # quote, a phrase beside other text
        # or an unknown field, or a count of
        # the wrong length states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: OK)",
            "log line /admin (status: OK)",
            "/admin (status: Banana)",
            "/admin (status: \"OK')",
            "/admin (status: OK extra)",
            "/admin (status: OK, foo: bar)",
            "/admin (status: OK, size: 12, size: 13)",
            "/admin (status: 404 OK)",
            "/admin (status: 20)",
            "/admin (status: )",
            "/admin status: OK",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_greater_than_and_at_separator_gobuster_clause_keeps_findings(self):
        # A gobuster count stated after a
        # greater-than, doubled greater-than
        # or at-sign separator matched no
        # clause and the row dropped whole,
        # routed away from gobuster in the
        # auto spelling too, while the same
        # count after a tilde was kept at
        # medium. The separator states the
        # same clause, in the named and auto
        # spellings alike.
        for clause in (
            "(status > 200)",
            "(status>200)",
            "(status >> 200)",
            "(status>>200)",
            "(status @ 200)",
            "(status@200)",
            "(status > OK)",
            "(http_status > 200)",
            "[status >> 200]",
            "(size: 12, status > 200)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (status >> 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A tripled greater-than, a doubled
        # at-sign, a greater-than-or-equal or
        # other doubled separator, or a count
        # of the wrong length after one
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status > 200)",
            "log line /admin (status >> 200)",
            "/admin (status >>> 200)",
            "/admin (status>>>200)",
            "/admin (status @@ 200)",
            "/admin (status@@200)",
            "/admin (status >= 200)",
            "/admin (status ~> 200)",
            "/admin (status ->> 200)",
            "/admin (status > 20)",
            "/admin (status @ 2000)",
            "/admin (status > )",
            "/admin status > 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_tilde_extra_field_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a known
        # extra field after a tilde separator
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the same field after a colon
        # was kept at medium. The tilde
        # states the same field, in the named
        # and auto spellings alike.
        for clause in (
            "(status: 200, size~12)",
            "(status: 200, size ~ 12)",
            "(size~12, status: 200)",
            "(status: 200, type~html)",
            "(type ~ html, status: 200)",
            "(status: 200 OK, size~12)",
            "[status: 200, size~12]",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        kept = import_output("/admin (status: 403, size~12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled tilde, a tilde beside
        # another separator, a value of the
        # wrong kind for its field, a repeated
        # field or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200, size~12)",
            "log line /admin (size~12, status: 200)",
            "/admin (status: 200, size~~12)",
            "/admin (status: 200, size~=12)",
            "/admin (status: 200, size~unknown)",
            "/admin (status: 200, type~123)",
            "/admin (status: 200, size~12, size: 13)",
            "/admin (status: 20, size~12)",
            "/admin size~12, status: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_charset_location_redirect_extra_field_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a charset,
        # location or redirect extra field, on
        # either side of the status, matched
        # no clause and the row dropped whole,
        # routed away from gobuster in the
        # auto spelling too, while a type or
        # size field beside the count was kept
        # at medium. The field states the same
        # clause, in the named and auto
        # spellings alike.
        for clause in (
            "(status: 200, charset: utf-8)",
            "(charset: utf-8, status: 200)",
            "(status=200, charset=utf-8)",
            "(status: 200 OK, charset: iso-8859-1, size: 12)",
            "[charset: utf-8, status: 200]",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        for clause in (
            "(status: 301, location: /login)",
            "(location: /login, status: 301)",
            "(status: 301, redirect: /login)",
            "(redirect: https://example.com/login, status: 301)",
            '(status: 301, location: "/login?next=/home")',
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 301", "info", "/admin status=301", ["gobuster"])],
                    (tool, clause),
                )
        # An unknown or repeated field, an
        # empty or purely numeric value, a
        # unit after a word value, address
        # punctuation in a word value, a
        # trailing separator or a count of the
        # wrong length states no clause, and
        # garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200, charset: utf-8)",
            "log line /admin (charset: utf-8, status: 200)",
            "/admin (status: 200, foo: bar)",
            "/admin (status: 200, charset: )",
            "/admin (status: 200, charset: 123)",
            "/admin (charset: 123, status: 200)",
            "/admin (status: 301, location: 123)",
            "/admin (status: 301, location: /123)",
            "/admin (status: 301, location: /login, location: /home)",
            "/admin (status: 200, type: /html)",
            "/admin (status: 200, type: html?x=1)",
            "/admin (status: 200, charset: utf-8 bytes)",
            "/admin (status: 200, charset: utf-8,)",
            "/admin (status: 20, charset: utf-8)",
            "/admin (charset: utf-8)",
            "/admin charset: utf-8, status: 200",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_comma_quoted_reason_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its reason
        # phrase after a comma, itself quoted,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the same phrase stated after
        # spacing was kept at medium. The
        # comma states the same phrase, in
        # the named and auto spellings alike.
        for clause in (
            "(status: 200, 'OK')",
            '(status: 200, "OK")',
            "(status: 200,'OK')",
            "(status: 200; 'OK')",
            "(status: 200, 'OK', size: 12)",
            "[status: 200, 'OK']",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, clause),
                )
        # A phrase after a comma belonging to
        # another count, a mismatched quote, a
        # trailing separator, an unknown field
        # or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200, 'OK')",
            "log line /admin (status: 200, 'OK')",
            "/admin (status: 200, 'Forbidden')",
            '/admin (status: 200, \'OK")',
            "/admin (status: 200, 'OK',)",
            "/admin (status: 200, 'OK', foo: bar)",
            "/admin (status: 20, 'OK')",
            "/admin (status: 200, OK)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_apostrophe_reason_phrase_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a reason
        # phrase carrying an apostrophe inside
        # a word matched no clause and the
        # row dropped whole, routed away
        # from gobuster in the auto spelling
        # too, while a phrase without one was
        # kept. The apostrophe states the
        # word, quoted or not, in the named
        # and auto spellings alike.
        for clause in (
            "(status: 418 I'm a teapot)",
            "(status: 418 I\u2019m a teapot)",
            "(status: 418 'I'm a teapot')",
            '(status: 418 "I\'m a teapot")',
            "(status: I'm a teapot)",
            "(status: I\u2019m a teapot)",
            "(status: 418, 'I'm a teapot')",
            "(status: 418 I'm a teapot, size: 12)",
        ):
            for tool in ("gobuster", "auto"):
                line = f"/admin {clause}"
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 418", "info", "/admin status=418", ["gobuster"])],
                    (tool, clause),
                )
        # A phrase that does not belong to
        # the stated count, an unknown phrase
        # or a mismatched quote states no
        # clause, and garbage, commented-out
        # and log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 418 I'm a teapot)",
            "log line /admin (status: 418 I'm a teapot)",
            "/admin (status: 418 I'm a coffee)",
            "/admin (status: 200 I'm a teapot)",
            "/admin (status: I'm a coffee)",
            "/admin (status: 418 'I'm a teapot)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_unbracketed_extra_before_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a known
        # extra field before the bracketed
        # status, without brackets of its
        # own, matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the same field inside the
        # brackets was kept at medium. The
        # unbracketed field states the same
        # clause, in the named and auto
        # spellings alike.
        for line in (
            "/admin size: 12 (status: 200)",
            "/admin size: 12, (status: 200)",
            "/admin size: 12; [status: 200]",
            "/admin type: html (status: 200)",
            "/admin size: 12 type: html (status: 200)",
            "/admin content-length: 12 (status: 200)",
            "/admin size: '12' (status: 200)",
            "/admin size=12 (status=200)",
            "/admin \uff53\uff49\uff5a\uff45\uff1a 12 (status: 200)",
            "/admin size: 12 \uff08status: 200\uff09",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin length: 5, words: 2 (status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown, repeated or non-numeric
        # field before the bracketed clause,
        # a field repeated inside it, a
        # trailing separator or other text
        # before the clause states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin size: 12 (status: 200)",
            "log line /admin size: 12 (status: 200)",
            "/admin foo: 12 (status: 200)",
            "/admin size: unknown (status: 200)",
            "/admin size: 1, size: 2 (status: 200)",
            "/admin size: 12 (status: 200, size: 13)",
            "/admin size: 12 (size: 13, status: 200)",
            "/admin size: 12,, (status: 200)",
            "/admin size: 12 banana (status: 200)",
            "/admin size: 12 (status: 20)",
            "/admin size: 12, status: 200",
            "size: 12 (status: 200)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_reason_before_status_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # reason phrase before the status,
        # inside the clause or before the
        # bracketed clause, quoted or not,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling too,
        # while the same phrase after the
        # count was kept at medium. The
        # phrase states the same clause
        # before the status, beside known
        # extra fields, in the named and
        # auto spellings alike.
        for line in (
            "/admin (OK, status: 200)",
            "/admin ('OK', status: 200)",
            '/admin ("OK", status: 200)',
            "/admin (OK status: 200)",
            "/admin (OK; status: 200)",
            "/admin [OK, status: 200]",
            "/admin (OK, size: 12, status: 200)",
            "/admin (size: 12, OK, status: 200)",
            "/admin (size: 12, 'OK', status: 200)",
            "/admin ((OK, status: 200))",
            "/admin (OK, 'status': 200)",
            "/admin OK (status: 200)",
            "/admin 'OK' (status: 200)",
            '/admin "OK" (status: 200)',
            "/admin OK, (status: 200)",
            "/admin OK size: 12 (status: 200)",
            "/admin size: 12 'OK' (status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (Forbidden, status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A phrase belonging to another
        # count, a phrase stated twice, a
        # mismatched quote, an unknown field
        # or phrase, or a count of the wrong
        # length states no clause, and
        # garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (OK, status: 200)",
            "log line /admin (OK, status: 200)",
            "# /admin OK (status: 200)",
            "log line /admin OK (status: 200)",
            "/admin (Forbidden, status: 200)",
            "/admin Forbidden (status: 200)",
            "/admin (OK, status: 200 OK)",
            "/admin OK (status: 200 OK)",
            "/admin (OK, status: OK)",
            "/admin (OK, OK, status: 200)",
            "/admin OK, OK (status: 200)",
            "/admin (OK,, status: 200)",
            "/admin (banana, status: 200)",
            "/admin ('OK\", status: 200)",
            "/admin (OK, foo: 1, status: 200)",
            "/admin (OK, status: 20)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_grouped_extra_or_reason_before_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a known
        # extra field or its reason phrase
        # in a bracketed or quoted group of
        # its own before the status, inside
        # the clause or before the bracketed
        # clause, matched no clause and the
        # row dropped whole, routed away
        # from gobuster in the auto spelling
        # too, while the same items stated
        # without the group were kept at
        # medium. The group states the same
        # items, in the named and auto
        # spellings alike.
        for line in (
            "/admin (size: 12) (status: 200)",
            "/admin [size: 12] (status: 200)",
            "/admin {size: 12} (status: 200)",
            "/admin 'size: 12' (status: 200)",
            '/admin "size: 12" (status: 200)',
            "/admin (OK) (status: 200)",
            "/admin [OK] (status: 200)",
            "/admin ((size: 12)) (status: 200)",
            "/admin (size: 12, type: html) (status: 200)",
            "/admin (size: 12) (type: html) (status: 200)",
            "/admin (size: 12) type: html (status: 200)",
            "/admin type: html (size: 12) (status: 200)",
            "/admin (OK) size: 12 (status: 200)",
            "/admin ([size: 12], status: 200)",
            "/admin ('size: 12', status: 200)",
            "/admin ([OK], status: 200)",
            "/admin ((OK), status: 200)",
            "/admin (size: 12, [type: html], status: 200)",
            "/admin ([size: 12] type: html, status: 200)",
            "/admin <size: 12> (status: 200)",
            "/admin \uff3bsize: 12\uff3d (status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (Forbidden) (status: 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown, repeated or non-numeric
        # item inside a group, an empty or
        # mismatched group, a field or phrase
        # repeated beside it, a trailing
        # separator inside one or other text
        # before the clause states no
        # clause, and garbage, commented-out
        # and log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (size: 12) (status: 200)",
            "log line /admin (size: 12) (status: 200)",
            "/admin (foo: 12) (status: 200)",
            "/admin (size: unknown) (status: 200)",
            "/admin () (status: 200)",
            "/admin (size: 12] (status: 200)",
            "/admin [size: 12) (status: 200)",
            "/admin (size: 12, size: 13) (status: 200)",
            "/admin (size: 12) (status: 200, size: 13)",
            "/admin (OK) (status: 403)",
            "/admin (OK) (status: 200 OK)",
            "/admin (banana) (status: 200)",
            "/admin ([foo: 1], status: 200)",
            "/admin ([size: 12,], status: 200)",
            "/admin (size: 12,) (status: 200)",
            "/admin (size: 12) banana (status: 200)",
            "/admin (size: 12) (status: 20)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_pipe_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a pipe, before
        # or after the status or before the
        # bracketed clause, matched no
        # clause and the row dropped whole,
        # routed away from gobuster in the
        # auto spelling too, while the same
        # items separated by a comma were
        # kept at medium. A pipe separates
        # the items the same way, in the
        # named and auto spellings alike.
        for line in (
            "/admin (status: 200 | size: 12)",
            "/admin (size: 12 | status: 200)",
            "/admin (status: 200|size: 12)",
            "/admin (OK | status: 200)",
            "/admin (status: 200 | 'OK')",
            "/admin (status: 200 | size: 12 | type: html)",
            "/admin (status: 200, size: 12 | type: html)",
            "/admin [status: 200 | size: 12]",
            "/admin (status: 200 OK | size: 12)",
            "/admin (status: OK | size: 12)",
            "/admin (size: 12 | OK | status: 200)",
            "/admin (status: 200, 'OK' | size: 12)",
            "/admin size: 12 | (status: 200)",
            "/admin OK | (status: 200)",
            "/admin size: 12 | type: html | (status: 200)",
            "/admin (size: 12) | (status: 200)",
            "/admin ([size: 12] | status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: 403 | size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled, leading or trailing
        # pipe, an unknown, repeated or
        # non-numeric item beside one, a
        # phrase belonging to another count
        # or an unquoted phrase after a pipe
        # beside its count states no clause,
        # and garbage, commented-out and
        # log-buried spellings still invent
        # nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200 | size: 12)",
            "log line /admin (status: 200 | size: 12)",
            "/admin (status: 200 || size: 12)",
            "/admin (status: 200 |)",
            "/admin (| status: 200)",
            "/admin (status: 200 | foo: 1)",
            "/admin (status: 200 | size: 12 | size: 13)",
            "/admin (size: 12 || status: 200)",
            "/admin (OK || status: 200)",
            "/admin size: 12 || (status: 200)",
            "/admin size: 12 |",
            "/admin | (status: 200)",
            "/admin (status: 200 | OK)",
            "/admin (status: 200 OK || size: 12)",
            "/admin (Forbidden | status: 200)",
            "/admin (status: 200 | size: unknown)",
            "/admin (status: 20 | size: 12)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_grouped_extra_or_reason_after_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a known
        # extra field or its reason phrase
        # in a bracketed or quoted group of
        # its own after the status matched
        # no clause and the row dropped
        # whole, routed away from gobuster
        # in the auto spelling too, while
        # the same items stated without the
        # group, or grouped before the
        # status, were kept at medium. The
        # group states the same items, in
        # the named and auto spellings
        # alike.
        for line in (
            "/admin (status: 200, [size: 12])",
            "/admin (status: 200 [size: 12])",
            "/admin (status: 200, {size: 12})",
            "/admin (status: 200, 'size: 12')",
            '/admin (status: 200, "size: 12")',
            "/admin (status: 200, [OK])",
            "/admin (status: 200, (OK))",
            "/admin (status: 200, ((size: 12)))",
            "/admin (status: 200, [size: 12, type: html])",
            "/admin (status: 200, [size: 12], [type: html])",
            "/admin (status: 200, [size: 12] type: html)",
            "/admin (status: 200, size: 12, [type: html])",
            "/admin (status: 200 OK, [size: 12])",
            "/admin (status: OK, [size: 12])",
            "/admin (status: OK [size: 12])",
            "/admin (status: 200, (OK, size: 12))",
            "/admin (status: 200, [size: 12, OK])",
            "/admin [status: 200, [size: 12]]",
            "/admin (status: 200, <size: 12>)",
            "/admin (status: 200, \uff3bsize: 12\uff3d)",
            "/admin (size: 12, status: 200, [type: html])",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: 403, [size: 12])", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # An unknown, repeated or
        # non-numeric item inside a group
        # after the status, an empty or
        # mismatched group, a field or
        # phrase repeated beside it, a
        # phrase belonging to another
        # count, a trailing separator
        # inside one or other text after
        # it states no clause, and
        # garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200, [size: 12])",
            "log line /admin (status: 200, [size: 12])",
            "/admin (status: 200, [foo: 12])",
            "/admin (status: 200, [size: unknown])",
            "/admin (status: 200, [])",
            "/admin (status: 200, [size: 12))",
            "/admin (status: 200, [size: 12, size: 13])",
            "/admin (size: 12, status: 200, [size: 13])",
            "/admin (status: 403, [OK])",
            "/admin (OK, status: 200, [OK])",
            "/admin (status: 200 OK, [OK])",
            "/admin (status: 200, [banana])",
            "/admin (status: 200, [[foo: 1]])",
            "/admin (status: 200, [size: 12,])",
            "/admin (status: 200, [size: 12] banana)",
            "/admin (status: 20, [size: 12])",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_ampersand_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an ampersand,
        # before or after the status or
        # before the bracketed clause,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a comma were kept
        # at medium. An ampersand
        # separates the items the same
        # way, in the named and auto
        # spellings alike, while an
        # ampersand inside an address
        # value states part of the value.
        for line in (
            "/admin (status: 200 & size: 12)",
            "/admin (size: 12 & status: 200)",
            "/admin (status: 200&size: 12)",
            "/admin (OK & status: 200)",
            "/admin (status: 200 & 'OK')",
            "/admin (status: 200 & size: 12 & type: html)",
            "/admin (status: 200, size: 12 & type: html)",
            "/admin [status: 200 & size: 12]",
            "/admin (status: 200 OK & size: 12)",
            "/admin (status: OK & size: 12)",
            "/admin (size: 12 & OK & status: 200)",
            "/admin (status: 200, 'OK' & size: 12)",
            "/admin size: 12 & (status: 200)",
            "/admin OK & (status: 200)",
            "/admin size: 12 & type: html & (status: 200)",
            "/admin (size: 12) & (status: 200)",
            "/admin ([size: 12] & status: 200)",
            "/admin (status: 200 & [size: 12])",
            "/admin (size: 12&type: html & status: 200)",
            "/admin (status: 200 & size: 12&type: html)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: 403 & size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status: 302 & location: /x?a=1&b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # ampersand, an unknown, repeated
        # or non-numeric item beside one,
        # a phrase belonging to another
        # count or an unquoted phrase
        # after an ampersand beside its
        # count states no clause, and
        # garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200 & size: 12)",
            "log line /admin (status: 200 & size: 12)",
            "/admin (status: 200 && size: 12)",
            "/admin (status: 200 &)",
            "/admin (& status: 200)",
            "/admin (status: 200 & foo: 1)",
            "/admin (status: 200 & size: 12 & size: 13)",
            "/admin (size: 12 && status: 200)",
            "/admin (OK && status: 200)",
            "/admin size: 12 && (status: 200)",
            "/admin size: 12 &",
            "/admin & (status: 200)",
            "/admin (status: 200 & OK)",
            "/admin (status: 200 OK && size: 12)",
            "/admin (Forbidden & status: 200)",
            "/admin (status: 200 & size: unknown)",
            "/admin (status: 20 & size: 12)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_plus_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a plus,
        # before or after the status or
        # before the bracketed clause,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by an ampersand were
        # kept at medium. A plus separates
        # the items the same way, in the
        # named and auto spellings alike,
        # while a plus inside an address
        # or word value states part of
        # the value.
        for line in (
            "/admin (status: 200 + size: 12)",
            "/admin (size: 12 + status: 200)",
            "/admin (status: 200+size: 12)",
            "/admin (OK + status: 200)",
            "/admin (status: 200 + 'OK')",
            "/admin (status: 200 + size: 12 + type: html)",
            "/admin (status: 200, size: 12 + type: html)",
            "/admin [status: 200 + size: 12]",
            "/admin (status: 200 OK + size: 12)",
            "/admin (status: OK + size: 12)",
            "/admin (size: 12 + OK + status: 200)",
            "/admin (status: 200, 'OK' + size: 12)",
            "/admin size: 12 + (status: 200)",
            "/admin OK + (status: 200)",
            "/admin size: 12 + type: html + (status: 200)",
            "/admin (size: 12) + (status: 200)",
            "/admin ([size: 12] + status: 200)",
            "/admin (status: 200 + [size: 12])",
            "/admin (status: 200, [size: 12 + type: html])",
            "/admin (size: 12+type: html + status: 200)",
            "/admin (status: 200 + size: 12+type: html)",
            "/admin (status: 200 \uff0b size: 12)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: 403 + size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status: 302 + location: /x?a=1+b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        kept = import_output("/admin (status: 200 + type: text/html+css)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 200", "medium"))
        # A doubled, leading or trailing
        # plus, an unknown, repeated or
        # non-numeric item beside one, a
        # phrase belonging to another
        # count or an unquoted phrase
        # after a plus beside its count
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200 + size: 12)",
            "log line /admin (status: 200 + size: 12)",
            "/admin (status: 200 ++ size: 12)",
            "/admin (status: 200 +)",
            "/admin (+ status: 200)",
            "/admin (status: 200 + foo: 1)",
            "/admin (status: 200 + size: 12 + size: 13)",
            "/admin (size: 12 ++ status: 200)",
            "/admin (OK ++ status: 200)",
            "/admin size: 12 ++ (status: 200)",
            "/admin size: 12 +",
            "/admin + (status: 200)",
            "/admin (status: 200 + OK)",
            "/admin (status: 200 OK ++ size: 12)",
            "/admin (Forbidden + status: 200)",
            "/admin (status: 200 + size: unknown)",
            "/admin (status: 20 + size: 12)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_ampersand_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after an ampersand beside
        # the status key matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same count after
        # a colon, or items separated by
        # an ampersand, were kept at
        # medium. An ampersand separates
        # the key from its count the same
        # way, in the named and auto
        # spellings alike.
        for line in (
            "/admin (status&200)",
            "/admin (status & 200)",
            "/admin (status& 200)",
            "/admin (status &200)",
            "/admin (status-code&200)",
            "/admin (size: 12, status&200)",
            "/admin (OK & status&200)",
            "/admin size: 12 & (status&200)",
            "/admin (status & 200, size: 12)",
            "/admin (status & OK)",
            "/admin ('status' & 200)",
            "/admin ([status] & 200)",
            "/admin (status\uff06200)",
            "/admin [status&200]",
            "/admin (size: 12&status&200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status&403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status & Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled ampersand after the
        # key, no count or an unknown
        # word after one, an unknown key
        # or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status&200)",
            "log line /admin (status&200)",
            "/admin (status&&200)",
            "/admin (status & & 200)",
            "/admin (status &)",
            "/admin (&200)",
            "/admin (foo&200)",
            "/admin (status&20)",
            "/admin (status&2000)",
            "/admin (status & foo)",
            "/admin (size: 12, status&&200)",
            "/admin (status&200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_plus_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after a plus beside the
        # status key matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same count after an
        # ampersand, or items separated
        # by a plus, were kept at medium.
        # A plus separates the key from
        # its count the same way, in the
        # named and auto spellings alike.
        for line in (
            "/admin (status+200)",
            "/admin (status + 200)",
            "/admin (status+ 200)",
            "/admin (status +200)",
            "/admin (status-code+200)",
            "/admin (size: 12, status+200)",
            "/admin (OK + status+200)",
            "/admin size: 12 + (status+200)",
            "/admin (status + 200, size: 12)",
            "/admin (status + OK)",
            "/admin ('status' + 200)",
            "/admin ([status] + 200)",
            "/admin (status\uff0b200)",
            "/admin [status+200]",
            "/admin (size: 12+status+200)",
            "/admin (status+size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status+403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status + Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled plus after the key,
        # no count or an unknown word
        # after one, an unknown key or
        # a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status+200)",
            "log line /admin (status+200)",
            "/admin (status++200)",
            "/admin (status + + 200)",
            "/admin (status +)",
            "/admin (+200)",
            "/admin (foo+200)",
            "/admin (status+20)",
            "/admin (status+2000)",
            "/admin (status + foo)",
            "/admin (size: 12, status++200)",
            "/admin (status+200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_items_between_separator_and_count_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating a
        # known extra field, the reason
        # phrase or a bracketed or
        # quoted group of them between
        # the separator and the count
        # matched no clause and the row
        # dropped whole, routed away
        # from gobuster in the auto
        # spelling too, while the same
        # items before the status were
        # kept at medium. The items
        # state the same clause between
        # the separator and the count,
        # in the named and auto
        # spellings alike.
        for line in (
            "/admin (status: size: 12, 200)",
            "/admin (status: size: 12 200)",
            "/admin (status: size: 12+200)",
            "/admin (status: size: 12&200)",
            "/admin (status: [size: 12] 200)",
            "/admin (status: [size: 12], 200)",
            "/admin (status: OK 200)",
            "/admin (status: OK, 200)",
            "/admin (status: 'OK' 200)",
            "/admin (status: (OK) 200)",
            "/admin (status: [OK, size: 12] 200)",
            "/admin (status: size: 12, type: html, 200)",
            "/admin (status: type: html, 200)",
            "/admin (status: size: 12, OK 200)",
            "/admin (status: size: 12, OK)",
            "/admin (status: size: 12, 200, type: html)",
            "/admin (status: size: 12, (200))",
            "/admin size: 12 (status: type: html, 200)",
            "/admin (status & size: 12, 200)",
            "/admin (status: 'size: 12' 200)",
            "/admin (status: OK+200)",
            "/admin [status: size: 12, 200]",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: size: 12, 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status: Forbidden, 403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status: location: /x, 302)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # An unknown or repeated item
        # between the separator and the
        # count, a phrase belonging to
        # another count or stated twice
        # there, a doubled or trailing
        # separator there, an item glued
        # to the count or a count of the
        # wrong length after one states
        # no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: size: 12, 200)",
            "log line /admin (status: size: 12, 200)",
            "/admin (status: foo: 1, 200)",
            "/admin (status: size: 12, size: 13, 200)",
            "/admin (status: size: unknown, 200)",
            "/admin (status: Forbidden 200)",
            "/admin (status: OK, OK, 200)",
            "/admin (status: size: 12,, 200)",
            "/admin (status: size: 12,)",
            "/admin (status: , 200)",
            "/admin (status: [size: 12]200)",
            "/admin (status: 'OK'200)",
            "/admin (status: size: 12, 20)",
            "/admin (status: size: 12, 2000)",
            "/admin (status: size: 12, foo)",
            "/admin (status: [], 200)",
            "/admin (status: [size: 12), 200)",
            "/admin (OK, status: OK 200)",
            "/admin (size: 12, status: size: 13, 200)",
            "/admin (status: 200, OK)",
            "/admin (status: size: 12, 200, OK)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_star_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a star,
        # before or after the status or
        # before the bracketed clause,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a plus were kept
        # at medium. A star separates the
        # items the same way, in the
        # named and auto spellings alike.
        for line in (
            "/admin (status: 200 * size: 12)",
            "/admin (size: 12 * status: 200)",
            "/admin (status: 200*size: 12)",
            "/admin (OK * status: 200)",
            "/admin (status: 200 * 'OK')",
            "/admin (status: 200 * size: 12 * type: html)",
            "/admin (status: 200, size: 12 * type: html)",
            "/admin [status: 200 * size: 12]",
            "/admin (status: 200 OK * size: 12)",
            "/admin (status: OK * size: 12)",
            "/admin (size: 12 * OK * status: 200)",
            "/admin (status: 200, 'OK' * size: 12)",
            "/admin size: 12 * (status: 200)",
            "/admin OK * (status: 200)",
            "/admin size: 12 * type: html (status: 200)",
            "/admin (size: 12) * (status: 200)",
            "/admin ([size: 12] * status: 200)",
            "/admin (status: 200 * [size: 12])",
            "/admin (status: 200, [size: 12 * type: html])",
            "/admin (size: 12*type: html * status: 200)",
            "/admin (status: 200 * size: 12*type: html)",
            "/admin (status: size: 12 * 200)",
            "/admin (status: size: 12*200)",
            "/admin (status: 200 \uff0a size: 12)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status: 403 * size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status: 302 * location: /x?a=1+b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # star, an unknown, repeated or
        # non-numeric item beside one, a
        # phrase belonging to another
        # count or an unquoted phrase
        # after a star beside its count
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status: 200 * size: 12)",
            "log line /admin (status: 200 * size: 12)",
            "/admin (status: 200 ** size: 12)",
            "/admin (status: 200 *)",
            "/admin (* status: 200)",
            "/admin (status: 200 * foo: 1)",
            "/admin (status: 200 * size: 12 * size: 13)",
            "/admin (size: 12 ** status: 200)",
            "/admin (OK ** status: 200)",
            "/admin size: 12 ** (status: 200)",
            "/admin size: 12 *",
            "/admin * (status: 200)",
            "/admin (status: 200 * OK)",
            "/admin (status: 200*OK)",
            "/admin (status: 200 * 'Forbidden')",
            "/admin (status: 200 OK ** size: 12)",
            "/admin (Forbidden * status: 200)",
            "/admin (status: 200 * size: unknown)",
            "/admin (status: 20 * size: 12)",
            "/admin (location: /x*y, status: 200)",
            "/admin (status: 200, type: html*css)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_star_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after a star beside the
        # status key matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same count after a plus,
        # or items separated by a star,
        # were kept at medium. A star
        # separates the key from its
        # count the same way, in the
        # named and auto spellings alike.
        for line in (
            "/admin (status*200)",
            "/admin (status * 200)",
            "/admin (status* 200)",
            "/admin (status *200)",
            "/admin (status-code*200)",
            "/admin (size: 12, status*200)",
            "/admin (OK * status*200)",
            "/admin size: 12 * (status*200)",
            "/admin (status * 200, size: 12)",
            "/admin (status * OK)",
            "/admin ('status' * 200)",
            "/admin ([status] * 200)",
            "/admin (status\uff0a200)",
            "/admin [status*200]",
            "/admin (size: 12*status*200)",
            "/admin (status*size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status*403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status * Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled star after the key,
        # no count or an unknown word
        # after one, an unknown key or
        # a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status*200)",
            "log line /admin (status*200)",
            "/admin (status**200)",
            "/admin (status * * 200)",
            "/admin (status *)",
            "/admin (*200)",
            "/admin (foo*200)",
            "/admin (status*20)",
            "/admin (status*2000)",
            "/admin (status * foo)",
            "/admin (size: 12, status**200)",
            "/admin (status*200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_backslash_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a backslash,
        # before or after the status or
        # before the bracketed clause,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a star were kept
        # at medium. A backslash separates
        # the items the same way, in the
        # named and auto spellings alike.
        for line in (
            r"/admin (status: 200 \ size: 12)",
            r"/admin (size: 12 \ status: 200)",
            r"/admin (status: 200\size: 12)",
            r"/admin (OK \ status: 200)",
            r"/admin (status: 200 \ 'OK')",
            r"/admin (status: 200 \ size: 12 \ type: html)",
            r"/admin (status: 200, size: 12 \ type: html)",
            r"/admin [status: 200 \ size: 12]",
            r"/admin (status: 200 OK \ size: 12)",
            r"/admin (status: OK \ size: 12)",
            r"/admin (size: 12 \ OK \ status: 200)",
            r"/admin (status: 200, 'OK' \ size: 12)",
            r"/admin size: 12 \ (status: 200)",
            r"/admin OK \ (status: 200)",
            r"/admin size: 12 \ type: html (status: 200)",
            r"/admin (size: 12) \ (status: 200)",
            r"/admin ([size: 12] \ status: 200)",
            r"/admin (status: 200 \ [size: 12])",
            r"/admin (status: 200, [size: 12 \ type: html])",
            r"/admin (size: 12\type: html \ status: 200)",
            r"/admin (status: 200 \ size: 12\type: html)",
            r"/admin (status: size: 12 \ 200)",
            r"/admin (status: size: 12\200)",
            "/admin (status: 200 \uff3c size: 12)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(r"/admin (status: 403 \ size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(r"/admin (status: 302 \ location: /x?a=1+b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # backslash, an unknown, repeated
        # or non-numeric item beside one,
        # a phrase belonging to another
        # count or an unquoted phrase
        # after a backslash beside its
        # count states no clause, and
        # garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            r"# /admin (status: 200 \ size: 12)",
            r"log line /admin (status: 200 \ size: 12)",
            r"/admin (status: 200 \\ size: 12)",
            r"/admin (status: 200 \)",
            r"/admin (\ status: 200)",
            r"/admin (status: 200 \ foo: 1)",
            r"/admin (status: 200 \ size: 12 \ size: 13)",
            r"/admin (size: 12 \\ status: 200)",
            r"/admin (OK \\ status: 200)",
            r"/admin size: 12 \\ (status: 200)",
            r"/admin size: 12 \ ",
            r"/admin \ (status: 200)",
            r"/admin (status: 200 \ OK)",
            r"/admin (status: 200\OK)",
            r"/admin (status: 200 \ 'Forbidden')",
            r"/admin (status: 200 OK \\ size: 12)",
            r"/admin (Forbidden \ status: 200)",
            r"/admin (status: 200 \ size: unknown)",
            r"/admin (status: 20 \ size: 12)",
            r"/admin (location: /x\y, status: 200)",
            r"/admin (status: 200, type: html\css)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_backslash_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after a backslash beside
        # the status key matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same count after
        # a star, or items separated by a
        # backslash, were kept at medium.
        # A backslash separates the key
        # from its count the same way, in
        # the named and auto spellings
        # alike.
        for line in (
            r"/admin (status\200)",
            r"/admin (status \ 200)",
            r"/admin (status\ 200)",
            r"/admin (status \200)",
            r"/admin (status-code\200)",
            r"/admin (size: 12, status\200)",
            r"/admin (OK \ status\200)",
            r"/admin size: 12 \ (status\200)",
            r"/admin (status \ 200, size: 12)",
            r"/admin (status \ OK)",
            r"/admin ('status' \ 200)",
            r"/admin ([status] \ 200)",
            "/admin (status\uff3c200)",
            r"/admin [status\200]",
            r"/admin (size: 12\status\200)",
            r"/admin (status\size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(r"/admin (status\403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(r"/admin (status \ Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled backslash after the
        # key, no count or an unknown
        # word after one, an unknown key
        # or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            r"# /admin (status\200)",
            r"log line /admin (status\200)",
            r"/admin (status\\200)",
            r"/admin (status \ \ 200)",
            r"/admin (status \)",
            r"/admin (\200)",
            r"/admin (foo\200)",
            r"/admin (status\20)",
            r"/admin (status\2000)",
            r"/admin (status \ foo)",
            r"/admin (size: 12, status\\200)",
            r"/admin (status\200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_hash_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a hash,
        # before or after the status or
        # before the bracketed clause,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a backslash were
        # kept at medium. A hash separates
        # the items the same way, in the
        # named and auto spellings alike.
        for line in (
            r"/admin (status: 200 # size: 12)",
            r"/admin (size: 12 # status: 200)",
            r"/admin (status: 200#size: 12)",
            r"/admin (OK # status: 200)",
            r"/admin (status: 200 # 'OK')",
            r"/admin (status: 200 # size: 12 # type: html)",
            r"/admin (status: 200, size: 12 # type: html)",
            r"/admin [status: 200 # size: 12]",
            r"/admin (status: 200 OK # size: 12)",
            r"/admin (status: OK # size: 12)",
            r"/admin (size: 12 # OK # status: 200)",
            r"/admin (status: 200, 'OK' # size: 12)",
            r"/admin size: 12 # (status: 200)",
            r"/admin OK # (status: 200)",
            r"/admin size: 12 # type: html (status: 200)",
            r"/admin (size: 12) # (status: 200)",
            r"/admin ([size: 12] # status: 200)",
            r"/admin (status: 200 # [size: 12])",
            r"/admin (status: 200, [size: 12 # type: html])",
            r"/admin (size: 12#type: html # status: 200)",
            r"/admin (status: 200 # size: 12#type: html)",
            r"/admin (status: size: 12 # 200)",
            r"/admin (status: size: 12#200)",
            "/admin (status: 200 \uff03 size: 12)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(r"/admin (status: 403 # size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(r"/admin (status: 302 # location: /x?a=1+b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # hash, an unknown, repeated
        # or non-numeric item beside one,
        # a phrase belonging to another
        # count or an unquoted phrase
        # after a hash beside its
        # count states no clause, and
        # garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            r"# /admin (status: 200 # size: 12)",
            r"log line /admin (status: 200 # size: 12)",
            r"/admin (status: 200 ## size: 12)",
            r"/admin (status: 200 #)",
            r"/admin (# status: 200)",
            r"/admin (status: 200 # foo: 1)",
            r"/admin (status: 200 # size: 12 # size: 13)",
            r"/admin (size: 12 ## status: 200)",
            r"/admin (OK ## status: 200)",
            r"/admin size: 12 ## (status: 200)",
            r"/admin size: 12 # ",
            r"/admin # (status: 200)",
            r"/admin (status: 200 # OK)",
            r"/admin (status: 200#OK)",
            r"/admin (status: 200 # 'Forbidden')",
            r"/admin (status: 200 OK ## size: 12)",
            r"/admin (Forbidden # status: 200)",
            r"/admin (status: 200 # size: unknown)",
            r"/admin (status: 20 # size: 12)",
            r"/admin (status: 200, type: html#css)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_hash_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after a hash beside
        # the status key matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same count after
        # a backslash, or items separated
        # by a hash, were kept at medium.
        # A hash separates the key
        # from its count the same way, in
        # the named and auto spellings
        # alike.
        for line in (
            r"/admin (status#200)",
            r"/admin (status # 200)",
            r"/admin (status# 200)",
            r"/admin (status #200)",
            r"/admin (status-code#200)",
            r"/admin (size: 12, status#200)",
            r"/admin (OK # status#200)",
            r"/admin size: 12 # (status#200)",
            r"/admin (status # 200, size: 12)",
            r"/admin (status # OK)",
            r"/admin ('status' # 200)",
            r"/admin ([status] # 200)",
            "/admin (status\uff03200)",
            r"/admin [status#200]",
            r"/admin (size: 12#status#200)",
            r"/admin (status#size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(r"/admin (status#403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(r"/admin (status # Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled hash after the
        # key, no count or an unknown
        # word after one, an unknown key
        # or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            r"# /admin (status#200)",
            r"log line /admin (status#200)",
            r"/admin (status##200)",
            r"/admin (status # # 200)",
            r"/admin (status #)",
            r"/admin (#200)",
            r"/admin (foo#200)",
            r"/admin (status#20)",
            r"/admin (status#2000)",
            r"/admin (status # foo)",
            r"/admin (size: 12, status##200)",
            r"/admin (status#200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_slash_caret_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a slash or
        # a caret, before or after the
        # status or before the bracketed
        # clause, matched no clause and
        # the row dropped whole, routed
        # away from gobuster in the auto
        # spelling too, while the same
        # items separated by a hash were
        # kept at medium. A slash or a
        # caret separates the items the
        # same way, in the named and
        # auto spellings alike.
        for sep, fullwidth in (("/", "\uff0f"), ("^", "\uff3e")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: size: 12{sep}200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1+b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # slash or caret, an unknown,
            # repeated or non-numeric item
            # beside one, a phrase belonging
            # to another count or an unquoted
            # phrase after a slash or a caret
            # beside its count states no
            # clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        self.assertEqual(import_output("/admin (status: 200, type: html^css)", "gobuster"), [])

    def test_caret_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # count after a caret beside
        # the status key matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same count after
        # a hash, or items separated
        # by a caret, were kept at medium.
        # A caret separates the key
        # from its count the same way, in
        # the named and auto spellings
        # alike.
        for line in (
            "/admin (status^200)",
            "/admin (status ^ 200)",
            "/admin (status^ 200)",
            "/admin (status ^200)",
            "/admin (status-code^200)",
            "/admin (size: 12, status^200)",
            "/admin (OK ^ status^200)",
            "/admin size: 12 ^ (status^200)",
            "/admin (status ^ 200, size: 12)",
            "/admin (status ^ OK)",
            "/admin ('status' ^ 200)",
            "/admin ([status] ^ 200)",
            "/admin (status\uff3e200)",
            "/admin [status^200]",
            "/admin (size: 12^status^200)",
            "/admin (status^size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output("/admin (status^403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output("/admin (status ^ Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        # A doubled caret after the
        # key, no count or an unknown
        # word after one, an unknown key
        # or a count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            "# /admin (status^200)",
            "log line /admin (status^200)",
            "/admin (status^^200)",
            "/admin (status ^ ^ 200)",
            "/admin (status ^)",
            "/admin (^200)",
            "/admin (foo^200)",
            "/admin (status^20)",
            "/admin (status^2000)",
            "/admin (status ^ foo)",
            "/admin (size: 12, status^^200)",
            "/admin (status^200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_tilde_at_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a tilde or
        # an at-sign, before or after the
        # status or before the bracketed
        # clause, matched no clause and
        # the row dropped whole, routed
        # away from gobuster in the auto
        # spelling too, while the same
        # items separated by a caret, or
        # a count after a tilde or an
        # at-sign beside the status key,
        # were kept at medium. A tilde or
        # an at-sign separates the items
        # the same way, in the named and
        # auto spellings alike.
        for sep, fullwidth in (("~", "\uff5e"), ("@", "\uff20")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: size: 12{sep}200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1+b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # tilde or at-sign, an unknown,
            # repeated or non-numeric item
            # beside one, a phrase belonging
            # to another count or an unquoted
            # phrase after a tilde or an
            # at-sign beside its count states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_underscore_dot_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an underscore
        # or a dot, or its count after an
        # underscore or a dot beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # tilde, or a count after a tilde
        # beside the key, were kept at
        # medium. An underscore or a dot
        # separates the items and the key
        # from its count the same way, in
        # the named and auto spellings
        # alike, while an underscore or a
        # dot inside a word value, or a
        # dot inside a decimal value,
        # states part of that value as
        # written.
        for sep, fullwidth in (("_", "\uff3f"), (".", "\uff0e")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin (status{fullwidth}200)",
                f"/admin [status{sep}200]",
                f"/admin (size: 12{sep}status{sep}200)",
                f"/admin (status{sep}size: 12, 200)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            # A doubled, leading or trailing
            # underscore or dot, an unknown,
            # repeated or non-numeric item
            # beside one, a phrase belonging
            # to another count, an unquoted
            # phrase after one beside its
            # count, a doubled one after the
            # key, no count or an unknown
            # word after one, an unknown key
            # or a count of the wrong length
            # states no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        # An underscore or a dot inside a
        # word value, and a dot inside a
        # decimal value, state part of
        # that value as written, and the
        # underscore inside a key variant
        # states the key, never a
        # separator.
        for line in (
            "/admin (status: 200, type: html_css)",
            "/admin (status: 200, type: html.css)",
            "/admin (status: 200, size: 12.5)",
            "/admin (status: 200, size: 12.500)",
            "/admin (status_code: 200)",
            "/admin (http_status: 200)",
            "/admin (status: size: 12_200)",
        ):
            findings = import_output(line, "gobuster")
            self.assertEqual(
                [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                line,
            )
        self.assertEqual(import_output("/admin (status: size: 12.200)", "gobuster"), [])
        self.assertEqual(import_output("/admin (status_codex: 200)", "gobuster"), [])

    def test_percent_dollar_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a percent or
        # a dollar, before or after the
        # status or before the bracketed
        # clause, matched no clause and
        # the row dropped whole, routed
        # away from gobuster in the auto
        # spelling too, while the same
        # items separated by an
        # underscore were kept at medium.
        # A percent or a dollar separates
        # the items the same way, in the
        # named and auto spellings alike,
        # while a percent or a dollar
        # inside an address value states
        # part of that value as written.
        for sep, fullwidth in (("%", "\uff05"), ("$", "\uff04")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: size: 12{sep}200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # percent or dollar, an unknown,
            # repeated or non-numeric item
            # beside one, a phrase belonging
            # to another count, an unquoted
            # phrase after one beside its
            # count or address punctuation
            # in a word value states no
            # clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_percent_dollar_status_key_separator_gobuster_clause_keeps_findings(self):
        # A gobuster row stating its count
        # after a percent or a dollar
        # beside the status key matched
        # no clause, so the row dropped
        # whole and routed away from
        # gobuster in the auto spelling
        # too, while the same count after
        # an underscore beside the key was
        # kept at medium. A percent or a
        # dollar separates the status key
        # or a key variant of it from its
        # count or reason phrase wherever
        # a colon or another stated
        # separator does, in the named and
        # auto spellings alike.
        for sep, fullwidth in (("%", "\uff05"), ("$", "\uff04")):
            for line in (
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin (status{fullwidth}200)",
                f"/admin [status{sep}200]",
                f"/admin (size: 12{sep}status{sep}200)",
                f"/admin (status{sep}size: 12, 200)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            # A doubled percent or dollar
            # after the key, no count or an
            # unknown word after one, an
            # unknown key or a count of the
            # wrong length states no clause,
            # and garbage, commented-out and
            # log-buried spellings still
            # invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_colon_equals_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a colon or
        # an equals sign, before or after
        # the status or before the
        # bracketed clause, matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent were
        # kept at medium and a colon or
        # an equals sign beside the
        # status key already stated its
        # count. A colon or an equals
        # sign separates the items the
        # same way, in the named and auto
        # spellings alike, while a colon
        # or an equals sign inside an
        # address value states part of
        # that value as written.
        for sep, fullwidth in ((":", "\uff1a"), ("=", "\uff1d")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # colon or equals sign, an
            # unknown, repeated or
            # non-numeric item beside one, a
            # phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count or address
            # punctuation in a word value
            # states no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_bang_question_mark_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a bang or a
        # question mark, or its count
        # after a bang or a question mark
        # beside the status key, matched
        # no clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent and the
        # same count after a percent
        # beside the key were kept at
        # medium. A bang or a question
        # mark separates the items, and
        # the status key or a key variant
        # of it from its count or reason
        # phrase, the same way, in the
        # named and auto spellings alike,
        # while a bang or a question mark
        # inside an address value states
        # part of that value as written.
        for sep, fullwidth in (("!", "\uff01"), ("?", "\uff1f")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin (status{fullwidth}200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # bang or question mark, a
            # doubled bang or question mark
            # after the key, an unknown,
            # repeated or non-numeric item
            # beside one, a phrase belonging
            # to another count, an unquoted
            # phrase after one beside its
            # count, address punctuation in a
            # word value, no count or an
            # unknown word after the key, an
            # unknown key or a count of the
            # wrong length states no clause,
            # and garbage, commented-out and
            # log-buried spellings still
            # invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        # A bang glued after a field value
        # separates the next item the same
        # way a percent does.
        for line in (
            "/admin (size: 12!type: html ! status: 200)",
            "/admin (status: 200 ! size: 12!type: html)",
        ):
            findings = import_output(line, "gobuster")
            self.assertEqual(
                [(f.title, f.severity, f.evidence) for f in findings],
                [("Discovered path returned HTTP 200", "medium", "/admin status=200")],
                line,
            )

    def test_hyphen_greater_than_separated_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a hyphen or
        # a greater-than sign, before or
        # after the status or before the
        # bracketed clause, matched no
        # clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent were
        # kept at medium and a hyphen or
        # a greater-than sign beside the
        # status key already stated its
        # count. A hyphen or a
        # greater-than sign separates the
        # items the same way, in the
        # named and auto spellings alike,
        # while one inside an address
        # value states part of that value
        # as written and a greater-than
        # sign closing an angle-bracketed
        # group still closes it.
        for sep, fullwidth in (("-", "\uff0d"), (">", "\uff1e")):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
                f"/admin <status: 200 {sep} size: 12>",
                f"/admin (status: 200 {sep} <size: 12>)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # hyphen or greater-than sign, an
            # unknown, repeated or
            # non-numeric item beside one, a
            # phrase belonging to another
            # count or an unquoted phrase
            # after one beside its count
            # states no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))
        # Address punctuation in a word
        # value states no clause, and an
        # angle-bracket pair stating no
        # items between its signs, or
        # never closed, invents nothing.
        for text in (
            "/admin (status: 200, type: html>css)",
            "/admin (status: 200 <> size: 12)",
            "/admin (status: 200 >< size: 12)",
            "/admin <status: 200",
            "/admin (status: 200 < size: 12",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_less_than_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a less-than
        # sign, or its count after a
        # less-than sign beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # percent and the same count
        # after a percent beside the key
        # were kept at medium. A
        # less-than sign separates the
        # items, and the status key or a
        # key variant of it from its
        # count or reason phrase, the
        # same way, in the named and auto
        # spellings alike, while a
        # less-than sign inside an
        # address value states part of
        # that value as written and one
        # opening an angle-bracketed
        # group still opens it.
        sep, fullwidth = "<", "\uff1c"
        for line in (
            f"/admin (status: 200 {sep} size: 12)",
            f"/admin (size: 12 {sep} status: 200)",
            f"/admin (status: 200{sep}size: 12)",
            f"/admin (OK {sep} status: 200)",
            f"/admin (status: 200 {sep} 'OK')",
            f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
            f"/admin (status: 200, size: 12 {sep} type: html)",
            f"/admin [status: 200 {sep} size: 12]",
            f"/admin (status: 200 OK {sep} size: 12)",
            f"/admin (status: OK {sep} size: 12)",
            f"/admin (size: 12 {sep} OK {sep} status: 200)",
            f"/admin (status: 200, 'OK' {sep} size: 12)",
            f"/admin size: 12 {sep} (status: 200)",
            f"/admin OK {sep} (status: 200)",
            f"/admin size: 12 {sep} type: html (status: 200)",
            f"/admin (size: 12) {sep} (status: 200)",
            f"/admin ([size: 12] {sep} status: 200)",
            f"/admin (status: 200 {sep} [size: 12])",
            f"/admin (status: 200, [size: 12 {sep} type: html])",
            f"/admin (status: size: 12 {sep} 200)",
            f"/admin (status: 200 {fullwidth} size: 12)",
            f"/admin <status: 200 {sep} size: 12>",
            f"/admin (status: 200 {sep} <size: 12>)",
            f"/admin (size: 12{sep}type: html {sep} status: 200)",
            f"/admin (status: 200 {sep} size: 12{sep}type: html)",
            f"/admin (status{sep}200)",
            f"/admin (status {sep} 200)",
            f"/admin (status{sep} 200)",
            f"/admin (status {sep}200)",
            f"/admin (status-code{sep}200)",
            f"/admin (status_code{sep}200)",
            f"/admin (size: 12, status{sep}200)",
            f"/admin (OK {sep} status{sep}200)",
            f"/admin size: 12 {sep} (status{sep}200)",
            f"/admin (status {sep} 200, size: 12)",
            f"/admin (status {sep} OK)",
            f"/admin ('status' {sep} 200)",
            f"/admin ([status] {sep} 200)",
            f"/admin (status{fullwidth}200)",
            f"/admin [status{sep}200]",
            f"/admin (status{sep}size: 12, 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status{sep}403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # less-than sign, a doubled
        # less-than sign after the key,
        # an unknown, repeated or
        # non-numeric item beside one, a
        # phrase belonging to another
        # count, an unquoted phrase after
        # one beside its count, address
        # punctuation in a word value, no
        # count or an unknown word after
        # the key, an unknown key or a
        # count of the wrong length
        # states no clause, and garbage,
        # commented-out and log-buried
        # spellings still invent nothing.
        for text in (
            "",
            "garbage",
            f"# /admin (status: 200 {sep} size: 12)",
            f"log line /admin (status: 200 {sep} size: 12)",
            f"# /admin (status{sep}200)",
            f"log line /admin (status{sep}200)",
            f"/admin (status: 200 {sep}{sep} size: 12)",
            f"/admin (status: 200 {sep})",
            f"/admin ({sep} status: 200)",
            f"/admin (status: 200 {sep} foo: 1)",
            f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
            f"/admin (size: 12 {sep}{sep} status: 200)",
            f"/admin (OK {sep}{sep} status: 200)",
            f"/admin size: 12 {sep}{sep} (status: 200)",
            f"/admin size: 12 {sep} ",
            f"/admin {sep} (status: 200)",
            f"/admin (status: 200 {sep} OK)",
            f"/admin (status: 200{sep}OK)",
            f"/admin (status: 200 {sep} 'Forbidden')",
            f"/admin (status: 200 OK {sep}{sep} size: 12)",
            f"/admin (Forbidden {sep} status: 200)",
            f"/admin (status: 200 {sep} size: unknown)",
            f"/admin (status: 20 {sep} size: 12)",
            f"/admin (status: 200, type: html{sep}css)",
            f"/admin (status{sep}{sep}200)",
            f"/admin (status {sep} {sep} 200)",
            f"/admin (status {sep})",
            f"/admin ({sep}200)",
            f"/admin (foo{sep}200)",
            f"/admin (status{sep}20)",
            f"/admin (status{sep}2000)",
            f"/admin (status {sep} foo)",
            f"/admin (size: 12, status{sep}{sep}200)",
            f"/admin (status{sep}200, size: unknown)",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_backtick_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a backtick,
        # or its count after a backtick
        # beside the status key, matched
        # no clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent and the
        # same count after a percent
        # beside the key were kept at
        # medium. A backtick separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while a
        # backtick inside an address
        # value states part of that
        # value as written and one
        # opening or closing a quoted
        # group, phrase or count still
        # opens or closes it.
        sep, fullwidth, other = "`", "\uff40", '"'
        for line in (
            f"/admin (status: 200 {sep} size: 12)",
            f"/admin (size: 12 {sep} status: 200)",
            f"/admin (status: 200{sep}size: 12)",
            f"/admin (OK {sep} status: 200)",
            f"/admin (status: 200 {sep} 'OK')",
            f"/admin (status: 200 {sep} {other}OK{other})",
            f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
            f"/admin (status: 200, size: 12 {sep} type: html)",
            f"/admin [status: 200 {sep} size: 12]",
            f"/admin (status: 200 OK {sep} size: 12)",
            f"/admin (status: OK {sep} size: 12)",
            f"/admin (size: 12 {sep} OK {sep} status: 200)",
            f"/admin (status: 200, 'OK' {sep} size: 12)",
            f"/admin size: 12 {sep} (status: 200)",
            f"/admin OK {sep} (status: 200)",
            f"/admin size: 12 {sep} type: html (status: 200)",
            f"/admin (size: 12) {sep} (status: 200)",
            f"/admin ([size: 12] {sep} status: 200)",
            f"/admin (status: 200 {sep} [size: 12])",
            f"/admin (status: 200, [size: 12 {sep} type: html])",
            f"/admin (status: size: 12 {sep} 200)",
            f"/admin (status: 200 {fullwidth} size: 12)",
            f"/admin {sep}status: 200 {sep} size: 12{sep}",
            f"/admin (status: 200 {sep} {sep}size: 12{sep})",
            f"/admin (size: 12{sep}type: html {sep} status: 200)",
            f"/admin (status: 200 {sep} size: 12{sep}type: html)",
            f"/admin (status{sep}200)",
            f"/admin (status {sep} 200)",
            f"/admin (status{sep} 200)",
            f"/admin (status {sep}200)",
            f"/admin (status-code{sep}200)",
            f"/admin (status_code{sep}200)",
            f"/admin (size: 12, status{sep}200)",
            f"/admin (OK {sep} status{sep}200)",
            f"/admin size: 12 {sep} (status{sep}200)",
            f"/admin (status {sep} 200, size: 12)",
            f"/admin (status {sep} OK)",
            f"/admin ('status' {sep} 200)",
            f"/admin ([status] {sep} 200)",
            f"/admin (status{fullwidth}200)",
            f"/admin [status{sep}200]",
            f"/admin (status{sep}size: 12, 200)",
            f"/admin (status: 200, {sep}size: 12 {sep} type: html{sep})",
            f"/admin (status: 200, size: 12, {sep}type: html{sep})",
            f"/admin (size: 12, {sep}type: html{sep} status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status{sep}403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # backtick, a doubled backtick
        # after the key, an unknown,
        # repeated or non-numeric item
        # beside one, a phrase belonging
        # to another count, an unquoted
        # phrase after one beside its
        # count, address punctuation in
        # a word value, no count or an
        # unknown word after the key, an
        # unknown key or a count of the
        # wrong length states no clause,
        # and garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            f"# /admin (status: 200 {sep} size: 12)",
            f"log line /admin (status: 200 {sep} size: 12)",
            f"# /admin (status{sep}200)",
            f"log line /admin (status{sep}200)",
            f"/admin (status: 200 {sep}{sep} size: 12)",
            f"/admin (status: 200 {sep})",
            f"/admin ({sep} status: 200)",
            f"/admin (status: 200 {sep} foo: 1)",
            f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
            f"/admin (size: 12 {sep}{sep} status: 200)",
            f"/admin (OK {sep}{sep} status: 200)",
            f"/admin size: 12 {sep}{sep} (status: 200)",
            f"/admin size: 12 {sep} ",
            f"/admin {sep} (status: 200)",
            f"/admin (status: 200 {sep} OK)",
            f"/admin (status: 200{sep}OK)",
            f"/admin (status: 200 {sep} 'Forbidden')",
            f"/admin (status: 200 OK {sep}{sep} size: 12)",
            f"/admin (Forbidden {sep} status: 200)",
            f"/admin (status: 200 {sep} size: unknown)",
            f"/admin (status: 20 {sep} size: 12)",
            f"/admin (status: 200, type: html{sep}css)",
            f"/admin (status{sep}{sep}200)",
            f"/admin (status {sep} {sep} 200)",
            f"/admin (status {sep})",
            f"/admin ({sep}200)",
            f"/admin (foo{sep}200)",
            f"/admin (status{sep}20)",
            f"/admin (status{sep}2000)",
            f"/admin (status {sep} foo)",
            f"/admin (size: 12, status{sep}{sep}200)",
            f"/admin (status{sep}200, size: unknown)",
            f"/admin {sep}status: 200 {sep} foo: 1{sep}",
            f"/admin (status: 200, {sep}size: 12 {sep} foo: 1{sep})",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_double_quote_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a double quote,
        # or its count after a double quote
        # beside the status key, matched
        # no clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent and the
        # same count after a percent
        # beside the key were kept at
        # medium. A double quote separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while a
        # double quote inside an address
        # value states part of that
        # value as written and one
        # opening or closing a quoted
        # group, phrase or count still
        # opens or closes it.
        sep, fullwidth, other = '"', "\uff02", "`"
        for line in (
            f"/admin (status: 200 {sep} size: 12)",
            f"/admin (size: 12 {sep} status: 200)",
            f"/admin (status: 200{sep}size: 12)",
            f"/admin (OK {sep} status: 200)",
            f"/admin (status: 200 {sep} 'OK')",
            f"/admin (status: 200 {sep} {other}OK{other})",
            f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
            f"/admin (status: 200, size: 12 {sep} type: html)",
            f"/admin [status: 200 {sep} size: 12]",
            f"/admin (status: 200 OK {sep} size: 12)",
            f"/admin (status: OK {sep} size: 12)",
            f"/admin (size: 12 {sep} OK {sep} status: 200)",
            f"/admin (status: 200, 'OK' {sep} size: 12)",
            f"/admin size: 12 {sep} (status: 200)",
            f"/admin OK {sep} (status: 200)",
            f"/admin size: 12 {sep} type: html (status: 200)",
            f"/admin (size: 12) {sep} (status: 200)",
            f"/admin ([size: 12] {sep} status: 200)",
            f"/admin (status: 200 {sep} [size: 12])",
            f"/admin (status: 200, [size: 12 {sep} type: html])",
            f"/admin (status: size: 12 {sep} 200)",
            f"/admin (status: 200 {fullwidth} size: 12)",
            f"/admin {sep}status: 200 {sep} size: 12{sep}",
            f"/admin (status: 200 {sep} {sep}size: 12{sep})",
            f"/admin (size: 12{sep}type: html {sep} status: 200)",
            f"/admin (status: 200 {sep} size: 12{sep}type: html)",
            f"/admin (status{sep}200)",
            f"/admin (status {sep} 200)",
            f"/admin (status{sep} 200)",
            f"/admin (status {sep}200)",
            f"/admin (status-code{sep}200)",
            f"/admin (status_code{sep}200)",
            f"/admin (size: 12, status{sep}200)",
            f"/admin (OK {sep} status{sep}200)",
            f"/admin size: 12 {sep} (status{sep}200)",
            f"/admin (status {sep} 200, size: 12)",
            f"/admin (status {sep} OK)",
            f"/admin ('status' {sep} 200)",
            f"/admin ([status] {sep} 200)",
            f"/admin (status{fullwidth}200)",
            f"/admin [status{sep}200]",
            f"/admin (status{sep}size: 12, 200)",
            f"/admin (status: 200, {sep}size: 12 {sep} type: html{sep})",
            f"/admin (status: 200, size: 12, {sep}type: html{sep})",
            f"/admin (size: 12, {sep}type: html{sep} status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status{sep}403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # double quote, a doubled double quote
        # after the key, an unknown,
        # repeated or non-numeric item
        # beside one, a phrase belonging
        # to another count, an unquoted
        # phrase after one beside its
        # count, address punctuation in
        # a word value, no count or an
        # unknown word after the key, an
        # unknown key or a count of the
        # wrong length states no clause,
        # and garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            f"# /admin (status: 200 {sep} size: 12)",
            f"log line /admin (status: 200 {sep} size: 12)",
            f"# /admin (status{sep}200)",
            f"log line /admin (status{sep}200)",
            f"/admin (status: 200 {sep}{sep} size: 12)",
            f"/admin (status: 200 {sep})",
            f"/admin ({sep} status: 200)",
            f"/admin (status: 200 {sep} foo: 1)",
            f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
            f"/admin (size: 12 {sep}{sep} status: 200)",
            f"/admin (OK {sep}{sep} status: 200)",
            f"/admin size: 12 {sep}{sep} (status: 200)",
            f"/admin size: 12 {sep} ",
            f"/admin {sep} (status: 200)",
            f"/admin (status: 200 {sep} OK)",
            f"/admin (status: 200{sep}OK)",
            f"/admin (status: 200 {sep} 'Forbidden')",
            f"/admin (status: 200 OK {sep}{sep} size: 12)",
            f"/admin (Forbidden {sep} status: 200)",
            f"/admin (status: 200 {sep} size: unknown)",
            f"/admin (status: 20 {sep} size: 12)",
            f"/admin (status: 200, type: html{sep}css)",
            f"/admin (status{sep}{sep}200)",
            f"/admin (status {sep} {sep} 200)",
            f"/admin (status {sep})",
            f"/admin ({sep}200)",
            f"/admin (foo{sep}200)",
            f"/admin (status{sep}20)",
            f"/admin (status{sep}2000)",
            f"/admin (status {sep} foo)",
            f"/admin (size: 12, status{sep}{sep}200)",
            f"/admin (status{sep}200, size: unknown)",
            f"/admin {sep}status: 200 {sep} foo: 1{sep}",
            f"/admin (status: 200, {sep}size: 12 {sep} foo: 1{sep})",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_single_quote_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a single quote,
        # or its count after a single quote
        # beside the status key, matched
        # no clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a percent and the
        # same count after a percent
        # beside the key were kept at
        # medium. A single quote separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while a
        # single quote inside an address
        # value states part of that
        # value as written and one
        # opening or closing a quoted
        # group, phrase or count still
        # opens or closes it.
        sep, fullwidth, other = "'", "\uff07", '"'
        for line in (
            f"/admin (status: 200 {sep} size: 12)",
            f"/admin (size: 12 {sep} status: 200)",
            f"/admin (status: 200{sep}size: 12)",
            f"/admin (OK {sep} status: 200)",
            f"/admin (status: 200 {sep} 'OK')",
            f"/admin (status: 200 {sep} {other}OK{other})",
            f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
            f"/admin (status: 200, size: 12 {sep} type: html)",
            f"/admin [status: 200 {sep} size: 12]",
            f"/admin (status: 200 OK {sep} size: 12)",
            f"/admin (status: OK {sep} size: 12)",
            f"/admin (size: 12 {sep} OK {sep} status: 200)",
            f"/admin (status: 200, 'OK' {sep} size: 12)",
            f"/admin size: 12 {sep} (status: 200)",
            f"/admin OK {sep} (status: 200)",
            f"/admin size: 12 {sep} type: html (status: 200)",
            f"/admin (size: 12) {sep} (status: 200)",
            f"/admin ([size: 12] {sep} status: 200)",
            f"/admin (status: 200 {sep} [size: 12])",
            f"/admin (status: 200, [size: 12 {sep} type: html])",
            f"/admin (status: size: 12 {sep} 200)",
            f"/admin (status: 200 {fullwidth} size: 12)",
            f"/admin {sep}status: 200 {sep} size: 12{sep}",
            f"/admin (status: 200 {sep} {sep}size: 12{sep})",
            f"/admin (size: 12{sep}type: html {sep} status: 200)",
            f"/admin (status: 200 {sep} size: 12{sep}type: html)",
            f"/admin (status{sep}200)",
            f"/admin (status {sep} 200)",
            f"/admin (status{sep} 200)",
            f"/admin (status {sep}200)",
            f"/admin (status-code{sep}200)",
            f"/admin (status_code{sep}200)",
            f"/admin (size: 12, status{sep}200)",
            f"/admin (OK {sep} status{sep}200)",
            f"/admin size: 12 {sep} (status{sep}200)",
            f"/admin (status {sep} 200, size: 12)",
            f"/admin (status {sep} OK)",
            f"/admin ('status' {sep} 200)",
            f"/admin ([status] {sep} 200)",
            f"/admin (status{fullwidth}200)",
            f"/admin [status{sep}200]",
            f"/admin (status{sep}size: 12, 200)",
            f"/admin (status: 200, {sep}size: 12 {sep} type: html{sep})",
            f"/admin (status: 200, size: 12, {sep}type: html{sep})",
            f"/admin (size: 12, {sep}type: html{sep} status: 200)",
        ):
            for tool in ("gobuster", "auto"):
                findings = import_output(line, tool) if tool != "auto" else import_output(line)
                self.assertEqual(
                    [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                    [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                    (tool, line),
                )
        kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status{sep}403)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
        kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
        self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
        # A doubled, leading or trailing
        # single quote, a doubled single quote
        # after the key, an unknown,
        # repeated or non-numeric item
        # beside one, a phrase belonging
        # to another count, an unquoted
        # phrase after one beside its
        # count, address punctuation in
        # a word value, no count or an
        # unknown word after the key, an
        # unknown key or a count of the
        # wrong length states no clause,
        # and garbage, commented-out and
        # log-buried spellings still
        # invent nothing.
        for text in (
            "",
            "garbage",
            f"# /admin (status: 200 {sep} size: 12)",
            f"log line /admin (status: 200 {sep} size: 12)",
            f"# /admin (status{sep}200)",
            f"log line /admin (status{sep}200)",
            f"/admin (status: 200 {sep}{sep} size: 12)",
            f"/admin (status: 200 {sep})",
            f"/admin ({sep} status: 200)",
            f"/admin (status: 200 {sep} foo: 1)",
            f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
            f"/admin (size: 12 {sep}{sep} status: 200)",
            f"/admin (OK {sep}{sep} status: 200)",
            f"/admin size: 12 {sep}{sep} (status: 200)",
            f"/admin size: 12 {sep} ",
            f"/admin {sep} (status: 200)",
            f"/admin (status: 200 {sep} OK)",
            f"/admin (status: 200{sep}OK)",
            f"/admin (status: 200 {sep} 'Forbidden')",
            f"/admin (status: 200 OK {sep}{sep} size: 12)",
            f"/admin (Forbidden {sep} status: 200)",
            f"/admin (status: 200 {sep} size: unknown)",
            f"/admin (status: 20 {sep} size: 12)",
            f"/admin (status: 200, type: html{sep}css)",
            f"/admin (status{sep}{sep}200)",
            f"/admin (status {sep} {sep} 200)",
            f"/admin (status {sep})",
            f"/admin ({sep}200)",
            f"/admin (foo{sep}200)",
            f"/admin (status{sep}20)",
            f"/admin (status{sep}2000)",
            f"/admin (status {sep} foo)",
            f"/admin (size: 12, status{sep}{sep}200)",
            f"/admin (status{sep}200, size: unknown)",
            f"/admin {sep}status: 200 {sep} foo: 1{sep}",
            f"/admin (status: 200, {sep}size: 12 {sep} foo: 1{sep})",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_bracket_brace_paren_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a bracket,
        # brace or paren opener, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # percent and the same count
        # after a percent beside the key
        # were kept at medium. A bracket,
        # brace or paren opener separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening a
        # bracketed group, phrase or
        # count still opens it.
        for sep, closer, fullwidth in (
            ("[", "]", "［"),
            ("{", "}", "｛"),
            ("(", ")", "（"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (status: 200 {fullwidth} size: 12)",
                f"/admin {sep}status: 200 {sep} size: 12{closer}",
                f"/admin (status: 200 {sep} {sep}size: 12{closer})",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin (status{fullwidth}200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {sep}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {sep}type: html{closer})",
                f"/admin (size: 12, {sep}type: html{closer} status: 200)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # opener, a doubled opener after
            # the key, an unknown, repeated
            # or non-numeric item beside
            # one, a phrase belonging to
            # another count, an unquoted
            # phrase after one beside its
            # count, address punctuation in
            # a word value, no count or an
            # unknown word after the key, an
            # unknown key or a count of the
            # wrong length states no clause,
            # and garbage, commented-out and
            # log-buried spellings still
            # invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin {sep}status: 200 {sep} foo: 1{closer}",
                f"/admin (status: 200, {sep}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_bracket_brace_closer_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a bracket or
        # brace closer, or its count after
        # one beside the status key,
        # matched no clause and the row
        # dropped whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by an opener and the
        # same count after an opener
        # beside the key were kept at
        # medium. A bracket or brace
        # closer separates the items, and
        # the status key or a key variant
        # of it from its count or reason
        # phrase, the same way, in the
        # named and auto spellings alike,
        # while one inside an address
        # value states part of that value
        # as written and one closing a
        # bracketed group, phrase or
        # count still closes it. A paren
        # closer states no separator and
        # still closes the clause.
        for sep, opener, closer, fullwidth in (
            ("]", "[", "]", "\uff3d"),
            ("}", "{", "}", "\uff5d"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin (status: 200 {fullwidth} size: 12)",
                f"/admin (status{fullwidth}200)",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

        for text in (
            "/admin (size: 12 ) status: 200)",
            "/admin (status)200)",
            "/admin (status ) OK)",
            "/admin [status: 200)",
            "/admin (status: 200]",
            "/admin (status: 200, [size: 12})",
        ):
            self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_curly_quote_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a curly or
        # guillemet quote, opening or
        # closing, or its count after one
        # beside the status key, matched
        # no clause and the row dropped
        # whole, routed away from
        # gobuster in the auto spelling
        # too, while the same items
        # separated by a straight quote
        # and the same count after a
        # straight quote beside the key
        # were kept at medium. A curly or
        # guillemet quote separates the
        # items, and the status key or a
        # key variant of it from its count
        # or reason phrase, the same way,
        # in the named and auto spellings
        # alike, while one inside an
        # address value states part of
        # that value as written and one
        # opening or closing a
        # curly-quoted group, phrase or
        # count still opens or closes it.
        for sep, opener, closer in (
            ("\u2018", "\u2018", "\u2019"),
            ("\u2019", "\u2018", "\u2019"),
            ("\u201c", "\u201c", "\u201d"),
            ("\u201d", "\u201c", "\u201d"),
            ("\u00ab", "\u00ab", "\u00bb"),
            ("\u00bb", "\u00ab", "\u00bb"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_single_guillemet_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a single guillemet quote,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A single guillemet quote separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a single-guillemet-quoted group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2039", "\u2039", "\u203a"),
            ("\u203a", "\u2039", "\u203a"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_angle_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a angle bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A angle bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a angle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u3008", "\u3008", "\u3009"),
            ("\u3009", "\u3008", "\u3009"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_double_angle_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a double angle bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A double angle bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a double-angle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u300a", "\u300a", "\u300b"),
            ("\u300b", "\u300a", "\u300b"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_lenticular_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black lenticular bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A black lenticular bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black-lenticular-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u3010", "\u3010", "\u3011"),
            ("\u3011", "\u3010", "\u3011"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_tortoise_shell_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a tortoise shell bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A tortoise shell bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a tortoise-shell-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u3014", "\u3014", "\u3015"),
            ("\u3015", "\u3014", "\u3015"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_lenticular_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white lenticular bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A white lenticular bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white-lenticular-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u3016", "\u3016", "\u3017"),
            ("\u3017", "\u3016", "\u3017"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_corner_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a corner bracket,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A corner bracket separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a corner-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u300c", "\u300c", "\u300d"),
            ("\u300d", "\u300c", "\u300d"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_corner_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white corner,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A white corner separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white-corner-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u300e", "\u300e", "\u300f"),
            ("\u300f", "\u300e", "\u300f"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_tortoise_shell_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white tortoise shell,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A white tortoise shell separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white-tortoise-shell-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u3018", "\u3018", "\u3019"),
            ("\u3019", "\u3018", "\u3019"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_halfwidth_corner_bracket_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a halfwidth corner,
        # opening or closing, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A halfwidth corner separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a halfwidth-corner-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\uff62", "\uff62", "\uff63"),
            ("\uff63", "\uff62", "\uff63"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_middle_dot_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a middle dot, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Middle dot separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a middle dot-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u00b7", "\u00b7", "\u00b7"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_bullet_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a bullet, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Bullet separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a bullet-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2022", "\u2022", "\u2022"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_square_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white square, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White square separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white square-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a1", "\u25a1", "\u25a1"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_square_with_upper_right_to_lower_left_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with upper right to lower left fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with upper right to lower left fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with upper right to lower left fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a8", "\u25a8", "\u25a8"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_square_with_diagonal_crosshatch_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with diagonal crosshatch fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with diagonal crosshatch fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with diagonal crosshatch fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a9", "\u25a9", "\u25a9"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))



    def test_white_rectangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white rectangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White rectangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white rectangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ad", "\u25ad", "\u25ad"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_vertical_rectangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black vertical rectangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black vertical rectangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black vertical rectangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ae", "\u25ae", "\u25ae"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_parallelogram_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white parallelogram, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White parallelogram separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white parallelogram-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b1", "\u25b1", "\u25b1"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_up_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black up-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black up-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black up-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b4", "\u25b4", "\u25b4"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_white_up_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white up-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White up-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white up-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b5", "\u25b5", "\u25b5"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_right_pointing_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white right-pointing triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White right-pointing triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white right-pointing triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b7", "\u25b7", "\u25b7"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_right_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white right-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White right-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white right-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b9", "\u25b9", "\u25b9"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_right_pointing_pointer_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black right-pointing pointer, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black right-pointing pointer separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black right-pointing pointer-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ba", "\u25ba", "\u25ba"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_upper_half_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with upper half black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with upper half black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with upper half black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d3", "\u25d3", "\u25d3"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_upper_right_quadrant_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with upper right quadrant black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with upper right quadrant black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with upper right quadrant black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d4", "\u25d4", "\u25d4"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_all_but_upper_left_quadrant_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with all but upper left quadrant black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with all but upper left quadrant black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with all but upper left quadrant black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d5", "\u25d5", "\u25d5"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_left_half_black_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a left half black circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Left half black circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a left half black circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d6", "\u25d6", "\u25d6"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_upper_right_quadrant_circular_arc_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an upper right quadrant circular arc, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. An upper right quadrant circular arc separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an upper right quadrant circular arc-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25dd", "\u25dd", "\u25dd"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_lower_right_quadrant_circular_arc_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a lower right quadrant circular arc, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. An lower right quadrant circular arc separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an lower right quadrant circular arc-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25de", "\u25de", "\u25de"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_lower_half_inverse_white_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a lower half lower half inverse white circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Lower half lower half inverse white circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a lower half lower half lower half inverse white circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25db", "\u25db", "\u25db"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_upper_left_quadrant_circular_arc_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an upper left quadrant circular arc, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. An upper left quadrant circular arc separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an upper left quadrant circular arc-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25dc", "\u25dc", "\u25dc"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_inverse_white_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an inverse white circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Inverse white circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an inverse white circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d9", "\u25d9", "\u25d9"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_upper_half_inverse_white_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an upper half inverse white circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. An upper half inverse white circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an upper half inverse white circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25da", "\u25da", "\u25da"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_right_half_black_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a right half black circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Right half black circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a right half black circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d7", "\u25d7", "\u25d7"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_inverse_bullet_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by an inverse bullet, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. An inverse bullet separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing an inverse bullet-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d8", "\u25d8", "\u25d8"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_right_half_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with right half black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with right half black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with right half black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d1", "\u25d1", "\u25d1"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_lower_half_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with lower half black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with lower half black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with lower half black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d2", "\u25d2", "\u25d2"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_dotted_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a dotted circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Dotted circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a dotted circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25cc", "\u25cc", "\u25cc"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_vertical_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with vertical fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with vertical fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with vertical fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25cd", "\u25cd", "\u25cd"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_left_pointing_pointer_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white left-pointing pointer, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White left-pointing pointer separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white left-pointing pointer-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c5", "\u25c5", "\u25c5"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_lozenge_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a lozenge, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Lozenge separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a lozenge-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ca", "\u25ca", "\u25ca"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_left_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white left-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White left-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white left-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c3", "\u25c3", "\u25c3"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_left_pointing_pointer_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black left-pointing pointer, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black left-pointing pointer separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black left-pointing pointer-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c4", "\u25c4", "\u25c4"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_down_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white down-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White down-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white down-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25bf", "\u25bf", "\u25bf"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_left_pointing_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white left-pointing triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White left-pointing triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white left-pointing triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c1", "\u25c1", "\u25c1"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_right_pointing_pointer_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white right-pointing pointer, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White right-pointing pointer separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white right-pointing pointer-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25bb", "\u25bb", "\u25bb"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_down_pointing_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black down-pointing small triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black down-pointing small triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black down-pointing small triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25be", "\u25be", "\u25be"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_vertical_rectangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white vertical rectangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White vertical rectangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white vertical rectangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25af", "\u25af", "\u25af"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_parallelogram_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black parallelogram, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black parallelogram separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black parallelogram-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b0", "\u25b0", "\u25b0"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_square_with_orthogonal_crosshatch_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with orthogonal crosshatch fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with orthogonal crosshatch fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with orthogonal crosshatch fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a6", "\u25a6", "\u25a6"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_square_with_upper_left_to_lower_right_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with upper left to lower right fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with upper left to lower right fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with upper left to lower right fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a7", "\u25a7", "\u25a7"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_square_with_horizontal_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with horizontal fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with horizontal fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with horizontal fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a4", "\u25a4", "\u25a4"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_square_with_vertical_fill_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a square with vertical fill, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Square with vertical fill separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a square with vertical fill-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a5", "\u25a5", "\u25a5"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_left_pointing_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black left-pointing triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black left-pointing triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black left-pointing triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c0", "\u25c0", "\u25c0"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_white_diamond_containing_black_small_diamond_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white diamond containing black small diamond, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White diamond containing black small diamond separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white diamond containing black small diamond-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c8", "\u25c8", "\u25c8"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_black_left_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black left-small-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black left-small-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black left-small-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c2", "\u25c2", "\u25c2"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_black_right_pointing_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black right-pointing-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black right-pointing-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black right-pointing-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b6", "\u25b6", "\u25b6"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_black_down_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black down-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black down-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black down-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25bc", "\u25bc", "\u25bc"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_black_right_small_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black right-small-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black right-small-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black right-small-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b8", "\u25b8", "\u25b8"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_white_up_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white up-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White up-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white up-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b3", "\u25b3", "\u25b3"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_white_down_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white down-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White down-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white down-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25bd", "\u25bd", "\u25bd"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_white_diamond_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white diamond, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White diamond separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white diamond-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c7", "\u25c7", "\u25c7"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_up_triangle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black up-triangle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black up-triangle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black up-triangle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25b2", "\u25b2", "\u25b2"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_fisheye_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a fisheye, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Fisheye separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a fisheye-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c9", "\u25c9", "\u25c9"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_star_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white star, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White star separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white star-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2606", "\u2606", "\u2606"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_bullseye_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a bullseye, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Bullseye separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a bullseye-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ce", "\u25ce", "\u25ce"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_circle_with_left_half_black_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a circle with left half black, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Circle with left half black separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a circle with left half black-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25d0", "\u25d0", "\u25d0"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25cf", "\u25cf", "\u25cf"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_circle_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white circle, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White circle separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white circle-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25cb", "\u25cb", "\u25cb"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_star_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a star, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Star separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a star-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2605", "\u2605", "\u2605"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_square_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black square, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black square separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black square-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25a0", "\u25a0", "\u25a0"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_diamond_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black diamond, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black diamond separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black diamond-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25c6", "\u25c6", "\u25c6"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_bullet_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white bullet, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White bullet separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white bullet-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25e6", "\u25e6", "\u25e6"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_black_small_square_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a black small square, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Black small square separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a black small square-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25aa", "\u25aa", "\u25aa"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_white_small_square_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a white small square, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A White small square separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a white small square-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u25ab", "\u25ab", "\u25ab"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_hyphenation_point_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a hyphenation point, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Hyphenation point separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a hyphenation point-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2027", "\u2027", "\u2027"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_hyphen_bullet_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a hyphen bullet, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A Hyphen bullet separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a hyphen bullet-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2043", "\u2043", "\u2043"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_prime_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a prime, or
        # its count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A prime separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a prime-bracketed group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u2032", "\u2032", "\u2032"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))


    def test_low_quote_gobuster_clause_keeps_findings(self):
        # A gobuster clause stating its
        # items separated by a low quote,
        # single or double, or its
        # count after one beside the
        # status key, matched no clause
        # and the row dropped whole,
        # routed away from gobuster in
        # the auto spelling too, while
        # the same items separated by a
        # straight quote and the same
        # count after a straight quote
        # beside the key were kept at
        # medium. A low quote separates
        # the items, and the status key
        # or a key variant of it from
        # its count or reason phrase,
        # the same way, in the named and
        # auto spellings alike, while
        # one inside an address value
        # states part of that value as
        # written and one opening or
        # closing a low-quoted group,
        # phrase or count still opens
        # or closes it.
        for sep, opener, closer in (
            ("\u201a", "\u201a", "\u2018"),
            ("\u201e", "\u201e", "\u201c"),
        ):
            for line in (
                f"/admin (status: 200 {sep} size: 12)",
                f"/admin (size: 12 {sep} status: 200)",
                f"/admin (status: 200{sep}size: 12)",
                f"/admin (OK {sep} status: 200)",
                f"/admin (status: 200 {sep} 'OK')",
                f'/admin (status: 200 {sep} "OK")',
                f"/admin (status: 200 {sep} size: 12 {sep} type: html)",
                f"/admin (status: 200, size: 12 {sep} type: html)",
                f"/admin [status: 200 {sep} size: 12]",
                f"/admin (status: 200 OK {sep} size: 12)",
                f"/admin (status: OK {sep} size: 12)",
                f"/admin (size: 12 {sep} OK {sep} status: 200)",
                f"/admin (status: 200, 'OK' {sep} size: 12)",
                f"/admin size: 12 {sep} (status: 200)",
                f"/admin OK {sep} (status: 200)",
                f"/admin size: 12 {sep} type: html (status: 200)",
                f"/admin (size: 12) {sep} (status: 200)",
                f"/admin ([size: 12] {sep} status: 200)",
                f"/admin (status: 200 {sep} [size: 12])",
                f"/admin (status: 200, [size: 12 {sep} type: html])",
                f"/admin (status: size: 12 {sep} 200)",
                f"/admin (size: 12{sep}type: html {sep} status: 200)",
                f"/admin (status: 200 {sep} size: 12{sep}type: html)",
                f"/admin (status{sep}200)",
                f"/admin (status {sep} 200)",
                f"/admin (status{sep} 200)",
                f"/admin (status {sep}200)",
                f"/admin (status-code{sep}200)",
                f"/admin (status_code{sep}200)",
                f"/admin (size: 12, status{sep}200)",
                f"/admin (OK {sep} status{sep}200)",
                f"/admin size: 12 {sep} (status{sep}200)",
                f"/admin (status {sep} 200, size: 12)",
                f"/admin (status {sep} OK)",
                f"/admin ('status' {sep} 200)",
                f"/admin ([status] {sep} 200)",
                f"/admin [status{sep}200]",
                f"/admin (status{sep}size: 12, 200)",
                f"/admin (status: 200, {opener}size: 12 {sep} type: html{closer})",
                f"/admin (status: 200, size: 12, {opener}type: html{closer})",
                f"/admin (size: 12, {opener}type: html{closer} status: 200)",
                f"/admin {opener}status: 200 {sep} size: 12{closer}",
                f"/admin {opener}status: 200{closer}",
                f"/admin (status: {opener}200{closer})",
                f"/admin (status: 200, {opener}OK{closer})",
            ):
                for tool in ("gobuster", "auto"):
                    findings = import_output(line, tool) if tool != "auto" else import_output(line)
                    self.assertEqual(
                        [(f.title, f.severity, f.evidence, f.sources) for f in findings],
                        [("Discovered path returned HTTP 200", "medium", "/admin status=200", ["gobuster"])],
                        (tool, line),
                    )
            kept = import_output(f"/admin (status: 403 {sep} size: 12)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status{sep}403)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status {sep} Forbidden)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 403", "info"))
            kept = import_output(f"/admin (status: 302 {sep} location: /x?a=1{sep}b=2)", "gobuster")
            self.assertEqual((kept[0].title, kept[0].severity), ("Discovered path returned HTTP 302", "info"))
            # A doubled, leading or trailing
            # separator, a doubled one after
            # the key, an unknown, repeated
            # or non-numeric item beside one,
            # a phrase belonging to another
            # count, an unquoted phrase after
            # one beside its count, address
            # punctuation in a word value, no
            # count or an unknown word after
            # the key, an unknown key or a
            # count of the wrong length states
            # no clause, and garbage,
            # commented-out and log-buried
            # spellings still invent nothing.
            for text in (
                "",
                "garbage",
                f"# /admin (status: 200 {sep} size: 12)",
                f"log line /admin (status: 200 {sep} size: 12)",
                f"# /admin (status{sep}200)",
                f"log line /admin (status{sep}200)",
                f"/admin (status: 200 {sep}{sep} size: 12)",
                f"/admin (status: 200 {sep})",
                f"/admin ({sep} status: 200)",
                f"/admin (status: 200 {sep} foo: 1)",
                f"/admin (status: 200 {sep} size: 12 {sep} size: 13)",
                f"/admin (size: 12 {sep}{sep} status: 200)",
                f"/admin (OK {sep}{sep} status: 200)",
                f"/admin size: 12 {sep}{sep} (status: 200)",
                f"/admin size: 12 {sep} ",
                f"/admin {sep} (status: 200)",
                f"/admin (status: 200 {sep} OK)",
                f"/admin (status: 200{sep}OK)",
                f"/admin (status: 200 {sep} 'Forbidden')",
                f"/admin (status: 200 OK {sep}{sep} size: 12)",
                f"/admin (Forbidden {sep} status: 200)",
                f"/admin (status: 200 {sep} size: unknown)",
                f"/admin (status: 20 {sep} size: 12)",
                f"/admin (status: 200, type: html{sep}css)",
                f"/admin (status{sep}{sep}200)",
                f"/admin (status {sep} {sep} 200)",
                f"/admin (status {sep})",
                f"/admin ({sep}200)",
                f"/admin (foo{sep}200)",
                f"/admin (status{sep}20)",
                f"/admin (status{sep}2000)",
                f"/admin (status {sep} foo)",
                f"/admin (size: 12, status{sep}{sep}200)",
                f"/admin (status{sep}200, size: unknown)",
                f"/admin (status: 200, {opener}size: 12 {sep} foo: 1{closer})",
            ):
                self.assertEqual(import_output(text, "gobuster"), [], repr(text))

    def test_importers_tolerate_oversized_json_numbers(self):
        # A JSON number too long to convert raises a
        # plain ValueError from the parser: supplied
        # output carrying one must parse as no
        # findings, not crash the import.
        huge = "9" * 5000
        self.assertEqual(import_output('{"template-id": "x", "n": ' + huge + "}", "nuclei"), [])
        self.assertEqual(import_output('{"results": [{"status": ' + huge + "}]}", "ffuf"), [])
        self.assertEqual(import_output('{"vulnerabilities": [{"n": ' + huge + "}]}", "nikto"), [])

    def test_auto_detect_nuclei(self):
        text = '{"template-id":"x","info":{"name":"Demo","severity":"low"},"matched-at":"https://lab.example"}'
        self.assertEqual(import_output(text)[0].sources, ["nuclei"])


class CorrelationCacheEngineTests(unittest.TestCase):
    def test_correlation_merges_and_boosts_confidence(self):
        one = Finding(
            "headers", "Missing HSTS header", "medium", "hsts missing", "Add HSTS", confidence=0.6, sources=["headers"]
        )
        two = Finding(
            "import:nuclei",
            "Missing HSTS header",
            "high",
            "hsts missing",
            "Add HSTS header",
            confidence=0.7,
            sources=["nuclei"],
        )
        merged = correlate_findings([one, two])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0].severity, "high")
        self.assertGreater(merged[0].confidence, 0.7)
        self.assertIn("nuclei", merged[0].sources)

    def test_post_init_mutation_cannot_bypass_finding_validation(self):
        # Validation lived only in __post_init__, so mutating a
        # finding afterwards reached correlation unchecked:
        # severity "HIGH" crashed it with a bare KeyError, NaN
        # confidence exported as certainty at priority 10, score
        # 999 stayed off-scale, and bare-string sources exploded
        # into one source per character.
        def fresh():
            return Finding("m", "Missing header", "high", "ev", "fix header")

        folded = fresh()
        folded.severity = " HIGH "
        self.assertEqual(correlate_findings([folded])[0].severity, "high")
        for field, bad in (
            ("severity", "bogus"),
            ("remediation_effort", "bogus"),
            ("confidence", float("nan")),
            ("score", float("inf")),
            ("priority", float("nan")),
        ):
            finding = fresh()
            with self.assertRaises(ValueError, msg=field):
                setattr(finding, field, bad)
        clamped = fresh()
        clamped.score = 999
        clamped.confidence = 5
        clamped.sources = "scanner-a"
        merged = correlate_findings([clamped])[0]
        self.assertEqual((merged.score, merged.confidence), (10.0, 1.0))
        self.assertEqual(merged.sources, ["scanner-a"])
        emptied = fresh()
        emptied.sources = []
        self.assertEqual(emptied.sources, ["m"])

    def test_text_field_mutation_rejects_non_strings(self):
        # The text fields were the unvalidated surface
        # left: module=123/title=None/evidence=["x"]
        # assigned cleanly, exported verbatim, then
        # crashed sorting on .lower() far from the bad
        # write. Non-strings are rejected by name at
        # assignment (construction included), the old
        # value survives, and valid text still mutates.
        finding = Finding("m", "Missing header", "high", "ev", "fix header")
        originals = {name: getattr(finding, name) for name in ("module", "title", "evidence", "remediation")}
        for field, bad in (
            ("module", 123),
            ("title", None),
            ("title", True),
            ("evidence", ["x"]),
            ("remediation", 42),
        ):
            with self.assertRaises(ValueError, msg=field) as caught:
                setattr(finding, field, bad)
            self.assertIn(f"{field} must be a string", str(caught.exception))
            self.assertEqual(getattr(finding, field), originals[field])
        with self.assertRaises(ValueError):
            Finding(123, "t", "high", "e", "r")
        finding.title = "Renamed header"
        finding.evidence = ""
        merged = correlate_findings([finding])[0]
        self.assertEqual((merged.title, merged.evidence), ("Renamed header", ""))

    def test_unauthenticated_findings_keep_their_priority_boost(self):
        # "unauthenticated" contains "authenticated", so a
        # substring check wrongly applies the authenticated
        # penalty to the most exposed findings and erases
        # their boost entirely.
        unauth = Finding(
            "lab", "Unauthenticated remote code execution", "high",
            "unauthenticated remote", "Patch the service", confidence=0.6,
        )
        auth = Finding(
            "lab", "Authenticated remote code execution", "high",
            "authenticated remote", "Patch the service", confidence=0.6,
        )
        ranked = {f.title: f for f in correlate_findings([unauth, auth])}
        self.assertGreater(
            ranked["Unauthenticated remote code execution"].priority,
            ranked["Authenticated remote code execution"].priority,
        )
        self.assertEqual(ranked["Unauthenticated remote code execution"].priority, 4.95)
        self.assertEqual(ranked["Authenticated remote code execution"].priority, 4.55)

    def test_cache_hit_on_repeat_content(self):
        cache = AnalysisCache()
        engine = LocalAnalysisEngine(cache=cache, workers=2)
        first = engine.analyse_texts({"headers": "Server: Demo/1.0"}, preset="quick")
        second = engine.analyse_texts({"headers": "Server: Demo/1.0"}, preset="quick")
        self.assertTrue(first.findings)
        self.assertEqual([f.title for f in first.findings], [f.title for f in second.findings])
        self.assertGreaterEqual(cache.stats()["hits"], 1)

    def test_cache_tolerates_malformed_rows(self):
        # A hand-edited cache file can hold non-numeric scores
        # and bare-string reference lists; one bad row must
        # degrade to defaults instead of crashing the lookup.
        cache = AnalysisCache()
        cache._store["2:headers:deadbeef"] = [
            {"module": "headers", "title": "Odd row", "severity": "low",
             "evidence": "e", "remediation": "r", "score": "high",
             "references": "https://example.com/ref", "confidence": None,
             "sources": ["lab", 7], "priority": "soon"},
        ]
        from gravion_hacker.cache import content_key
        cache._store[content_key("headers", "Server: Demo/1.0")] = cache._store.pop("2:headers:deadbeef")
        findings = cache.get("headers", "Server: Demo/1.0")
        self.assertIsNotNone(findings)
        # The non-numeric score falls back to 0.0, which the
        # Finding then replaces with its severity base score.
        self.assertEqual(findings[0].score, 3.0)
        self.assertEqual(findings[0].priority, 1.8)
        self.assertEqual(findings[0].references, ["https://example.com/ref"])
        self.assertEqual(findings[0].sources, ["lab"])
        self.assertEqual(len(findings), 1)

    def test_cache_unreadable_row_is_miss_not_invented_finding(self):
        # A non-object row (or one with no usable
        # module/title) loaded as an invented "Cached
        # finding" from module "cache", counted as a
        # hit so the real analysis never re-ran. The
        # corrupt entry is evicted as a miss instead,
        # even beside a valid row, so the caller
        # re-analyses and overwrites it.
        from gravion_hacker.cache import content_key
        valid = {"module": "headers", "title": "Real row", "severity": "low",
                 "evidence": "e", "remediation": "r"}
        for bad in ("not-a-dict", 123, None, ["row"], {}, {"module": "headers"},
                    {"title": "No module"}, {"module": " ", "title": "Blank module"},
                    {"module": "headers", "title": "  "},
                    {"module": "headers", "title": None},
                    {"module": ["headers"], "title": "List module"}):
            cache = AnalysisCache()
            cache._store[content_key("headers", "Server: Demo/3.0")] = [valid, bad]
            self.assertIsNone(cache.get("headers", "Server: Demo/3.0"), msg=repr(bad))
            self.assertEqual(
                cache.stats(),
                {"hits": 0, "misses": 1, "entries": 0, "save_failures": 0},
            )
        cache = AnalysisCache()
        cache._store[content_key("headers", "Server: Demo/3.0")] = [valid]
        findings = cache.get("headers", "Server: Demo/3.0")
        self.assertEqual([f.title for f in findings], ["Real row"])
        self.assertEqual(cache.stats()["hits"], 1)

    def test_reason_phrase_patterns_compile_once(self):
        # One pattern per reason phrase and
        # quoting pair outnumbers the standard
        # pattern cache, so building them per
        # clause read recompiled every pattern
        # every time and a plain gobuster row
        # took over a second; the compiled
        # patterns are kept and reused, and a
        # quoted phrase still states its phrase.
        from gravion_hacker import importers

        phrases = importers._REASON_PHRASE_SET
        self.assertEqual(
            importers._stated_reason_phrase("OK, size: 12", phrases), ("ok", 2)
        )
        self.assertEqual(
            importers._stated_reason_phrase("\u300aOK\u300b, size: 12", phrases),
            ("ok", 4),
        )
        kept = len(importers._REASON_PHRASE_RES)
        for rest in ("OK, size: 12", "\u300aOK\u300b, size: 12", "nope, size: 12"):
            importers._stated_reason_phrase(rest, phrases)
        self.assertEqual(len(importers._REASON_PHRASE_RES), kept)
        findings = import_output("/admin (status: 200, size: 12)", "gobuster")
        self.assertEqual(
            [(f.title, f.severity) for f in findings],
            [("Discovered path returned HTTP 200", "medium")],
        )

    def test_cache_text_and_bool_fields_not_coerced(self):
        # str()/float() coercion exported null evidence
        # as "None", a dict remediation as its repr and
        # bool score/confidence as 1.0 at full certainty.
        # Non-string text reads empty and a bool number
        # takes the default, like the model and the CLI
        # loader already treat them.
        from gravion_hacker.cache import content_key
        cache = AnalysisCache()
        cache._store[content_key("headers", "Server: Demo/4.0")] = [
            {"module": "headers", "title": "Coerced row", "severity": "low",
             "evidence": None, "remediation": {"fix": "it"},
             "score": True, "confidence": True, "priority": True},
            {"module": "headers", "title": "Second row", "severity": "low",
             "evidence": 123, "remediation": ["patch"]},
        ]
        findings = cache.get("headers", "Server: Demo/4.0")
        self.assertEqual([(f.evidence, f.remediation) for f in findings],
                         [("", ""), ("", "")])
        # Score falls back through 0.0 to the low base,
        # confidence to 0.6, priority to their product.
        self.assertEqual((findings[0].score, findings[0].confidence,
                          findings[0].priority), (3.0, 0.6, 1.8))

    def test_cache_tolerates_oversized_json_numbers(self):
        # A cache file carrying a number too long to
        # convert raises a plain ValueError from the
        # JSON parser; the cache must start empty
        # instead of crashing on load.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            path.write_text('{"k": ' + "9" * 5000 + "}", encoding="utf-8")
            cache = AnalysisCache(path=path)
            self.assertEqual(cache.stats()["entries"], 0)

    def test_cache_folds_unknown_severities(self):
        # Finding rejects unknown severities, so a cache row
        # with an upper-case or invented severity must fold
        # to a known value instead of crashing the lookup.
        cache = AnalysisCache()
        from gravion_hacker.cache import content_key
        cache._store[content_key("headers", "Server: Demo/2.0")] = [
            {"module": "headers", "title": "Shouty row", "severity": "HIGH",
             "evidence": "e", "remediation": "r", "remediation_effort": "LOW"},
            {"module": "headers", "title": "Invented row", "severity": "severe",
             "evidence": "e", "remediation": "r", "remediation_effort": "banana"},
            {"module": "headers", "title": "Null row", "severity": "low",
             "evidence": "e", "remediation": "r", "remediation_effort": None},
        ]
        findings = cache.get("headers", "Server: Demo/2.0")
        self.assertIsNotNone(findings)
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[1].severity, "info")
        # Effort folds the same way instead of crashing the
        # lookup or exporting an invented value.
        self.assertEqual([f.remediation_effort for f in findings],
                         ["low", "medium", "medium"])

    def test_cache_save_failure_degrades_not_crashes(self):
        # An unwritable cache path (a file where a
        # directory belongs) used to raise out of
        # put() and crash the analysis after its
        # findings were computed. Persistence is an
        # optimisation: the run completes, the
        # in-memory entry still hits, and the failure
        # is counted in stats instead of silent.
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "blocker"
            blocker.write_text("not a directory", encoding="utf-8")
            cache = AnalysisCache(path=blocker / "cache.json")
            cache.put("headers", "Server: Demo/1.0",
                      [Finding("headers", "Real row", "low", "e", "r")])
            self.assertEqual(cache.stats()["save_failures"], 1)
            cached = cache.get("headers", "Server: Demo/1.0")
            self.assertEqual([f.title for f in cached], ["Real row"])
            engine = LocalAnalysisEngine(
                cache=AnalysisCache(path=blocker / "cache.json"), workers=1
            )
            result = engine.analyse_texts(
                {"headers": "Server: Demo/1.0"}, preset="quick"
            )
            self.assertEqual(result.modules_run, ["headers"])
            self.assertEqual(result.cache_stats["save_failures"], 1)

    def test_presets_and_deterministic_order(self):
        self.assertIn("quick", PRESETS)
        engine = LocalAnalysisEngine(workers=4)
        result = engine.analyse_texts(
            {"headers": "Server: Demo/1.0", "secrets": "api_key = 'synthetic-secret-value'"},
            preset="quick",
        )
        self.assertEqual(result.modules_run, ["headers", "secrets"])
        self.assertGreaterEqual(result.elapsed_ms, 0)

    def test_report_export_has_executive_and_bounty_sections(self):
        finding = Finding("headers", "Missing HSTS", "medium", "evidence", "Add HSTS", confidence=0.8)
        data = json.loads(report_json([finding], scope_name="lab", performance={"preset": "quick", "elapsed_ms": 1.2}))
        self.assertIn("executive_summary", data)
        self.assertTrue(data["bug_bounty_draft_sections"])
        md = report_markdown([finding], scope_name="lab")
        self.assertIn("Executive summary", md)
        self.assertIn("Copy-ready bug bounty draft sections", md)

    def test_cli_import_requires_authorization_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nuclei.jsonl"
            path.write_text(
                '{"template-id":"x","info":{"name":"Demo","severity":"low"},"matched-at":"https://lab.example"}'
            )
            self.assertEqual(main(["import", "--tool", "nuclei", "--file", str(path)]), 2)
            self.assertEqual(main(["import", "--tool", "nuclei", "--file", str(path), "--authorized-confirm"]), 0)

    def test_benchmark_synthetic_shape(self):
        data = benchmark_synthetic(repeats=1)
        self.assertIn("first_run_ms", data)
        self.assertIn("cached_run_ms_min", data)
        self.assertGreaterEqual(data["findings"], 1)


if __name__ == "__main__":
    unittest.main()
