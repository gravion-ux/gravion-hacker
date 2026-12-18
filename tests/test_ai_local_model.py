"""Tests for local-model assistance: prompts, serving, status and the CLI.

Every test is offline: the model store is a temporary directory and the server
and client are stubbed, so no subprocess is started and no port is bound.
"""

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gravion_hacker import ai_assistant
from gravion_hacker.ai_assistant import (
    AI_SAFETY_NOTE,
    build_local_prompt,
    explain_findings_with_local_model,
    local_model_status,
)
from gravion_hacker.cli import main
from gravion_hacker.findings import Finding
from gravion_hacker.report import ETHICAL_NOTE

WEIGHT_BYTES = b"weight-bytes"
CAPACITY_VERDICTS = {
    "fits_memory",
    "fits_graphics_memory",
    "fits_memory_now",
    "too_large_for_this_machine",
    "missing",
}


def write_slot(root: Path, name: str = "primary") -> Path:
    """Write one slot directory with its manifest and weight file."""
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "weights.bin").write_bytes(WEIGHT_BYTES)
    document = {
        "slot": name,
        "display_name": "Primary local model",
        "format": "gguf",
        "parameter_count": 30_000_000_000,
        "quantization": "4-bit",
        "context_length": 8192,
        "files": [
            {
                "name": "weights.bin",
                "bytes": len(WEIGHT_BYTES),
                "sha256": hashlib.sha256(WEIGHT_BYTES).hexdigest(),
            }
        ],
        "server": ["server-binary", "--model", "{model}", "--port", "{port}", "--host", "{host}"],
        "attribution": "NOTICE.txt",
    }
    (directory / "manifest.json").write_text(json.dumps(document), encoding="utf-8")
    return directory


def write_report(folder: Path) -> Path:
    """Write a small JSON report the CLI can read."""
    path = folder / "report.json"
    path.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "module": "headers",
                        "title": "Missing HSTS",
                        "severity": "medium",
                        "evidence": "hsts missing",
                        "remediation": "Add HSTS",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


class _FakeClient:
    """A chat-completions client that answers without touching the network."""

    def __init__(self, answer: str = "", *, error: Exception | None = None) -> None:
        self.answer = answer
        self.error = error
        self.calls: list[list[dict[str, str]]] = []

    def chat(self, messages, **_options):
        self.calls.append(list(messages))
        if self.error is not None:
            raise self.error
        return {"content": self.answer, "usage": {"completion_tokens": 12}, "raw": {}}


class _FakeServer:
    """A server that is started and stopped without a subprocess."""

    def __init__(self, client: _FakeClient) -> None:
        self._client = client
        self.started = False
        self.stopped = False

    def client(self, *, model=None, timeout=120.0):
        return self._client

    @contextmanager
    def running(self):
        self.started = True
        try:
            yield self
        finally:
            self.stopped = True


def _serve(fake_server: _FakeServer):
    """Patch the module so the assistant talks to the fake server."""
    return mock.patch.object(ai_assistant, "ModelServer", lambda _slot: fake_server)


class LocalPromptTests(unittest.TestCase):
    def test_the_prompt_carries_the_evidence_and_the_safety_note(self):
        finding = Finding("headers", "Missing HSTS", "medium", "hsts missing", "Add HSTS")

        prompt = build_local_prompt([finding], scope_name="lab", question="What is next?")

        self.assertIn("hsts missing", prompt["user"])
        self.assertIn("Missing HSTS", prompt["user"])
        self.assertIn("lab", prompt["user"])
        self.assertIn("What is next?", prompt["user"])
        self.assertIn(AI_SAFETY_NOTE, prompt["system"])
        self.assertIn(AI_SAFETY_NOTE, prompt["safety"])
        self.assertIn(ETHICAL_NOTE, prompt["system"])
        self.assertNotIn("api_key", json.dumps(prompt).lower())

    def test_the_prompt_of_an_empty_run_still_carries_the_safety_note(self):
        prompt = build_local_prompt([])

        self.assertIn(AI_SAFETY_NOTE, prompt["system"])
        self.assertIn("No findings supplied.", prompt["user"])


class LocalModelCallTests(unittest.TestCase):
    def test_a_missing_slot_is_reported_and_no_server_starts(self):
        with tempfile.TemporaryDirectory() as folder:
            started: list[object] = []
            with mock.patch.object(ai_assistant, "ModelServer", lambda slot: started.append(slot)):
                with self.assertRaises(ValueError) as caught:
                    explain_findings_with_local_model(
                        [Finding("headers", "Missing HSTS", "medium", "hsts missing", "Add HSTS")],
                        slot="absent",
                        store=folder,
                    )

        self.assertIn("absent", str(caught.exception))
        self.assertEqual(started, [])

    def test_the_answer_and_its_measurement_are_returned(self):
        finding = Finding("headers", "Missing HSTS", "medium", "hsts missing", "Add HSTS")
        client = _FakeClient("The header lacks HSTS. Add it, then re-run the same local check.")
        server = _FakeServer(client)
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            with _serve(server):
                result = explain_findings_with_local_model([finding], slot="primary", store=folder)

        self.assertEqual(result["slot"], "primary")
        self.assertEqual(result["content"], client.answer)
        self.assertGreaterEqual(result["latency_seconds"], 0)
        self.assertEqual(result["tokens"], 12)
        self.assertTrue(server.started)
        self.assertTrue(server.stopped)
        sent = client.calls[0][0]["content"]
        self.assertIn(AI_SAFETY_NOTE, sent)
        self.assertIn("hsts missing", sent)

    def test_an_unreachable_model_is_reported(self):
        client = _FakeClient(error=RuntimeError("the local model is not reachable: URLError"))
        server = _FakeServer(client)
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            with _serve(server):
                with self.assertRaises(RuntimeError) as caught:
                    explain_findings_with_local_model(
                        [Finding("headers", "Missing HSTS", "medium", "hsts missing", "Add HSTS")],
                        slot="primary",
                        store=folder,
                    )

        self.assertIn("reachable", str(caught.exception))

    def test_an_empty_answer_is_reported(self):
        client = _FakeClient("")
        server = _FakeServer(client)
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            with _serve(server):
                with self.assertRaises(RuntimeError) as caught:
                    explain_findings_with_local_model(
                        [Finding("headers", "Missing HSTS", "medium", "hsts missing", "Add HSTS")],
                        slot="primary",
                        store=folder,
                    )

        self.assertIn("no text", str(caught.exception))


class LocalModelStatusTests(unittest.TestCase):
    def test_the_status_report_describes_every_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))

            status = local_model_status(store=folder)

        entry = status["slots"][0]
        self.assertEqual(status["count"], 1)
        self.assertEqual(entry["slot"], "primary")
        self.assertEqual(entry["parameter_count"], 30_000_000_000)
        self.assertEqual(entry["quantization"], "4-bit")
        self.assertEqual(entry["context_length"], 8192)
        self.assertEqual(entry["verification"], "verified")
        self.assertIn(entry["capacity_verdict"], CAPACITY_VERDICTS)
        json.dumps(status)

    def test_the_status_report_can_be_narrowed_to_one_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder), "primary")
            write_slot(Path(folder), "secondary")

            status = local_model_status(store=folder, slot="secondary")

        self.assertEqual([entry["slot"] for entry in status["slots"]], ["secondary"])

    def test_the_status_report_rejects_an_unknown_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError) as caught:
                local_model_status(store=folder, slot="absent")

        self.assertIn("absent", str(caught.exception))


class LocalModelCliTests(unittest.TestCase):
    def test_ai_local_prints_the_answer(self):
        client = _FakeClient("The header lacks HSTS. Add it, then re-run the same local check.")
        server = _FakeServer(client)
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            report = write_report(Path(folder))
            out, err = io.StringIO(), io.StringIO()
            with _serve(server), redirect_stdout(out), redirect_stderr(err):
                code = main(
                    ["ai", "local", "--file", str(report), "--slot", "primary", "--store", folder]
                )

        self.assertEqual(code, 0)
        self.assertIn("lacks HSTS", out.getvalue())
        self.assertEqual(err.getvalue(), "")

    def test_ai_local_reports_a_missing_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            report = write_report(Path(folder))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(
                    ["ai", "local", "--file", str(report), "--slot", "absent", "--store", folder]
                )

        self.assertEqual(code, 2)
        self.assertIn("absent", err.getvalue())

    def test_ai_models_prints_the_status_report(self):
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["ai", "models", "--store", folder])

        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["slots"][0]["slot"], "primary")
        self.assertEqual(payload["slots"][0]["parameter_count"], 30_000_000_000)
        self.assertEqual(payload["slots"][0]["verification"], "verified")
        self.assertIn(payload["slots"][0]["capacity_verdict"], CAPACITY_VERDICTS)

    def test_ai_models_accepts_each_action(self):
        for action in ("list", "verify", "capacity"):
            with self.subTest(action=action):
                with tempfile.TemporaryDirectory() as folder:
                    write_slot(Path(folder))
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        code = main(["ai", "models", "--action", action, "--store", folder])

                self.assertEqual(code, 0)
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["slots"][0]["slot"], "primary")

    def test_ai_models_reports_a_missing_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            write_slot(Path(folder))
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(["ai", "models", "--slot", "absent", "--store", folder])

        self.assertEqual(code, 2)
        self.assertIn("absent", err.getvalue())


if __name__ == "__main__":
    unittest.main()
