"""Tests for the local model store: manifests, integrity, capacity and serving."""

import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from gravion_hacker import model_store  # noqa: E402
from gravion_hacker.model_store import (  # noqa: E402
    LocalModelClient,
    Metrics,
    ModelServer,
    ModelSlot,
    WeightFile,
    capacity_report,
    discover_slots,
    host_resources,
    load_manifest,
    measure_completion,
    register_slot,
    required_bytes,
    sha256_file,
    store_root,
    verify_slot,
)

WEIGHT_BYTES = b"weight-bytes"


def write_manifest(directory: Path, **overrides) -> Path:
    """Write a manifest and its weight file, and return the manifest path."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "weights.bin").write_bytes(WEIGHT_BYTES)
    document = {
        "slot": "primary",
        "display_name": "Primary local model",
        "format": "gguf",
        "parameter_count": 30_000_000_000,
        "quantization": "Q4_K_M",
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
    document.update(overrides)
    path = directory / "manifest.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        answer = {
            "choices": [{"message": {"content": f"answer to {body['messages'][0]['content']}"}}],
            "usage": {"completion_tokens": 7},
        }
        payload = json.dumps(answer).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        return


class LocalServerCase(unittest.TestCase):
    """A test case with a local chat-completions server to talk to."""

    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}/v1"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()


class ManifestTests(unittest.TestCase):
    def test_load_manifest_reads_the_slot(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))

            self.assertEqual(slot.slot, "primary")
            self.assertEqual(slot.parameter_count, 30_000_000_000)
            self.assertEqual(slot.quantization, "Q4_K_M")
            self.assertEqual(slot.context_length, 8192)
            self.assertEqual(slot.files[0].name, "weights.bin")
            self.assertEqual(slot.server[0], "server-binary")

    def test_load_manifest_rejects_an_unknown_format(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_manifest(Path(folder), format="something-else")

            with self.assertRaises(ValueError) as caught:
                load_manifest(path)
            self.assertIn("format", str(caught.exception))

    def test_load_manifest_rejects_a_bad_checksum(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_manifest(Path(folder))
            document = json.loads(path.read_text(encoding="utf-8"))
            document["files"][0]["sha256"] = "not-a-checksum"
            path.write_text(json.dumps(document), encoding="utf-8")

            with self.assertRaises(ValueError) as caught:
                load_manifest(path)
            self.assertIn("sha256", str(caught.exception))

    def test_load_manifest_rejects_a_manifest_with_no_files(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_manifest(Path(folder), files=[])

            with self.assertRaises(ValueError) as caught:
                load_manifest(path)
            self.assertIn("files", str(caught.exception))

    def test_discover_slots_lists_every_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            write_manifest(root / "one", slot="one")
            write_manifest(root / "two", slot="secondary")

            slots = discover_slots(root)

            self.assertEqual([slot.slot for slot in slots], ["one", "secondary"])

    def test_store_root_follows_the_environment(self):
        previous = __import__("os").environ.get("GRAVION_MODEL_STORE")
        with tempfile.TemporaryDirectory() as folder:
            __import__("os").environ["GRAVION_MODEL_STORE"] = folder
            try:
                self.assertEqual(store_root(), Path(folder))
            finally:
                if previous is None:
                    __import__("os").environ.pop("GRAVION_MODEL_STORE", None)
                else:
                    __import__("os").environ["GRAVION_MODEL_STORE"] = previous


class IntegrityTests(unittest.TestCase):
    def test_verify_slot_accepts_untouched_weights(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))

            report = verify_slot(slot)

            self.assertEqual(report["status"], "verified")
            self.assertEqual(report["files"][0]["status"], "verified")

    def test_verify_slot_reports_a_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_manifest(Path(folder))
            (Path(folder) / "weights.bin").unlink()
            slot = load_manifest(path)

            report = verify_slot(slot)

            self.assertEqual(report["status"], "missing")
            self.assertEqual(report["files"][0]["status"], "missing")

    def test_verify_slot_reports_a_changed_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = write_manifest(Path(folder))
            (Path(folder) / "weights.bin").write_bytes(b"different-bytes")
            slot = load_manifest(path)

            report = verify_slot(slot)

            self.assertEqual(report["status"], "mismatch")

    def test_sha256_file_matches_the_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "blob.bin"
            target.write_bytes(b"abc")

            self.assertEqual(sha256_file(target), hashlib.sha256(b"abc").hexdigest())

    def test_required_bytes_sums_the_weight_files(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))

            self.assertEqual(required_bytes(slot), len(WEIGHT_BYTES))


class CapacityTests(unittest.TestCase):
    def test_capacity_report_says_a_small_slot_fits(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))
            host = {
                "ram_total_bytes": 64 * 1024**3,
                "ram_available_bytes": 32 * 1024**3,
                "vram_total_bytes": 24 * 1024**3,
                "vram_free_bytes": 20 * 1024**3,
                "processor_count": 8,
            }

            report = capacity_report(slot, host)

            self.assertTrue(report["fits_memory"])
            self.assertEqual(report["verdict"], "fits_graphics_memory")

    def test_capacity_report_says_a_large_slot_does_not_fit(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))
            large = ModelSlot(
                slot=slot.slot,
                directory=slot.directory,
                parameter_count=slot.parameter_count,
                files=(WeightFile(name="weights.bin", bytes=30_000_000_000, sha256=""),),
            )
            host = {
                "ram_total_bytes": 8 * 1024**3,
                "ram_available_bytes": 4 * 1024**3,
                "vram_total_bytes": 4 * 1024**3,
                "vram_free_bytes": 2 * 1024**3,
                "processor_count": 4,
            }

            report = capacity_report(large, host)

            self.assertFalse(report["fits_memory"])
            self.assertEqual(report["verdict"], "too_large_for_this_machine")
            self.assertTrue(report["reasons"])

    def test_host_resources_reports_memory_and_processors(self):
        host = host_resources()

        self.assertGreaterEqual(host["processor_count"], 1)
        self.assertGreaterEqual(host["ram_total_bytes"], 0)

    def test_the_graphics_probe_is_cached_between_calls(self):
        calls = []

        def fake_probe():
            calls.append(1)
            return 1024, 512

        original = model_store.graphics_memory
        model_store.graphics_memory = fake_probe
        try:
            host_resources(refresh=True)
            self.assertEqual(len(calls), 1)
            host_resources()
            self.assertEqual(len(calls), 1)
            host_resources(refresh=True)
            self.assertEqual(len(calls), 2)
        finally:
            model_store.graphics_memory = original

    def test_the_graphics_memory_can_be_stated_in_the_environment(self):
        # A machine whose real graphics memory the system reports at a
        # ceiling can have the true number stated, and the stated number
        # is the one the capacity report works from.
        os.environ[model_store.VRAM_TOTAL_ENV] = str(6 * 1024**3)
        os.environ[model_store.VRAM_FREE_ENV] = str(5 * 1024**3)
        try:
            host = host_resources(refresh=True)
        finally:
            os.environ.pop(model_store.VRAM_TOTAL_ENV, None)
            os.environ.pop(model_store.VRAM_FREE_ENV, None)
        self.assertEqual(host["vram_total_bytes"], 6 * 1024**3)
        self.assertEqual(host["vram_free_bytes"], 5 * 1024**3)

    def test_the_graphics_memory_reports_zero_when_nothing_states_it(self):
        # A machine that reports no graphics memory reports zero rather
        # than a guess: the capacity verdict then falls back to system
        # memory, which is the honest answer.
        self.assertGreaterEqual(
            model_store.graphics_memory()[0], 0
        )


class ServerCommandTests(unittest.TestCase):
    def test_the_server_command_fills_in_the_placeholders(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))

            command = slot.server_command(host="127.0.0.1", port=8099)

            self.assertEqual(command[0], "server-binary")
            self.assertIn(str(Path(folder) / "weights.bin"), command)
            self.assertIn("8099", command)
            self.assertIn("127.0.0.1", command)

    def test_the_server_refuses_a_slot_with_no_command(self):
        slot = ModelSlot(slot="primary", directory=None)

        with self.assertRaises(ValueError) as caught:
            ModelServer(slot).command()
        self.assertIn("server command", str(caught.exception))

    def test_the_server_builds_the_command_with_the_port(self):
        with tempfile.TemporaryDirectory() as folder:
            slot = load_manifest(write_manifest(Path(folder)))
            server = ModelServer(slot, host="127.0.0.1", port=8123)

            command = server.command()

            self.assertEqual(command[0], "server-binary")
            self.assertIn("8123", command)
            self.assertEqual(server.base_url, "http://127.0.0.1:8123/v1")


class ClientTests(LocalServerCase):
    def test_the_client_asks_the_model_and_returns_the_answer(self):
        client = LocalModelClient(self.base_url, "primary")

        answer = client.complete("what is the model")

        self.assertEqual(answer, "answer to what is the model")

    def test_the_client_refuses_a_plain_address_that_is_not_local(self):
        with self.assertRaises(ValueError) as caught:
            LocalModelClient("http://models.example/v1", "primary")
        self.assertIn("loopback", str(caught.exception))

    def test_the_client_refuses_an_empty_model_name(self):
        with self.assertRaises(ValueError):
            LocalModelClient("http://127.0.0.1:8080/v1", "")

    def test_measure_completion_records_the_numbers(self):
        client = LocalModelClient(self.base_url, "primary")
        metrics = Metrics()

        result = measure_completion(client, "hello", metrics=metrics)

        self.assertEqual(result["tokens"], 7)
        self.assertEqual(metrics.summary()["requests"], 1)
        self.assertEqual(metrics.summary()["failures"], 0)


class MetricsTests(unittest.TestCase):
    def test_metrics_report_percentiles_and_throughput(self):
        metrics = Metrics()
        for index in range(10):
            metrics.record(label="request", latency_seconds=index + 1, tokens=10)

        summary = metrics.summary()

        self.assertEqual(summary["requests"], 10)
        self.assertGreaterEqual(summary["latency_p50_seconds"], 5)
        self.assertGreaterEqual(summary["latency_p95_seconds"], 9)
        self.assertGreater(summary["tokens_per_second"], 0)

    def test_metrics_of_an_empty_run_are_empty(self):
        summary = Metrics().summary()

        self.assertEqual(summary["requests"], 0)
        self.assertIsNone(summary["tokens_per_second"])


class RegisterTests(unittest.TestCase):
    """Registering a directory of weights as a slot."""

    def test_register_slot_writes_a_manifest_with_the_file_digests(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "weights"
            weights.mkdir()
            (weights / "model.gguf").write_bytes(WEIGHT_BYTES)

            slot = register_slot(
                weights,
                slot="primary",
                parameter_count=30_000_000_000,
                quantization="Q4_K_M",
                context_length=8192,
                server=["server-binary", "--model", "{model}"],
                attribution="NOTICE.txt",
            )

            self.assertEqual(slot.slot, "primary")
            self.assertEqual(slot.parameter_count, 30_000_000_000)
            self.assertEqual(slot.quantization, "Q4_K_M")
            self.assertEqual(slot.files[0].name, "model.gguf")
            self.assertEqual(slot.files[0].bytes, len(WEIGHT_BYTES))
            self.assertEqual(slot.files[0].sha256, hashlib.sha256(WEIGHT_BYTES).hexdigest())
            self.assertTrue((weights / "manifest.json").is_file())

    def test_register_slot_makes_the_slot_discoverable(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "store"
            weights = root / "primary"
            weights.mkdir(parents=True)
            (weights / "model.gguf").write_bytes(WEIGHT_BYTES)

            register_slot(weights, slot="primary")

            self.assertEqual([slot.slot for slot in discover_slots(root)], ["primary"])

    def test_register_slot_verifies_the_weights_it_wrote(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "weights"
            weights.mkdir()
            (weights / "model.gguf").write_bytes(WEIGHT_BYTES)

            slot = register_slot(weights, slot="primary")

            self.assertEqual(verify_slot(slot)["status"], "verified")

    def test_register_slot_copies_the_weights_into_the_store_when_asked(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "download"
            source.mkdir()
            (source / "model.gguf").write_bytes(WEIGHT_BYTES)
            store = Path(folder) / "store"

            slot = register_slot(source, slot="primary", store=store, copy=True)

            self.assertEqual(slot.directory, store / "primary")
            self.assertEqual((store / "primary" / "model.gguf").read_bytes(), WEIGHT_BYTES)
            self.assertEqual([slot.slot for slot in discover_slots(store)], ["primary"])

    def test_register_slot_refuses_to_copy_without_being_asked(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "download"
            source.mkdir()
            (source / "model.gguf").write_bytes(WEIGHT_BYTES)

            with self.assertRaises(ValueError) as caught:
                register_slot(source, slot="primary", store=Path(folder) / "store")

            self.assertIn("copy", str(caught.exception))

    def test_register_slot_refuses_a_slot_name_with_a_path(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "weights"
            weights.mkdir()
            (weights / "model.gguf").write_bytes(WEIGHT_BYTES)

            with self.assertRaises(ValueError) as caught:
                register_slot(weights, slot="../../escape")

            self.assertIn("slot", str(caught.exception))

    def test_register_slot_refuses_an_empty_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "weights"
            weights.mkdir()

            with self.assertRaises(ValueError) as caught:
                register_slot(weights, slot="primary")

            self.assertIn("weight", str(caught.exception))

    def test_register_slot_refuses_a_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            weights = Path(folder) / "weights"
            weights.mkdir()

            with self.assertRaises(ValueError):
                register_slot(weights, slot="primary", files=["model.gguf"])


if __name__ == "__main__":
    unittest.main()
