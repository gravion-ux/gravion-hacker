"""A local model store: slots, manifests, integrity, capacity and serving.

The store lives outside the repository, one directory per slot. Each slot
holds a manifest describing its weight files, how much capacity the model
needs, and the command that serves it. Nothing in this module names a
provider, a model or a runtime: the manifest is the only place that knows
which weights are installed, and it is never committed.

The store is the answer to a simple question: *which local model is
installed, is it intact, can this machine host it, and how fast does it
answer?* Every answer is a measurement, not a claim.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STORE_ENV = "GRAVION_MODEL_STORE"
DEFAULT_STORE_NAME = "models"
MANIFEST_NAME = "manifest.json"
CHUNK_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
SUPPORTED_FORMATS = ("gguf", "safetensors")
SLOT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
IGNORED_STORE_FILES = frozenset({MANIFEST_NAME, "server.log"})
VRAM_CACHE_SECONDS = 30.0
VRAM_TOTAL_ENV = "GRAVION_VRAM_TOTAL_BYTES"
VRAM_FREE_ENV = "GRAVION_VRAM_FREE_BYTES"
_VRAM_CACHE: dict[str, Any] = {}

__all__ = [
    "DEFAULT_STORE_NAME",
    "MANIFEST_NAME",
    "SLOT_NAME_PATTERN",
    "STORE_ENV",
    "VRAM_FREE_ENV",
    "VRAM_TOTAL_ENV",
    "ModelServer",
    "ModelSlot",
    "WeightFile",
    "capacity_report",
    "discover_slots",
    "graphics_memory",
    "host_resources",
    "load_manifest",
    "register_slot",
    "required_bytes",
    "sha256_file",
    "store_root",
    "verify_slot",
]


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class WeightFile:
    """One weight file of a slot."""

    name: str
    bytes: int = 0
    sha256: str = ""

    @property
    def path(self) -> Path:
        return Path(self.name)


@dataclass(frozen=True)
class ModelSlot:
    """One installed local model."""

    slot: str
    directory: Path
    display_name: str = ""
    format: str = "gguf"
    parameter_count: int = 0
    quantization: str = ""
    context_length: int = 0
    files: tuple[WeightFile, ...] = ()
    server: tuple[str, ...] = ()
    attribution: str = ""
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def name(self) -> str:
        return self.display_name or self.slot

    def file_paths(self) -> list[Path]:
        """The absolute path of every weight file of this slot."""
        return [self.directory / item.name for item in self.files]

    def primary_path(self) -> Path | None:
        """The path of the main weight file, used as the server's model."""
        if not self.files:
            return None
        return self.directory / self.files[0].name

    def server_command(self, *, host: str, port: int) -> list[str]:
        """The command that serves this slot, with the placeholders filled in."""
        if not self.server:
            return []
        model = self.primary_path()
        replacements = {
            "{model}": str(model) if model else "",
            "{weights_dir}": str(self.directory),
            "{host}": host,
            "{port}": str(port),
            "{slot}": self.slot,
        }
        command = []
        for part in self.server:
            text = part
            for key, value in replacements.items():
                text = text.replace(key, value)
            command.append(text)
        return command


def _require_text(document: dict[str, Any], key: str, where: str) -> str:
    value = document.get(key)
    if not isinstance(value, str):
        raise TypeError(f"{where}: {key!r} must be a string")
    if not value.strip():
        raise ValueError(f"{where}: {key!r} must not be empty")
    return value.strip()


def _require_int(document: dict[str, Any], key: str, where: str, minimum: int = 0) -> int:
    value = document.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{where}: {key!r} must be an integer")
    if value < minimum:
        raise ValueError(f"{where}: {key!r} must be at least {minimum}")
    return value


def load_manifest(path: Path | str) -> ModelSlot:
    """Read one manifest file and check it against the manifest contract."""
    manifest_path = Path(path)
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ValueError(f"Cannot read manifest {manifest_path}: {exc}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Manifest must contain valid JSON: {manifest_path}") from exc
    if not isinstance(document, dict):
        raise TypeError(f"Manifest must contain a JSON object: {manifest_path}")

    where = str(manifest_path)
    slot = _require_text(document, "slot", where)
    model_format = _require_text(document, "format", where).lower()
    if model_format not in SUPPORTED_FORMATS:
        raise ValueError(f"{where}: 'format' must be one of {', '.join(SUPPORTED_FORMATS)}")

    raw_files = document.get("files")
    if not isinstance(raw_files, list):
        raise TypeError(f"{where}: 'files' must be a list")
    if not raw_files:
        raise ValueError(f"{where}: 'files' must not be empty")
    files: list[WeightFile] = []
    for entry in raw_files:
        if not isinstance(entry, dict):
            raise TypeError(f"{where}: every file entry must be an object")
        name = _require_text(entry, "name", where)
        size = _require_int(entry, "bytes", where)
        digest = entry.get("sha256", "")
        if not isinstance(digest, str):
            raise TypeError(f"{where}: 'sha256' must be a string")
        digest = digest.strip().lower()
        if digest and (len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest)):
            raise ValueError(f"{where}: 'sha256' must be 64 hexadecimal characters")
        files.append(WeightFile(name=name, bytes=size, sha256=digest))

    raw_server = document.get("server", [])
    if not isinstance(raw_server, list):
        raise TypeError(f"{where}: 'server' must be a list")
    if any(not isinstance(part, str) for part in raw_server):
        raise TypeError(f"{where}: every server entry must be a string")
    attribution = document.get("attribution", "")
    if not isinstance(attribution, str):
        raise TypeError(f"{where}: 'attribution' must be a string")

    return ModelSlot(
        slot=slot,
        directory=manifest_path.parent,
        display_name=str(document.get("display_name", "")).strip(),
        format=model_format,
        parameter_count=_require_int(document, "parameter_count", where),
        quantization=str(document.get("quantization", "")).strip(),
        context_length=_require_int(document, "context_length", where),
        files=tuple(files),
        server=tuple(part for part in raw_server if part.strip()),
        attribution=attribution.strip(),
        raw=document,
    )


def store_root(explicit: Path | str | None = None) -> Path:
    """The root of the model store: an argument, an environment variable or the default."""
    if explicit is not None:
        return Path(explicit).expanduser()
    from_env = os.environ.get(STORE_ENV, "").strip()
    if from_env:
        return Path(from_env).expanduser()
    return Path.home() / ".gravion" / DEFAULT_STORE_NAME


def discover_slots(root: Path | str | None = None) -> list[ModelSlot]:
    """Every slot in the store, in a stable order."""
    base = store_root(root)
    if not base.is_dir():
        return []
    slots: list[ModelSlot] = []
    for entry in sorted(base.iterdir()):
        manifest_path = entry / MANIFEST_NAME
        if not manifest_path.is_file():
            continue
        slots.append(load_manifest(manifest_path))
    return slots


# --------------------------------------------------------------------------
# Registering a slot
# --------------------------------------------------------------------------


def _weight_file_names(source: Path, files: Iterable[str] | None) -> list[str]:
    """The weight file names of a slot, in a stable order."""
    if files is None:
        return sorted(
            entry.name
            for entry in source.iterdir()
            if entry.is_file() and entry.name not in IGNORED_STORE_FILES
        )
    names: list[str] = []
    for name in files:
        text = str(name).strip()
        if not text:
            continue
        if Path(text).name != text or text in {".", ".."}:
            raise ValueError(f"a weight file name must not contain a path: {text!r}")
        names.append(text)
    return names


def register_slot(
    directory: Path | str,
    *,
    slot: str,
    files: Iterable[str] | None = None,
    parameter_count: int = 0,
    quantization: str = "",
    context_length: int = 0,
    display_name: str = "",
    server: Iterable[str] = (),
    attribution: str = "",
    store: Path | str | None = None,
    model_format: str = "gguf",
    copy: bool = False,
) -> ModelSlot:
    """Write a manifest for a directory of weights and return the slot.

    The weights are never loaded here: only their size and digest are read, so
    registering a thirty-billion-parameter model costs a hash pass, not memory.
    The manifest is written next to the weights. When a store is named, the
    weights must already sit inside it, unless the caller asks for a copy — a
    large model is never duplicated by accident.
    """
    if not isinstance(slot, str) or not SLOT_NAME_PATTERN.match(slot.strip()):
        raise ValueError(
            "the slot name must start with a letter or digit and hold only "
            "letters, digits, dots, dashes or underscores"
        )
    slot = slot.strip()
    source = Path(directory).expanduser()
    if not source.is_dir():
        raise ValueError(f"the weights directory does not exist: {source}")

    for value, label in ((parameter_count, "parameter_count"), (context_length, "context_length")):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{label} must be a non-negative integer")

    names = _weight_file_names(source, files)
    if not names:
        raise ValueError(f"no weight files were found in {source}")

    target = source if store is None else store_root(store) / slot
    if target != source:
        if not copy:
            raise ValueError(
                "the weights are not inside the store; place them there or ask for a copy"
            )
        target.mkdir(parents=True, exist_ok=True)
        for name in names:
            shutil.copy2(source / name, target / name)

    entries: list[dict[str, Any]] = []
    for name in names:
        path = target / name
        if not path.is_file():
            raise ValueError(f"the weight file is missing: {path}")
        entries.append(
            {
                "name": name,
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )

    document: dict[str, Any] = {
        "slot": slot,
        "display_name": str(display_name).strip(),
        "format": model_format.strip().lower(),
        "parameter_count": int(parameter_count),
        "quantization": str(quantization).strip(),
        "context_length": int(context_length),
        "files": entries,
        "server": [str(part) for part in server if str(part).strip()],
        "attribution": str(attribution).strip(),
    }
    target.mkdir(parents=True, exist_ok=True)
    manifest_path = target / MANIFEST_NAME
    manifest_path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return load_manifest(manifest_path)


# --------------------------------------------------------------------------
# Integrity
# --------------------------------------------------------------------------


def sha256_file(path: Path | str) -> str:
    """The SHA-256 of a file, read in chunks so a large file stays cheap."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_slot(slot: ModelSlot) -> dict[str, Any]:
    """Check that every weight file of a slot is present and unchanged.

    The check reads the bytes, so it is slow for a large model, but it never
    loads the model into memory.
    """
    files: list[dict[str, Any]] = []
    status = "verified"
    for item in slot.files:
        path = slot.directory / item.name
        entry: dict[str, Any] = {
            "name": item.name,
            "present": path.is_file(),
            "expected_bytes": item.bytes,
            "sha256_expected": item.sha256,
        }
        if not path.is_file():
            entry["status"] = "missing"
            status = "missing"
        else:
            actual_bytes = path.stat().st_size
            entry["actual_bytes"] = actual_bytes
            if item.bytes and actual_bytes != item.bytes:
                entry["status"] = "size_mismatch"
                status = "mismatch"
            elif item.sha256:
                actual = sha256_file(path)
                entry["sha256_actual"] = actual
                if actual != item.sha256:
                    entry["status"] = "checksum_mismatch"
                    status = "mismatch"
                else:
                    entry["status"] = "verified"
            else:
                entry["status"] = "size_verified" if item.bytes else "present"
        files.append(entry)
    return {
        "slot": slot.slot,
        "directory": str(slot.directory),
        "status": status,
        "files": files,
    }


def required_bytes(slot: ModelSlot) -> int:
    """The bytes on disk the slot's weight files need."""
    declared = sum(item.bytes for item in slot.files if item.bytes)
    if declared:
        return declared
    total = 0
    for path in slot.file_paths():
        if path.is_file():
            total += path.stat().st_size
    return total


# --------------------------------------------------------------------------
# Capacity
# --------------------------------------------------------------------------


def _read_int_file(path: Path) -> int:
    """Read a whole-number file, and report zero when it cannot be read."""
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return 0


def _stated_graphics_memory() -> tuple[int, int] | None:
    """The graphics-memory reading the operator stated, if any.

    Some machines publish their graphics memory through a device tool that
    this module deliberately does not name. An operator who knows the real
    number can state it, and the stated number is used as it is given.
    """
    raw_total = os.environ.get(VRAM_TOTAL_ENV, "").strip()
    if not raw_total:
        return None
    try:
        total = int(raw_total)
    except ValueError:
        return None
    raw_free = os.environ.get(VRAM_FREE_ENV, "").strip()
    try:
        free = int(raw_free) if raw_free else 0
    except ValueError:
        free = 0
    return max(total, 0), max(free, 0)


def _linux_graphics_memory() -> tuple[int, int]:
    """The graphics memory the kernel reports for the display devices.

    The kernel exposes it per device under the display tree of the system
    interface, whatever the device is, so no device tool is needed and none
    is named. The largest device is the one a model would be loaded into.
    """
    total = 0
    free = 0
    try:
        devices = sorted(Path("/sys/class/drm").glob("card[0-9]*"))
    except OSError:
        return 0, 0
    for card in devices:
        device = card / "device"
        device_total = _read_int_file(device / "mem_info_vram_total")
        if device_total > total:
            total = device_total
            free = _read_int_file(device / "mem_info_vram_free")
    return total, free


def _windows_graphics_memory() -> tuple[int, int]:
    """The graphics memory the operating system reports for the adapters.

    The reading comes from the system's own adapter inventory, so it does
    not depend on a device tool being installed. The field it reads counts
    in 32 bits, so an adapter with more than 4 GB of memory is reported at
    that ceiling: the answer errs low, and an operator who knows the real
    number can state it in the environment.
    """
    command = (
        "Get-CimInstance -ClassName Win32_VideoController | "
        "Select-Object -ExpandProperty AdapterRAM"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return 0, 0
    total = 0
    for line in (result.stdout or "").splitlines():
        text = line.strip()
        if text.isdigit():
            total = max(total, int(text))
    return total, 0


def _macos_graphics_memory() -> tuple[int, int]:
    """The graphics memory the system profiler reports."""
    try:
        result = subprocess.run(
            ["system_profiler", "SPDisplaysDataType"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0, 0
    total = 0
    for match in re.finditer(
        r"VRAM[^0-9]*([0-9]+)\s*GB", result.stdout or "", re.IGNORECASE
    ):
        total = max(total, int(match.group(1)) * 1024**3)
    return total, 0


def graphics_memory() -> tuple[int, int]:
    """Total and free graphics memory, as the system reports it.

    The reading never depends on a device tool: it comes from the system's
    own inventory, and an operator who knows a more exact number can state
    it in the environment. A machine that reports nothing reports zero
    rather than a guess.
    """
    stated = _stated_graphics_memory()
    if stated is not None:
        return stated
    if os.name == "nt":
        return _windows_graphics_memory()
    if sys.platform == "darwin":
        return _macos_graphics_memory()
    return _linux_graphics_memory()


def host_resources(*, refresh: bool = False) -> dict[str, Any]:
    """What this machine has: memory, graphics memory and processors.

    The graphics-memory probe asks the operating system, which can take
    seconds to answer, so its reading is cached for a short while. Pass
    ``refresh=True`` to measure again.
    """
    total_bytes = 0
    available_bytes = 0
    if os.name == "nt":
        try:
            import ctypes

            class _MemoryStatus(ctypes.Structure):
                _fields_ = [
                    ("length", ctypes.c_ulong),
                    ("memory_load", ctypes.c_ulong),
                    ("total_physical", ctypes.c_ulonglong),
                    ("available_physical", ctypes.c_ulonglong),
                    ("total_page_file", ctypes.c_ulonglong),
                    ("available_page_file", ctypes.c_ulonglong),
                    ("total_virtual", ctypes.c_ulonglong),
                    ("available_virtual", ctypes.c_ulonglong),
                    ("available_extended", ctypes.c_ulonglong),
                ]

            status = _MemoryStatus()
            status.length = ctypes.sizeof(_MemoryStatus)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status))
            total_bytes = int(status.total_physical)
            available_bytes = int(status.available_physical)
        except Exception:  # noqa: BLE001 - a missing reading is not fatal
            total_bytes = 0
            available_bytes = 0
    else:
        try:
            page_size = os.sysconf("SC_PAGE_SIZE")
            total_bytes = os.sysconf("SC_PHYS_PAGES") * page_size
            available_bytes = os.sysconf("SC_AVPHYS_PAGES") * page_size
        except (AttributeError, ValueError, OSError):
            total_bytes = 0
            available_bytes = 0

    vram_total = 0
    vram_free = 0
    cached = _VRAM_CACHE.get("reading")
    if cached is not None and not refresh and time.time() - cached[0] < VRAM_CACHE_SECONDS:
        vram_total, vram_free = cached[1], cached[2]
    else:
        vram_total, vram_free = graphics_memory()
        _VRAM_CACHE["reading"] = (time.time(), vram_total, vram_free)

    return {
        "ram_total_bytes": total_bytes,
        "ram_available_bytes": available_bytes,
        "vram_total_bytes": vram_total,
        "vram_free_bytes": vram_free,
        "processor_count": os.cpu_count() or 1,
    }


def capacity_report(slot: ModelSlot, host: dict[str, Any] | None = None) -> dict[str, Any]:
    """Can this machine host the slot, and how much room does it need?

    The numbers come from the files on disk and the machine's own readings,
    so the answer changes when the machine or the weights change.
    """
    host = host or host_resources()
    weights = required_bytes(slot)
    runtime_overhead = int(weights * 0.15) + 512 * 1024 * 1024
    needed_ram = weights + runtime_overhead
    ram_total = int(host.get("ram_total_bytes", 0))
    ram_available = int(host.get("ram_available_bytes", 0))
    vram_total = int(host.get("vram_total_bytes", 0))

    reasons: list[str] = []
    if weights <= 0:
        reasons.append("no weight files were found on disk")
    fits_ram = bool(needed_ram and ram_total and needed_ram <= ram_total)
    fits_vram = bool(weights and vram_total and weights <= vram_total)
    fits_available_ram = bool(needed_ram and ram_available and needed_ram <= ram_available)

    if weights <= 0:
        verdict = "missing"
    elif fits_vram:
        verdict = "fits_graphics_memory"
    elif fits_ram:
        verdict = "fits_memory"
    elif fits_available_ram:
        verdict = "fits_memory_now"
    else:
        verdict = "too_large_for_this_machine"

    if not fits_ram and weights:
        reasons.append(
            f"the weights need about {needed_ram / 1e9:.1f} GB of memory and this "
            f"machine has {ram_total / 1e9:.1f} GB"
        )
    if vram_total and not fits_vram and weights:
        reasons.append(
            f"the weights need about {weights / 1e9:.1f} GB of graphics memory and "
            f"this machine has {vram_total / 1e9:.1f} GB"
        )
    if not vram_total:
        reasons.append("no graphics memory was detected")

    return {
        "slot": slot.slot,
        "display_name": slot.name,
        "parameter_count": slot.parameter_count,
        "quantization": slot.quantization,
        "weights_bytes": weights,
        "required_memory_bytes": needed_ram,
        "host": {
            "ram_total_bytes": ram_total,
            "ram_available_bytes": ram_available,
            "vram_total_bytes": vram_total,
            "vram_free_bytes": int(host.get("vram_free_bytes", 0)),
            "processor_count": int(host.get("processor_count", 1)),
        },
        "fits_memory": fits_ram,
        "fits_graphics_memory": fits_vram,
        "fits_available_memory": fits_available_ram,
        "verdict": verdict,
        "reasons": reasons,
    }


# --------------------------------------------------------------------------
# Serving and talking to the model
# --------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward a credential to a redirected address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


class LocalModelClient:
    """Talk to a locally served model over the chat-completions contract.

    The client sends no credential to a remote address: plain HTTP is only
    accepted on the loopback interface, and redirects are never followed.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str = "",
        timeout: float = 120.0,
    ) -> None:
        if not isinstance(base_url, str):
            raise TypeError("base_url must be a string")
        if not base_url.strip():
            raise ValueError("base_url must not be empty")
        if not isinstance(model, str):
            raise TypeError("model must be a string")
        if not model.strip():
            raise ValueError("model must not be empty")
        if isinstance(timeout, bool):
            raise TypeError("timeout must be a number")
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        base = base_url.strip().rstrip("/")
        if not base.startswith("http://") and not base.startswith("https://"):
            raise ValueError("base_url must start with http:// or https://")
        if base.startswith("http://"):
            host = base[len("http://") :].split("/", 1)[0].split(":", 1)[0]
            if host not in {"127.0.0.1", "localhost", "::1"}:
                raise ValueError("a plain http:// endpoint is only allowed on the loopback interface")
        self.base_url = base
        self.model = model.strip()
        self.api_key = api_key
        self.timeout = float(timeout)

    def chat(self, messages: Iterable[dict[str, str]], **options: Any) -> dict[str, Any]:
        """Send a chat request and return the parsed answer with its usage."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": list(messages),
            "temperature": options.pop("temperature", 0.0),
        }
        payload.update(options)
        request = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "Gravion-Local-Model/1.0",
            },
            method="POST",
        )
        if self.api_key:
            request.add_header("Authorization", f"Bearer {self.api_key}")
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                data = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"the local model returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"the local model is not reachable: {exc.__class__.__name__}") from exc
        if len(data) > MAX_RESPONSE_BYTES:
            raise RuntimeError("the local model answer exceeded the safety limit")
        try:
            body = json.loads(data.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise RuntimeError("the local model returned a malformed answer") from exc
        try:
            message = body["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError("the local model returned an unexpected chat-completions answer") from exc
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and part.get("type") == "text"
            )
        if not isinstance(content, str):
            raise TypeError("the local model answer carried no text")
        return {"content": content, "usage": body.get("usage") or {}, "raw": body}

    def complete(self, prompt: str) -> str:
        """Send one prompt and return the answer text."""
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValueError("prompt must be a non-empty string")
        answer = self.chat([{"role": "user", "content": prompt}])
        return str(answer["content"])


class ModelServer:
    """Run the command a manifest names, and wait until it answers."""

    def __init__(
        self,
        slot: ModelSlot,
        *,
        host: str = "127.0.0.1",
        port: int | None = None,
        extra_args: Iterable[str] = (),
        startup_timeout: float = 180.0,
    ) -> None:
        self.slot = slot
        self.host = host
        self.port = port or _free_port()
        self.extra_args = [str(part) for part in extra_args]
        self.startup_timeout = float(startup_timeout)
        self.process: subprocess.Popen[bytes] | None = None
        self.log_path: Path | None = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    def command(self) -> list[str]:
        """The full command line that serves this slot."""
        command = self.slot.server_command(host=self.host, port=self.port)
        if not command:
            raise ValueError(f"slot {self.slot.slot!r} names no server command")
        return command + self.extra_args

    def start(self) -> ModelServer:
        """Start the server and wait until it answers a health request."""
        command = self.command()
        self.log_path = self.slot.directory / "server.log"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.log_path, "ab") as handle:
            try:
                self.process = subprocess.Popen(
                    command,
                    stdout=handle,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                )
            except OSError as exc:
                raise RuntimeError(f"the server command could not be started: {exc}") from exc
        deadline = time.time() + self.startup_timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"the server stopped with exit code {self.process.returncode}; "
                    f"see {self.log_path}"
                )
            if self._ready():
                return self
            time.sleep(0.5)
        self.stop()
        raise RuntimeError(f"the server did not answer within {self.startup_timeout:.0f} seconds")

    def _ready(self) -> bool:
        request = urllib.request.Request(f"http://{self.host}:{self.port}/v1/models")
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=5) as response:
                return 200 <= int(response.status) < 300
        except urllib.error.HTTPError as exc:
            return exc.code == 404
        except Exception:  # noqa: BLE001 - not ready yet is the normal case
            return False

    def client(self, *, model: str | None = None, timeout: float = 120.0) -> LocalModelClient:
        """A client for the running server."""
        return LocalModelClient(
            self.base_url,
            model or self.slot.slot,
            timeout=timeout,
        )

    def stop(self) -> None:
        """Stop the server."""
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=15)
        self.process = None

    @contextmanager
    def running(self) -> Iterator[ModelServer]:
        """Start the server, hand it over, and stop it again afterwards."""
        self.start()
        try:
            yield self
        finally:
            self.stop()


# --------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------


@dataclass
class Metrics:
    """Measurements of a model answering requests."""

    records: list[dict[str, Any]] = field(default_factory=list)

    def record(
        self,
        *,
        label: str,
        latency_seconds: float,
        tokens: int = 0,
        ok: bool = True,
        error: str = "",
    ) -> None:
        """Store one measurement."""
        self.records.append(
            {
                "label": label,
                "latency_seconds": round(float(latency_seconds), 6),
                "tokens": int(tokens),
                "ok": bool(ok),
                "error": error,
            }
        )

    def summary(self) -> dict[str, Any]:
        """The aggregated numbers: counts, latency percentiles and throughput."""
        if not self.records:
            return {
                "requests": 0,
                "failures": 0,
                "latency_p50_seconds": None,
                "latency_p95_seconds": None,
                "tokens_per_second": None,
            }
        latencies = sorted(item["latency_seconds"] for item in self.records)
        tokens = sum(item["tokens"] for item in self.records)
        total_time = sum(latencies)

        def percentile(fraction: float) -> float:
            if not latencies:
                return 0.0
            index = min(len(latencies) - 1, max(0, round(fraction * (len(latencies) - 1))))
            return round(latencies[index], 6)

        return {
            "requests": len(self.records),
            "failures": sum(1 for item in self.records if not item["ok"]),
            "latency_p50_seconds": percentile(0.5),
            "latency_p95_seconds": percentile(0.95),
            "mean_latency_seconds": round(total_time / len(latencies), 6),
            "total_tokens": tokens,
            "tokens_per_second": round(tokens / total_time, 3) if total_time and tokens else None,
        }


def measure_completion(
    client: LocalModelClient,
    prompt: str,
    *,
    metrics: Metrics | None = None,
    label: str = "request",
) -> dict[str, Any]:
    """Ask one question, time it, and record what came back."""
    started = time.perf_counter()
    try:
        answer = client.chat([{"role": "user", "content": prompt}])
    except RuntimeError as exc:
        elapsed = time.perf_counter() - started
        if metrics is not None:
            metrics.record(label=label, latency_seconds=elapsed, ok=False, error=str(exc))
        raise
    elapsed = time.perf_counter() - started
    usage = answer.get("usage") or {}
    tokens = int(usage.get("completion_tokens") or 0) if isinstance(usage, dict) else 0
    if metrics is not None:
        metrics.record(label=label, latency_seconds=elapsed, tokens=tokens)
    return {
        "content": str(answer["content"]),
        "latency_seconds": round(elapsed, 6),
        "tokens": tokens,
    }
