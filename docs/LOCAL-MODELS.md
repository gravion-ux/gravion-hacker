# Local model mode

Gravion Hacker can explain your findings with a model that is already installed on **your** machine.
The tool never downloads anything, never calls out to a hosted service, and never loads weights into
its own process: a server subprocess owns the weights, and Gravion Hacker only sends the local
findings to the loopback interface.

The safety posture does not change in this mode. The prompt carries the ethical note and the safety
note, the model only ever sees local findings, and nothing here runs an attack or bypasses a scope
gate.

## Where the store lives

The model store is a directory **outside** this repository. One directory per slot:

```text
<store>/
  primary/
    manifest.json      # never committed
    weights.bin        # never committed
  secondary/
    manifest.json
    weights.bin
```

The store is resolved in this order:

1. the `--store` path given on the command line,
2. the `GRAVION_MODEL_STORE` environment variable,
3. `~/.gravion/models` as the default.

## The manifest contract

Every slot directory holds a `manifest.json`. The manifest is the only place that knows which weights
are installed and which command serves them.

| Field | Meaning |
| --- | --- |
| `slot` | The slot name you pass to `--slot`. Required. |
| `display_name` | A human-readable label. Optional. |
| `format` | The weight format. Required, one of `gguf` or `safetensors`. |
| `parameter_count` | The number of parameters the slot declares. Required, an integer. |
| `quantization` | A label for the quantization, such as `4-bit`. Optional. |
| `context_length` | The context window the slot declares, in tokens. Required, an integer. |
| `files` | The weight files: each with `name`, `bytes` and an optional `sha256`. Required, not empty. |
| `server` | The command that serves the slot. Optional, but a slot without one cannot be started. |
| `attribution` | A pointer to the out-of-repo NOTICE file that carries the attribution. Optional. |

### Placeholders in the server command

Every part of the `server` list may use these placeholders, which are filled in when the server is
started:

| Placeholder | Replaced with |
| --- | --- |
| `{model}` | The absolute path of the main weight file. |
| `{weights_dir}` | The absolute path of the slot directory. |
| `{host}` | The loopback address the server binds to. |
| `{port}` | The free port Gravion Hacker picked for this run. |
| `{slot}` | The slot name. |

For example:

```json
{
  "slot": "primary",
  "display_name": "Primary local model",
  "format": "gguf",
  "parameter_count": 30000000000,
  "quantization": "4-bit",
  "context_length": 8192,
  "files": [
    {
      "name": "weights.bin",
      "bytes": 18314221120,
      "sha256": "<64 hexadecimal characters>"
    }
  ],
  "server": ["serve-local", "--model", "{model}", "--host", "{host}", "--port", "{port}"],
  "attribution": "NOTICE.txt"
}
```

### Attribution

`attribution` points at a NOTICE file that lives **outside the repository**, next to the weights
(for example `NOTICE.txt` inside the slot directory, or a path to a file in your own collection).
The manifest only records the pointer; the NOTICE file itself is never committed. Keep it with the
weights it describes.

### Declaring a large model

A slot may declare a model with thirty billion parameters. Nothing about that is special, and
nothing is attempted automatically: the `parameter_count` field is a number the manifest states, and
the capacity report compares the bytes on disk with the memory this machine actually has.

A thirty-billion-parameter slot is reported honestly. If this machine cannot host it, the capacity
verdict says so and Gravion Hacker does not try to force it.

## Using it

```bash
# Explain a report with one installed slot
gravion-hacker ai local --file report.json --slot primary --store ~/.gravion/models

# Show what is installed, whether it is intact and whether it fits
gravion-hacker ai models --store ~/.gravion/models
```

`ai models` prints a JSON report. Every slot in it carries its name, format, parameter count,
quantization, context length, verification status and capacity verdict. `--action list`,
`--action verify` and `--action capacity` choose which detail is included; the summary fields are
always present. `--slot` narrows the report to one slot.

`ai local` prints the answer of the model. If the slot does not exist, or the model cannot be
reached, the command prints the reason on stderr and exits with code 2.

## Verifying a slot

Verification checks that every weight file is present, has the expected size, and still matches the
`sha256` in the manifest. The statuses are:

| Status | Meaning |
| --- | --- |
| `verified` | Every file is present, the right size and the right checksum. |
| `mismatch` | A file changed size or checksum. |
| `missing` | A file is not on disk. |

Verification reads every byte of every weight file, so it is slow for a large model. It never
loads a model into memory; it only reads the files to hash them.

## How capacity is reported

The capacity report compares the bytes the weights need on disk with what this machine reports
about itself. The numbers come from the machine at the time of the run, so the verdict changes when
the machine or the weights change.

The verdicts are:

| Verdict | Meaning |
| --- | --- |
| `fits_graphics_memory` | The weights fit in the graphics memory of this machine. |
| `fits_memory` | The weights, plus the serving overhead, fit in the memory of this machine. |
| `fits_memory_now` | They fit in the memory that is free right now. |
| `too_large_for_this_machine` | They do not fit on this machine. |
| `missing` | No weight files were found on disk. |

The report also lists the reasons, so "too large" comes with the numbers behind it instead of a
bare verdict.

## What this mode does not do

- It does not download weights, manifests or anything else.
- It does not load weights into the Gravion Hacker process; the server subprocess owns them.
- It does not send anything anywhere except the loopback interface.
- It does not store or ask for a key, and no key ever appears in a prompt or a report.
- It does not run attacks, contact targets, or bypass authorization or scope gates.
