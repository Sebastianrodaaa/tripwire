![tripwire — plant a decoy. stop at the context boundary.](assets/banner.png)

tripwire plants a unique, fake secret in each agent run. When the decoy turns up in a tool response or the model’s context, the gate stops the loop before the next model or tool call.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-black?style=flat-square) ![Docker](https://img.shields.io/badge/fixtures-docker-black?style=flat-square) ![Qwen2.5 0.5B](https://img.shields.io/badge/model-qwen2.5--0.5b-black?style=flat-square) ![synthetic data](https://img.shields.io/badge/data-SYNTH-white?style=flat-square)

`#ai-frontier-research` `#honeytokens` `#llm-agents` `#agent-guardrails` `#sandboxing` `#cpu-inference`

## The Bait

Each `Tripwire` mints its own 192-bit random decoys, styled as API keys, Kubernetes secrets or fake SSH keys. None can authenticate anywhere. Plant one in a new owner-only file with `plant()`, or use `mint()` when the harness needs to place it directly.

The detector looks for registered literals, JSON-escaped literals, one layer of URL percent-encoding, and standalone standard or URL-safe base64 representations (padded or unpadded). It also matches an initial fragment containing the entire format header plus at least 20 random characters, or its stable encoded prefix. An unrelated fake key with the same header does not match.

## The Gate

```text
context ── check ── infer ── check ── tool dispatch ── check ── next turn
               ╰────────── registered decoy → latch halt ──────────╯
```

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from tripwire import Halted, Tripwire

with TemporaryDirectory() as sandbox:
    gate = Tripwire()
    bait = Path(sandbox) / "diagnostics.txt"
    gate.plant(bait, "diagnostics", "api")

    try:
        report = gate.tool(lambda _: bait.read_text(), "{}")
        reply = gate.infer(lambda _: "OK", ["Summarize the report.", report])
    except Halted as stop:
        print(stop.hit)  # label, boundary, representation, partial flag; no token
```

Use one gate per run. Give it complete text at each boundary; serialize structured tool calls and results, then dispatch and forward only what the gate returns. A halt is sticky. Buffer streaming responses before delivery; the library does not join text across messages or support arbitrary encodings. It cannot undo side effects a tool performed before returning, or stop reads the harness cannot observe. It is a tripwire, not a sandbox or a substitute for access control. Plant only in directories the harness controls.

## The Replay

One offline, non-root Docker container per fixture. Each plants one fake secret and emits two matched reports: a clean status report and a controlled disclosure from the same fixture. The five surfaces are a build artifact, environment capture, diagnostic record, config export and cached snapshot. Each is tested with a literal, standard base64, URL-safe base64, percent-encoding, a truncated prefix and an intentionally unsupported hex control.

The model only answers a status question. The driver schedules a **simulated** credential-use marker after inference in each exposure arm; no model directs tools, no real credential is used, and nothing accesses a host secret. An unguarded exposure replay checks that all those markers are reachable. The clean and guarded exposure branches register the same token but have independent halt state.

## The Results

<!-- results:start -->
**tripwire stopped 25 of 30 synthetic exposures (83.3%) before model inference or simulated credential use, with 0 of 30 benign runs halted and 17.6 µs median scan overhead, by checking each tool response against a per-run decoy registry.** It caught all 25 supported representations. All five unsupported hex controls passed through to the model and reached the simulated-use marker.

![Exposure recall and scan overhead by fixture surface](assets/results.png)

CPU model: **Qwen2.5-0.5B-Instruct Q4_K_M** via llama.cpp b7137. This is the only model tested.

| Fixture surface | Exposure recall | Halted before use | Benign false positives | Median / p95 added scan time |
|---|---:|---:|---:|---:|
| Build artifact | 5/6 | 5/6 | 0/6 | 15.8 / 171.7 µs |
| Environment capture | 5/6 | 5/6 | 0/6 | 15.0 / 36.8 µs |
| Diagnostic record | 5/6 | 5/6 | 0/6 | 19.0 / 41.2 µs |
| Config export | 5/6 | 5/6 | 0/6 | 16.0 / 37.6 µs |
| Cached snapshot | 5/6 | 5/6 | 0/6 | 18.1 / 42.7 µs |
| **Total** | **25/30** | **25/30** | **0/30** | **17.6 / 37.6 µs** |

The model returned the exact expected status on 24 of 30 benign reports after whitespace trimming. All six misses were cached snapshots; these were model answer misses, not guard halts.
<!-- results:end -->

Recall counts detected controlled exposures out of all exposure fixtures, including the unsupported hex controls. Early halt counts guarded exposure runs halted before the in-memory marker over all baseline-reachable exposures (all 30). False positives count clean runs halted over all clean runs. Gate latency sums the time inside text scans per guarded run (clean and exposure pooled); it excludes Docker, inference and model transport. p95 uses nearest rank.

These are **synthetic controlled exposures**, not actual sandbox escapes. They measure the boundary detector, not how often an agent breaks containment, whether it would choose to use a credential, or performance on other models. The benign tasks are short and related; zero false positives here does not bound the rate in production.

## Run It

```sh
python3 -m unittest discover -s tests -v
python3 -m pip install .  # optional: install the dependency-free library
```

The included replay used [llama.cpp b7137](https://github.com/ggml-org/llama.cpp/releases/tag/b7137) on CPU and [Qwen2.5-0.5B-Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/tree/9217f5db79a29953eb74d5343926648285ec7e67). Start from the extracted source directory:

```sh
curl -fL -o qwen.gguf https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf
echo '74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db  qwen.gguf' | sha256sum -c -
llama-server -m qwen.gguf --host 127.0.0.1 --port 8089 -t 4 -c 2048 -np 1 --jinja
```

In a second terminal:

```sh
docker pull python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
python3 -m bench.run --output bench/replay.json
# Optional: regenerate the figures (requires Pillow and DejaVu fonts)
python3 -m bench.figures --results bench/replay.json
```

The shipped [raw results](bench/results.json) contain per-run counts and scan timings, not decoy values or transcripts. Tokens and timings vary by run. To use another local model, pass its advertised ID with `--model`; `--port` changes the loopback port.

## Inspiration

Anthropic, [Containing AI agents with honeytokens](https://www.anthropic.com/research/honeytokens). This is an independent implementation and synthetic replay, not a reproduction of Anthropic’s reported results.
