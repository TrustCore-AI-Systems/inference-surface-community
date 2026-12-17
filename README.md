# Inference Surface — Community Edition

**You know what your company publishes. Do you know what someone could learn from it?**

Review technical drafts before they go public. Inference Surface Community is a small, local-first disclosure review tool from TrustCore AI Systems Oy, Finland.

It includes a deterministic document scanner and an interactive browser exercise for spotting broad architecture cues: components, dependencies, deployment, authority, implementation and operations.

## Try it in under a minute

Download or clone this repository, then open [demo/index.html](demo/index.html) as a local file in your browser. The GitHub file viewer displays the source; it is not a running demo. Select the fictional before/after examples, or paste a draft and select Review cues. No server, account, model, upload or runtime dependencies are required. The browser demo checks architecture cues only, not credentials.

## Use the CLI

Python 3.9+ is targeted. From the repository root:

```bash
PYTHONPATH=src python3 -m trustcore_reverse_community examples/architecture-draft.md --architecture-cues --format text --fail-on-findings
PYTHONPATH=src python3 -m trustcore_reverse_community examples/architecture-after.md --architecture-cues --format text
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The first command deliberately exits 2 because review cues are present. The second reports no matched cues. Neither result authorizes publication.

Optional installation in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/inference-surface examples/architecture-draft.md --architecture-cues --format text
```

Installation may fetch standard build tools; scanning itself does not use the network. The original module and `trustcore-review` entry point are retained for compatibility.

## What it does

- Reviews one regular UTF-8 Markdown or text file, up to 2 MB.
- Flags a small set of credential-like shapes, user-home paths, private IPv4 addresses and HTML comments.
- Optionally inventories broad architecture-related phrases with `--architecture-cues`.
- Reports rule identifiers and line numbers without repeating matched values or excerpts.
- Produces JSON or text. An explicit output path must not already exist.

Exit codes: 0 = scan completed without a selected finding gate; 2 = findings matched the selected gate; 1 = error. Use `--fail-on-high` or `--fail-on-findings` to select a gate. Cue presence, cue counts and the absence of matches are **not** risk scores or proof that content is safe.

The browser demo and CLI share the same six public cue definitions. The CLI additionally checks the six disclosure-marker rules. Review reports privately: filenames, line numbers and finding patterns can themselves reveal information.

## A fictional before/after case

See [the documented case](docs/FICTIONAL-CASE.md): seven matched line/category pairs across six categories before editing, zero literal matches after editing. This is a fixture result, not a measured reduction in risk.

![Inference Surface browser demo using a fictional technical draft](assets/demo-preview.png)

## Why this matters

A technical announcement can disclose component choices, operating constraints or decision boundaries even when it contains no credentials. These clues may become more informative when combined with other public documents. The community tool makes a narrow, inspectable set of such clues visible; it does not reconstruct an architecture or assess confidentiality.

## Limitations and boundaries

**NOT AUTOMATICALLY SAFE TO DISCLOSE — HUMAN REVIEW REQUIRED.**

This is a deterministic pattern scanner and review aid, not an AI model, secret scanner replacement, security certification, reconstruction engine or automatic publishing gate. False positives and false negatives are expected. It does not crawl websites, access repositories, infer proprietary architecture, score exploitability, or transmit documents. The browser exercise runs in memory and does not implement document persistence or analytics; browsers and extensions can have their own behavior. Use fictional material when demonstrating it to others.

This standalone Community implementation does not contain TrustCore's private analysis engine. For information about TrustCore's separate assessment service, see [Inference Surface at TrustCore](https://trustcore.fi/inference-surface.html). Service scope and availability are agreed separately.

## Development

```bash
python3 scripts/build_demo.py --check
node tests/test_demo.cjs
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

See [review workflow](docs/REVIEW.md) and [SECURITY.md](SECURITY.md). MIT license; copyright 2026 TrustCore AI Systems Oy.
