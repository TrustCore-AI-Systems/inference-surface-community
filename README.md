<div align="center">

# Inference Surface

**You removed the architecture diagram from your README. Could a reader still draw it?**

Find the sentences that reveal your stack, deployment choices and approval rules.<br>
Review a draft locally in your browser or terminal.

[![Community checks](https://github.com/TrustCore-AI-Systems/inference-surface-community/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/TrustCore-AI-Systems/inference-surface-community/actions/workflows/tests.yml)
&nbsp; **Community Edition** · [MIT](LICENSE) · [TrustCore AI Systems Oy](https://trustcore.fi/)

[**Download the offline demo (ZIP)**](https://github.com/TrustCore-AI-Systems/inference-surface-community/archive/refs/heads/main.zip) &nbsp;·&nbsp; [Choose a review](#choose-a-review) &nbsp;·&nbsp; [Run the CLI](#run-the-cli)

[![Three lines name an API gateway, a worker pool, a message broker and PostgreSQL. Only the flow of jobs from the broker to the workers is stated.](assets/readers-sketch.svg)](docs/FICTIONAL-CASE.md)

**Three lines name four components. Only one connection is explicit.**

</div>

In [this fictional draft](examples/architecture-draft.md#L3-L5), the workers read jobs from the broker. Does the gateway put them there? Do the workers use PostgreSQL? The text leaves both questions open.

Community flags the phrases. We drew the sketch to show where a reader has to guess. [Walk through the evidence](docs/FICTIONAL-CASE.md).

### ☕ Support this free tool

Enjoy this tool? Buy me a coffee to support its development. Contributions are optional.

<a href="https://buymeacoffee.com/fastlanedev"><img src="https://raw.githubusercontent.com/TrustCore-AI-Systems/repo-galaxy/main/assets/buy-me-a-coffee.png" width="312" alt="Buy me a coffee"></a>

## Try it in 30 seconds

1. [Download the ZIP](https://github.com/TrustCore-AI-Systems/inference-surface-community/archive/refs/heads/main.zip), unzip it and open `demo/index.html` in your browser. The demo works offline.
2. Select **Before review**. The full draft has **7 matches across 6 categories**. Each match points to a line in the draft.
3. Select **After editing**. The counter drops to **0**. Look at what the [edited draft](examples/architecture-after.md) still says.

> “Operators control how consequential actions are authorized.”

A reader still learns who has control. **Zero matches cannot tell you whether that detail belongs in public.**

<details>
<summary>Preview the browser demo</summary>

![The local demo displays the fictional draft beside seven findings, with a line number and a review question for each.](assets/demo-preview.png)

</details>

## Choose a review

| What do you need to check? | Start here |
| --- | --- |
| Which phrases describe my architecture? | **Browser demo** · Paste a draft and select **Review cues**. Six groups of English phrases cover components, dependencies, deployment, authority, implementation and operations. |
| Did I leave sensitive details in a text file? | **[CLI](#run-the-cli)** · Check for selected credential patterns, home directories, private IPv4 addresses and HTML comments. The browser demo skips these checks. |
| Can my build flag a draft for review? | **[CLI exit codes](#use-in-a-build)** · Flag all findings or just those marked high severity. |
| What could several public documents reveal together? | **[TrustCore Inference Surface assessment](https://trustcore.fi/inference-surface.html)** · **Commercial**. Request a separate review of agreed public sources for your organization. |

### Review by topic

Pick a topic, paste its fictional sentence into the demo and select **Review cues**. The input is a release note, guide or specification in plain text. Binary analysis and packet decoding are outside the scope of Community.

| Topic | Paste this sentence | What to review |
| --- | --- | --- |
| Binaries | We pin the dependency version for every binary. | **Dependency** · Does a release note need this version policy? |
| Applications | The API gateway applies an approval threshold. | **Component + authority** · Does this reveal where a decision happens? |
| Firmware | Recovery uses a management port. | **Deployment** · Who needs to know how recovery is accessed? |
| File formats | The file header mirrors our internal schema. | **Implementation** · Could you document the fields without describing the internal layout? |
| Protocols | The retry limit is three attempts. | **Operations** · Do clients need the exact retry count for interoperability? |

Some details belong in a public specification. Keep the ones your readers need. [See the review checklist](docs/REVIEW.md).

## Run the CLI

From the unzipped repository, use Python 3.9+ in a POSIX shell. Scanning has no third-party runtime dependencies.

```bash
PYTHONPATH=src python3 -m trustcore_reverse_community examples/architecture-draft.md --architecture-cues --format text
```

The report points back to the original document. For example, line 4 mentions both a worker pool and a message broker. Both match the same category, so that line counts once.

```text
  line 4: LOW CUE_COMPONENT — Component or topology cue: does naming this component reveal more than intended?
```

Compare the [edited draft](examples/architecture-after.md) with the same checks.

```bash
PYTHONPATH=src python3 -m trustcore_reverse_community examples/architecture-after.md --architecture-cues --format text
```

The CLI reads one regular UTF-8 `.md`, `.markdown` or `.txt` file up to 2 MB. Omit `--format text` for JSON. Architecture cues are opt-in. The default disclosure checks remain active when you add `--architecture-cues`.

### Use in a build

```bash
PYTHONPATH=src python3 -m trustcore_reverse_community examples/sample.md --fail-on-findings --format text
```

This example deliberately exits with **2**. The sample contains a fictional private IP address and an HTML comment.

| Exit | Meaning |
| --- | --- |
| `0` | Scan completed. No selected condition triggered. Without a failure flag, findings can still be present. |
| `1` | The command failed. Check the arguments and input file. |
| `2` | A finding met `--fail-on-findings` or a high-severity finding met `--fail-on-high`. |

<details>
<summary>Install the command in a virtual environment</summary>

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/inference-surface examples/architecture-draft.md --architecture-cues --format text
```

Installation may download build tools. Both `inference-surface` and the compatibility command `trustcore-review` use the same scanner.

</details>

## Privacy and limits

- The demo processes text in memory. It has no upload, analytics or document storage. Use a trusted browser and check your extensions.
- The CLI reports the filename, rule IDs, line numbers and explanations. It omits matched passages. Keep reports and build logs private. Use `--output` with a new filename to save a report.
- Matching is literal and limited to one document. Different wording can hide a clue. Ordinary terms can trigger a match. Community does not reconstruct systems or certify a draft as safe to publish.

## Test and contribute

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/build_demo.py --check
node tests/test_demo.cjs
bash scripts/demo.sh
```

Have a phrase the tool missed, a false positive or a correction to the guide? [Open an issue](https://github.com/TrustCore-AI-Systems/inference-surface-community/issues/new) with a **fictional** sentence, the expected result and the actual result. Keep real drafts, credentials and private reports out of issues. [Report sensitive concerns privately](SECURITY.md).

[MIT License](LICENSE) · © 2026 TrustCore AI Systems Oy, Finland
