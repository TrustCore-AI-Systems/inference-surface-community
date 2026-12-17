"""Standalone, offline disclosure *heuristics*, not the TrustCore private inference engine.

Never put matched content, passwords, or document text into emitted findings.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
import json
import ntpath
import os
import re
import stat
from . import __version__

MAX_BYTES = 2_000_000
SEVERITY = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PRIVATE_IPV4_PATTERN = re.compile(
    rf"(?<![\w.])(?:10\.{IPV4_OCTET}\.{IPV4_OCTET}\.{IPV4_OCTET}|"
    rf"(?:192\.168|172\.(?:1[6-9]|2\d|3[01]))\.{IPV4_OCTET}\.{IPV4_OCTET})(?!\w|\.\w)"
)

@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pattern: re.Pattern[str]
    explanation: str

RULES: tuple[Rule, ...] = (
    Rule("PRIVATE_KEY_HEADER", "HIGH", re.compile(r"-----BEGIN\s+(?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----", re.I),
         "Possible private key material present; inspect the source privately."),
    Rule("TOKEN_SHAPE", "HIGH", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|sk-[A-Za-z0-9_-]{24,}|AKIA[0-9A-Z]{16})\b"),
         "String resembles a credential; rotate if it is real."),
    Rule("SECRET_ASSIGNMENT", "HIGH", re.compile(r"(?i)\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*[\"']?([^\s\"']{8,})"),
         "A credential-like assignment appears in the document."),
    Rule("USER_HOME_PATH", "MEDIUM", re.compile(r"(?:/(?:home|Users)/[A-Za-z0-9._-]+(?![A-Za-z0-9._-])|[A-Za-z]:\\Users\\[^\\\s]+(?=\\|\s|$))"),
         "A user-specific local filesystem path may reveal environment details."),
    Rule("SOURCE_COMMENT", "LOW", re.compile(r"<!--"),
         "HTML comments remain in document source; inspect the entire comment before publication."),
    Rule("PRIVATE_IPV4", "LOW", PRIVATE_IPV4_PATTERN,
         "A private network address is visible; evaluate whether it belongs in the publication."),
)


# Public, deliberately broad review cues. These are not inferred architecture,
# exploitability, sensitivity, or evidence that a detail is confidential.
CUE_RULES: tuple[Rule, ...] = (
    Rule("CUE_COMPONENT", "LOW", re.compile(r"\b(?:api gateway|message broker|worker pool|vector database|service mesh|queue worker|control plane)\b", re.I | re.ASCII),
         "Component or topology cue: does naming this component reveal more than intended?"),
    Rule("CUE_DEPENDENCY", "LOW", re.compile(r"\b(?:model version|dependency version|postgresql|redis|kafka|kubernetes|rabbitmq|opensearch)\b", re.I | re.ASCII),
         "Dependency cue: is the product or version necessary to disclose?"),
    Rule("CUE_NETWORK", "LOW", re.compile(r"\b(?:internal endpoint|private subnet|internal hostname|ingress rule|service account|management port)\b", re.I | re.ASCII),
         "Deployment cue: review whether the infrastructure detail belongs in the publication."),
    Rule("CUE_AUTHORITY", "LOW", re.compile(r"\b(?:approval threshold|approval bypass|fallback policy|privileged role|authorization check|break-glass)\b", re.I | re.ASCII),
         "Authority cue: review whether this exposes a decision boundary or exception."),
    Rule("CUE_IMPLEMENTATION", "LOW", re.compile(r"\b(?:scoring weights|routing rule|decision threshold|ranking formula|internal schema|feature flag)\b", re.I | re.ASCII),
         "Implementation cue: consider whether this detail is essential to the public explanation."),
    Rule("CUE_OPERATIONS", "LOW", re.compile(r"\b(?:retry limit|rate limit|retention period|failover interval|capacity limit|batch size|timeout budget)\b", re.I | re.ASCII),
         "Operational cue: review whether these operating constraints should be public."),
)

def scan_text(text: str, document_name: str = "document", *, include_cues: bool = False) -> dict:
    """Report only rule IDs and line numbers — never matching values or line text."""
    findings: list[dict] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        for rule in RULES + (CUE_RULES if include_cues else ()):
            if rule.pattern.search(line):
                findings.append({"line": line_number, "id": rule.id, "severity": rule.severity,
                                 "reason": rule.explanation})
    findings.sort(key=lambda f: (-SEVERITY[f["severity"]], f["line"], f["id"]))
    highest = findings[0]["severity"] if findings else "NONE"
    report = {
        "schema": "trustcore-reverse-community/0.1",
        "tool_version": __version__,
        "document": ntpath.basename(str(document_name)),
        "document_bytes": len(text.encode("utf-8")),
        "findings": findings,
        "summary": {"count": len(findings), "highest_severity": highest},
        "warning": "NOT AUTOMATICALLY SAFE TO DISCLOSE — HUMAN REVIEW REQUIRED. Heuristics miss many risks.",
    }
    if include_cues:
        cue_ids = sorted({f["id"] for f in findings if f["id"].startswith("CUE_")})
        report["cue_inventory"] = {
            "profile": "inference-surface-cues/0.1",
            "categories": cue_ids,
            "category_count": len(cue_ids),
            "warning": "Cue presence or absence is not a risk score. Review combinations with other public material.",
        }
    return report


def scan_file(path: Path, *, include_cues: bool = False) -> dict:
    if path.suffix.lower() not in {".txt", ".md", ".markdown"}:
        raise ValueError("Only .txt, .md and .markdown input supported")
    if path.is_symlink():
        raise ValueError("Input must be a regular file, not a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("Input must be a regular file")
        data = source.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Input exceeds 2 MB limit")
    if b"\x00" in data:
        raise ValueError("Input contains NUL bytes; expected text")
    text = data.decode("utf-8")
    return scan_text(text, path.name, include_cues=include_cues)


def to_json(result: dict) -> str:
    return json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def to_text(result: dict) -> str:
    name = json.dumps(result["document"])
    count = result["summary"]["count"]
    if count:
        first = f"{name}: review required ({count} finding{'s' if count != 1 else ''}; highest {result['summary']['highest_severity']})"
    else:
        first = f"{name}: no markers detected (0 findings)"
    lines = [f"Inference Surface Community {result['tool_version']}", first]
    for finding in result["findings"]:
        lines.append(f"  line {finding['line']}: {finding['severity']} {finding['id']} — {finding['reason']}")
    if "cue_inventory" in result:
        inventory = result["cue_inventory"]
        lines.append(f"Architecture cue categories: {inventory['category_count']}")
        lines.append(inventory["warning"])
    lines.append(result["warning"])
    return "\n".join(lines) + "\n"
