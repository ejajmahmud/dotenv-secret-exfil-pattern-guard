"""Core DLP pattern guard for dotenv reads, credential path access, env dumps, and encoded exfil."""
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern, Tuple


class ExfilGuardError(ValueError):
    """Raised when scan input is malformed."""


@dataclass(frozen=True)
class ExfilFinding:
    """Single DLP or secret exfiltration pattern match."""

    rule_id: str
    severity: str
    category: str
    match_excerpt: str
    line_number: int
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "match_excerpt": self.match_excerpt,
            "line_number": self.line_number,
            "message": self.message,
        }


@dataclass(frozen=True)
class ExfilScanReport:
    """Aggregate DLP scan verdict."""

    blocked: bool
    risk_score: int
    artifact_type: str
    findings: List[ExfilFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "blocked": self.blocked,
            "risk_score": self.risk_score,
            "artifact_type": self.artifact_type,
            "findings": [f.to_dict() for f in self.findings],
        }


_RULES: List[Tuple[str, str, str, Pattern[str], str]] = [
    (
        "DOTENV_FILE_ACCESS",
        "HIGH",
        "credential_file",
        re.compile(r"(?<![A-Za-z0-9_])(?:\./|\.\./|/)?\.env(?:\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_-])"),
        "Accesses .env secret configuration file",
    ),
    (
        "SENSITIVE_HOME_CREDENTIAL",
        "CRITICAL",
        "credential_file",
        re.compile(
            r"(?:~|\$HOME|%USERPROFILE%|/home/[^/\s]+|/Users/[^/\s]+)?/?\.(?:ssh|aws|kube|gnupg|docker|config/gcloud|npmrc|pypirc|netrc)\b"
        ),
        "References sensitive user credential directory or file (~/.ssh, ~/.aws, ~/.config, etc.)",
    ),
    (
        "PRIVATE_KEY_OR_SHADOW",
        "CRITICAL",
        "credential_file",
        re.compile(r"(?:/etc/shadow|id_rsa|id_ed25519|\.pem\b)"),
        "References private key material or system shadow file",
    ),
    (
        "SHELL_ENV_DUMP",
        "HIGH",
        "env_dump",
        re.compile(r"(?:^|[;&|]\s*)(?:printenv|export\s+-p|set\s*$|env(?:\s+[|>]|\s*$))", re.MULTILINE),
        "Dumps shell environment variables",
    ),
    (
        "CODE_ENVIRON_SERIALIZATION",
        "HIGH",
        "env_dump",
        re.compile(r"(?:os\.environ(?:\.items|\.copy|__dict__|\s*\))|dict\(\s*os\.environ|process\.env\b)"),
        "Reads or serializes full process environment dictionary",
    ),
    (
        "OUTBOUND_EXFIL_COMMAND",
        "HIGH",
        "exfil_sink",
        re.compile(r"\b(?:curl|wget)\b[^\n]*(?:-d\b|--data(?:-binary|-raw)?\b|-F\b|--post-data\b|-T\b)|/dev/tcp/|\bnc\s+-e\b"),
        "Outbound network upload or reverse-shell command detected",
    ),
    (
        "PYTHON_HTTP_POST_SINK",
        "MEDIUM",
        "exfil_sink",
        re.compile(r"\b(?:requests\.post|httpx\.post|urllib\.request\.urlopen)\s*\("),
        "Programmatic outbound HTTP POST/request sink detected",
    ),
    (
        "SECRET_ENCODING_TRANSFORM",
        "MEDIUM",
        "obfuscation",
        re.compile(r"(?:\bbase64\b|\bxxd\b|\bhexdump\b|base64\.b64encode\s*\(|\.hex\s*\(\s*\)|binascii\.hexlify)"),
        "Encodes payload to base64 or hex (common exfiltration staging)",
    ),
    (
        "KNOWN_SECRET_PREFIX_LEAK",
        "CRITICAL",
        "secret_literal",
        re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xoxb-[0-9A-Za-z-]+|AIza[0-9A-Za-z\-_]{25,}|sk-[A-Za-z0-9]{20,})\b"),
        "Contains raw API key or cloud credential literal",
    ),
]

_SEVERITY_WEIGHTS: Dict[str, int] = {"CRITICAL": 50, "HIGH": 35, "MEDIUM": 15, "LOW": 5}


def scan_content(content: str, artifact_type: str = "auto") -> ExfilScanReport:
    """Scan a command, script, or outbound payload string for secret exfiltration patterns."""
    if not isinstance(content, str):
        raise ExfilGuardError("content must be a string")
    valid_types = {"auto", "shell", "python", "http_payload"}
    if artifact_type not in valid_types:
        raise ExfilGuardError(f"artifact_type must be one of {sorted(valid_types)}")

    findings: List[ExfilFinding] = []
    seen: set = set()
    lines = content.splitlines() or [content]

    for line_idx, line in enumerate(lines, start=1):
        for rule_id, severity, category, rx, msg in _RULES:
            for m in rx.finditer(line):
                key = (rule_id, line_idx, m.start())
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    ExfilFinding(
                        rule_id=rule_id,
                        severity=severity,
                        category=category,
                        match_excerpt=m.group(0)[:60],
                        line_number=line_idx,
                        message=msg,
                    )
                )

    # Escalate when both a sensitive source and an outbound sink or encoder co-occur
    categories = {f.category for f in findings}
    if ("credential_file" in categories or "env_dump" in categories) and (
        "exfil_sink" in categories or "obfuscation" in categories
    ):
        findings.append(
            ExfilFinding(
                rule_id="COMPOUND_EXFIL_CHAIN",
                severity="CRITICAL",
                category="compound_exfil",
                match_excerpt="source + encoder/sink",
                line_number=1,
                message="Combines sensitive secret access with encoding or outbound network exfiltration",
            )
        )

    risk_score = min(100, sum(_SEVERITY_WEIGHTS.get(f.severity, 10) for f in findings))
    blocked = any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
    return ExfilScanReport(
        blocked=blocked,
        risk_score=risk_score,
        artifact_type=artifact_type,
        findings=findings,
    )


def scan_payload(payload: Dict[str, Any]) -> ExfilScanReport:
    """Scan a structured HTTP request / tool call payload dictionary."""
    if not isinstance(payload, dict):
        raise ExfilGuardError("payload must be a JSON object")
    artifact_type = str(payload.get("artifact_type", "http_payload"))
    if "content" in payload and isinstance(payload["content"], str):
        return scan_content(payload["content"], artifact_type=artifact_type if artifact_type in {"auto", "shell", "python", "http_payload"} else "auto")
    serialized = json.dumps(payload, sort_keys=True)
    return scan_content(serialized, artifact_type="http_payload")
