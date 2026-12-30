"""DLP scanner for agent shell commands, Python snippets, and outbound HTTP payloads."""
from .core import (
    ExfilFinding,
    ExfilGuardError,
    ExfilScanReport,
    scan_content,
    scan_payload,
)

__version__ = "0.1.0"
__all__ = [
    "ExfilFinding",
    "ExfilGuardError",
    "ExfilScanReport",
    "scan_content",
    "scan_payload",
]
