"""Exception hierarchy for LedgerComb."""

from __future__ import annotations


class LedgerCombError(Exception):
    """Base error for all LedgerComb failures."""


class ConfigurationError(LedgerCombError):
    """Raised when CLI arguments or Mapping Ruleset configuration are invalid."""


class InputLimitError(LedgerCombError):
    """Raised when a file, line, YAML document, or HTTP response exceeds byte/depth caps."""


class QuotaExceededError(LedgerCombError):
    """Raised when the rolling 24-hour SimpleFIN request ceiling is reached."""


class RateLimitCircuitOpenError(QuotaExceededError):
    """Raised when an upstream HTTP 429 or rate-limit warning opened the circuit breaker."""


class UnsafeEndpointError(LedgerCombError):
    """Raised when an outbound URL fails HTTPS, redirect, or SSRF validation."""


class MalformedImportError(LedgerCombError):
    """Raised when an offline CSV, OFX, or QFX import contains invalid structure or rows."""


class PluginRefusedError(LedgerCombError):
    """Raised when a Beancount plugin directive is encountered without explicit opt-in."""


class LedgerRollbackError(LedgerCombError):
    """Raised when post-write Beancount validation fails and changes roll back."""
