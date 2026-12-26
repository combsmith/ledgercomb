"""Exception hierarchy for LedgerComb."""

from __future__ import annotations


class LedgerCombError(Exception):
    """Base error for all LedgerComb failures."""


class ConfigurationError(LedgerCombError):
    """Raised when CLI arguments or Mapping Ruleset configuration are invalid."""


class QuotaExceededError(LedgerCombError):
    """Raised when the rolling 24-hour SimpleFIN request ceiling is reached."""


class UnsafeEndpointError(LedgerCombError):
    """Raised when an outbound URL fails HTTPS or SSRF validation."""


class LedgerRollbackError(LedgerCombError):
    """Raised when post-write Beancount validation fails and changes roll back."""
