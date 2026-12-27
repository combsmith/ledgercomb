#!/usr/bin/env python3
"""Fail-closed PII guard for public LedgerComb commits.

Checks tracked text files for:
- Real-looking Luhn-valid 13-19 digit payment card PANs (hex-bounded so SHA-256
  lockfile hashes and Git commit SHAs never trigger false positives).
- US SSN patterns (AAA-GG-SSSS with non-placeholder groups).
- Local private filesystem paths or private repo markers.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

PAN_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F-])\d(?:[ -]?\d){12,18}(?![0-9a-fA-F-])")
NUMERIC_RUN_RE = re.compile(r"(?<![0-9a-fA-F-])\d+(?:[ -]\d+)*(?![0-9a-fA-F-])")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
PRIVATE_PATH_RE = re.compile(
    r"(?:/Users/[a-zA-Z0-9._-]+/|/home/(?!runner/work\b)[a-zA-Z0-9._-]+/|self-pri[v]ate)"
)
MAX_PAN_DIGITS = 19
HASH_LINE_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")

EXCLUDED_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff2", ".pdf"})
PII_RULES_FILE_ENV = "LEDGERCOMB_PII_RULES_FILE"
_MAX_PII_RULES_BYTES = 65_536
_MAX_FORBIDDEN_LITERALS = 64
_MIN_LITERAL_LEN = 2
_MAX_LITERAL_LEN = 256
_MAX_FORBIDDEN_REGEXES = 32
_MIN_REGEX_LEN = 1
_MAX_REGEX_LEN = 256
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_re_parser: Any = importlib.import_module("re._parser")
_MAXREPEAT: int = _re_parser.MAXREPEAT
_OP_ANY: Any = _re_parser.ANY
_OP_ASSERT: Any = _re_parser.ASSERT
_OP_ASSERT_NOT: Any = _re_parser.ASSERT_NOT
_OP_AT: Any = _re_parser.AT
_OP_ATOMIC_GROUP: Any = _re_parser.ATOMIC_GROUP
_OP_BRANCH: Any = _re_parser.BRANCH
_OP_CATEGORY: Any = _re_parser.CATEGORY
_OP_IN: Any = _re_parser.IN
_OP_LITERAL: Any = _re_parser.LITERAL
_OP_MAX_REPEAT: Any = _re_parser.MAX_REPEAT
_OP_MIN_REPEAT: Any = _re_parser.MIN_REPEAT
_OP_NEGATE: Any = _re_parser.NEGATE
_OP_NOT_LITERAL: Any = _re_parser.NOT_LITERAL
_OP_POSSESSIVE_REPEAT: Any = getattr(_re_parser, "POSSESSIVE_REPEAT", None)
_OP_RANGE: Any = _re_parser.RANGE
_OP_SUBPATTERN: Any = _re_parser.SUBPATTERN
_OP_GROUPREF: Any = _re_parser.GROUPREF
_OP_GROUPREF_EXISTS: Any = _re_parser.GROUPREF_EXISTS
_SRE_FLAG_IGNORECASE: int = _re_parser.SRE_FLAG_IGNORECASE
_REPEAT_OPS: frozenset[Any] = frozenset(
    op for op in (_OP_MAX_REPEAT, _OP_MIN_REPEAT, _OP_POSSESSIVE_REPEAT) if op is not None
)
_GROUPREF_OPS: frozenset[Any] = frozenset({_OP_GROUPREF, _OP_GROUPREF_EXISTS})
_ASSERT_OPS: frozenset[Any] = frozenset({_OP_ASSERT, _OP_ASSERT_NOT})


def _category_token(cat: Any) -> str:
    name = str(cat).upper()
    if "NOT_DIGIT" in name:
        return "not_digit"
    if "DIGIT" in name:
        return "digit"
    if "NOT_SPACE" in name:
        return "not_space"
    if "SPACE" in name:
        return "space"
    if "NOT_WORD" in name:
        return "not_word"
    if "WORD" in name:
        return "word"
    return "wildcard"


def _expand_char_codes(code: int, *, ignore_case: bool) -> frozenset[int] | None:
    if not ignore_case:
        return frozenset({code})
    if code > 127:
        return None
    ch = chr(code)
    lower = ch.lower()
    upper = ch.upper()
    if len(lower) != 1 or len(upper) != 1:
        return None
    return frozenset({code, ord(lower), ord(upper)})


def _update_ignore_case(ignore_case: bool, add_flags: int, del_flags: int) -> bool:
    if add_flags & _SRE_FLAG_IGNORECASE:
        ignore_case = True
    if del_flags & _SRE_FLAG_IGNORECASE:
        ignore_case = False
    return ignore_case


def _item_tokens(
    op: Any,
    av: Any,
    *,
    ignore_case: bool = False,
) -> tuple[bool, frozenset[int], frozenset[str]]:
    if op == _OP_LITERAL:
        expanded = _expand_char_codes(int(av), ignore_case=ignore_case)
        if expanded is None:
            return (True, frozenset(), frozenset())
        return (False, expanded, frozenset())
    if op == _OP_CATEGORY:
        cat = _category_token(av)
        return (
            (True, frozenset(), frozenset())
            if cat == "wildcard"
            else (False, frozenset(), frozenset({cat}))
        )
    if op == _OP_RANGE:
        lo, hi = int(av[0]), int(av[1])
        if hi - lo > 64 or hi > 127:
            return (True, frozenset(), frozenset())
        range_chars: set[int] = set()
        for code in range(lo, hi + 1):
            expanded = _expand_char_codes(code, ignore_case=ignore_case)
            if expanded is None:
                return (True, frozenset(), frozenset())
            range_chars.update(expanded)
        return (False, frozenset(range_chars), frozenset())
    if op == _OP_IN:
        if av and av[0][0] == _OP_NEGATE:
            return (True, frozenset(), frozenset())
        chars: set[int] = set()
        cats: set[str] = set()
        for sub_op, sub_av in av:
            wc, sub_chars, sub_cats = _item_tokens(sub_op, sub_av, ignore_case=ignore_case)
            if wc:
                return (True, frozenset(), frozenset())
            chars.update(sub_chars)
            cats.update(sub_cats)
        return (False, frozenset(chars), frozenset(cats))
    if op in (_OP_ANY, _OP_NOT_LITERAL):
        return (True, frozenset(), frozenset())
    return (True, frozenset(), frozenset())


def _char_matches_cat(code: int, cat: str) -> bool:
    ch = chr(code)
    if cat == "digit":
        return ch.isdigit()
    if cat == "space":
        return ch.isspace()
    if cat == "word":
        return ch.isalnum() or ch == "_"
    if cat == "not_digit":
        return not ch.isdigit()
    if cat == "not_space":
        return not ch.isspace()
    return not (ch.isalnum() or ch == "_")


def _cats_overlap(c1: str, c2: str) -> bool:
    if c1 == c2:
        return True
    disjoint = {
        frozenset({"digit", "space"}),
        frozenset({"word", "space"}),
        frozenset({"digit", "not_digit"}),
        frozenset({"space", "not_space"}),
        frozenset({"word", "not_word"}),
        frozenset({"digit", "not_word"}),
    }
    return frozenset({c1, c2}) not in disjoint


def _tokens_overlap(
    lhs: tuple[bool, frozenset[int], frozenset[str]],
    rhs: tuple[bool, frozenset[int], frozenset[str]],
) -> bool:
    lw, lc, lcat = lhs
    rw, rc, rcat = rhs
    if lw or rw or (lc & rc):
        return True
    if any(_char_matches_cat(ch, cat) for ch in lc for cat in rcat):
        return True
    if any(_char_matches_cat(ch, cat) for ch in rc for cat in lcat):
        return True
    return any(_cats_overlap(a, b) for a in lcat for b in rcat)


def _merge_tokens(
    items: Sequence[tuple[bool, frozenset[int], frozenset[str]]],
) -> tuple[bool, frozenset[int], frozenset[str]]:
    chars: set[int] = set()
    cats: set[str] = set()
    for wc, item_chars, item_cats in items:
        if wc:
            return (True, frozenset(), frozenset())
        chars.update(item_chars)
        cats.update(item_cats)
    return (False, frozenset(chars), frozenset(cats))


def _can_match_empty(seq: Sequence[Any]) -> bool:
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op in _REPEAT_OPS:
            if av[0] == 0 or _can_match_empty(av[2]):
                continue
            return False
        if op == _OP_SUBPATTERN:
            if _can_match_empty(av[3]):
                continue
            return False
        if op == _OP_ATOMIC_GROUP:
            if _can_match_empty(av):
                continue
            return False
        if op == _OP_BRANCH:
            if any(_can_match_empty(arm) for arm in av[1]):
                continue
            return False
        return False
    return True


def _contains_repeat_or_branch(seq: Sequence[Any]) -> bool:
    for op, av in seq:
        if op in _REPEAT_OPS or op == _OP_BRANCH:
            return True
        if op == _OP_SUBPATTERN and _contains_repeat_or_branch(av[3]):
            return True
        if op == _OP_ATOMIC_GROUP and _contains_repeat_or_branch(av):
            return True
        if op in _ASSERT_OPS and _contains_repeat_or_branch(av[1]):
            return True
    return False


def _seq_first_tokens(
    seq: Sequence[Any],
    *,
    ignore_case: bool,
) -> tuple[bool, frozenset[int], frozenset[str]]:
    parts: list[tuple[bool, frozenset[int], frozenset[str]]] = []
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            parts.append(_seq_first_tokens(av[3], ignore_case=sub_ic))
            if not _can_match_empty(av[3]):
                return _merge_tokens(parts)
            continue
        if op == _OP_ATOMIC_GROUP:
            parts.append(_seq_first_tokens(av, ignore_case=ignore_case))
            if not _can_match_empty(av):
                return _merge_tokens(parts)
            continue
        if op == _OP_BRANCH:
            arm_tokens = [_seq_first_tokens(arm, ignore_case=ignore_case) for arm in av[1]]
            parts.append(_merge_tokens(arm_tokens))
            if not any(_can_match_empty(arm) for arm in av[1]):
                return _merge_tokens(parts)
            continue
        if op in _REPEAT_OPS:
            parts.append(_seq_first_tokens(av[2], ignore_case=ignore_case))
            if av[0] > 0 and not _can_match_empty(av[2]):
                return _merge_tokens(parts)
            continue
        parts.append(_item_tokens(op, av, ignore_case=ignore_case))
        return _merge_tokens(parts)
    return (True, frozenset(), frozenset()) if not parts else _merge_tokens(parts)


def _branch_is_ambiguous(arms: Sequence[Sequence[Any]], *, ignore_case: bool) -> bool:
    if len(arms) < 2:
        return False
    arm_tokens: list[tuple[bool, frozenset[int], frozenset[str]]] = []
    for arm in arms:
        if _can_match_empty(arm):
            return True
        arm_tokens.append(_seq_first_tokens(arm, ignore_case=ignore_case))
    for idx, lhs in enumerate(arm_tokens):
        for rhs in arm_tokens[idx + 1 :]:
            if _tokens_overlap(lhs, rhs):
                return True
    return False


def _seq_tokens(
    seq: Sequence[Any],
    *,
    ignore_case: bool,
) -> tuple[bool, frozenset[int], frozenset[str]]:
    parts: list[tuple[bool, frozenset[int], frozenset[str]]] = []
    for op, av in seq:
        if op == _OP_AT or op in _ASSERT_OPS:
            continue
        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            parts.append(_seq_tokens(av[3], ignore_case=sub_ic))
        elif op == _OP_ATOMIC_GROUP:
            parts.append(_seq_tokens(av, ignore_case=ignore_case))
        elif op == _OP_BRANCH:
            for arm in av[1]:
                parts.append(_seq_tokens(arm, ignore_case=ignore_case))
        elif op in _REPEAT_OPS:
            parts.append(_seq_tokens(av[2], ignore_case=ignore_case))
        else:
            parts.append(_item_tokens(op, av, ignore_case=ignore_case))
    return (True, frozenset(), frozenset()) if not parts else _merge_tokens(parts)


def _validate_regex_ast(
    seq: Sequence[Any],
    *,
    incoming_active: frozenset[tuple[bool, frozenset[int], frozenset[str]]],
    inside_repeat: bool,
    inside_assert: bool,
    ignore_case: bool,
) -> frozenset[tuple[bool, frozenset[int], frozenset[str]]]:
    active = incoming_active
    wildcard: tuple[bool, frozenset[int], frozenset[str]] = (True, frozenset(), frozenset())
    for op, av in seq:
        if op in _GROUPREF_OPS:
            raise ValueError("Regex backreferences are forbidden")
        if op in _ASSERT_OPS:
            _validate_regex_ast(
                av[1],
                incoming_active=frozenset(),
                inside_repeat=inside_repeat,
                inside_assert=True,
                ignore_case=ignore_case,
            )
            continue
        if op in _REPEAT_OPS:
            min_count, max_count, body = av
            is_unbounded = max_count == _MAXREPEAT
            is_multi = is_unbounded or max_count > 1
            is_variable = min_count != max_count
            if inside_assert and is_unbounded:
                raise ValueError("Unbounded repeats inside lookarounds are forbidden")
            if inside_repeat and (is_multi or min_count == 0):
                raise ValueError("Nested quantifiers are forbidden")
            if max_count == 0:
                continue
            if is_variable:
                body_tok = _seq_tokens(body, ignore_case=ignore_case)
                if any(_tokens_overlap(prev, body_tok) for prev in active):
                    raise ValueError("Overlapping variable-length repeats are forbidden")
                body_out = _validate_regex_ast(
                    body,
                    incoming_active=active,
                    inside_repeat=inside_repeat or is_multi,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                )
                combined = (
                    active | body_out | {body_tok} if min_count == 0 else body_out | {body_tok}
                )
                active = frozenset({wildcard}) if wildcard in combined else combined
            else:
                active = _validate_regex_ast(
                    body,
                    incoming_active=active,
                    inside_repeat=inside_repeat or is_multi,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                )
            continue
        if op == _OP_BRANCH:
            arms: Sequence[Sequence[Any]] = av[1]
            if inside_repeat and len(arms) >= 2:
                if any(_can_match_empty(arm) for arm in arms):
                    raise ValueError("Repeated alternation with an empty branch is forbidden")
                if any(_contains_repeat_or_branch(arm) for arm in arms):
                    raise ValueError(
                        "Repeated alternation with nested repeats or branches is forbidden"
                    )
                if _branch_is_ambiguous(arms, ignore_case=ignore_case):
                    raise ValueError("Overlapping repeated alternation is forbidden")
            arm_outs = [
                _validate_regex_ast(
                    arm,
                    incoming_active=active,
                    inside_repeat=inside_repeat,
                    inside_assert=inside_assert,
                    ignore_case=ignore_case,
                )
                for arm in arms
            ]
            merged = frozenset().union(*arm_outs) if arm_outs else frozenset()
            active = frozenset({wildcard}) if wildcard in merged else merged
            continue
        if op == _OP_SUBPATTERN:
            sub_ic = _update_ignore_case(ignore_case, av[1], av[2])
            active = _validate_regex_ast(
                av[3],
                incoming_active=active,
                inside_repeat=inside_repeat,
                inside_assert=inside_assert,
                ignore_case=sub_ic,
            )
            continue
        if op == _OP_ATOMIC_GROUP:
            active = _validate_regex_ast(
                av,
                incoming_active=active,
                inside_repeat=inside_repeat,
                inside_assert=inside_assert,
                ignore_case=ignore_case,
            )
            continue
        if op == _OP_AT:
            continue
        consumed = _item_tokens(op, av, ignore_case=ignore_case)
        active = frozenset(prev for prev in active if _tokens_overlap(prev, consumed))
    return active


def _compile_safe_custom_regex(pattern: str, idx: int) -> re.Pattern[str]:
    if not (_MIN_REGEX_LEN <= len(pattern) <= _MAX_REGEX_LEN):
        raise ValueError(
            f"forbidden_regexes[{idx}] length must be between {_MIN_REGEX_LEN} and {_MAX_REGEX_LEN}"
        )
    try:
        parsed = _re_parser.parse(pattern)
        root_ic = bool(parsed.state.flags & _SRE_FLAG_IGNORECASE)
        _validate_regex_ast(
            parsed,
            incoming_active=frozenset(),
            inside_repeat=False,
            inside_assert=False,
            ignore_case=root_ic,
        )
        return re.compile(pattern)
    except (re.error, ValueError):
        raise ValueError(
            f"forbidden_regexes[{idx}] is invalid or rejected by ReDoS guard"
        ) from None


def _read_bounded_rules_file(path: Path) -> str:
    raw = str(path)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise ValueError("Unsafe custom PII rules path")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Custom PII rules file must be a regular file")
        if _O_NONBLOCK:
            os.set_blocking(fd, True)
        if st.st_size > _MAX_PII_RULES_BYTES:
            raise ValueError(f"Custom PII rules file exceeds {_MAX_PII_RULES_BYTES} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _MAX_PII_RULES_BYTES - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_PII_RULES_BYTES:
                raise ValueError(f"Custom PII rules file exceeds {_MAX_PII_RULES_BYTES} bytes")
            chunks.append(chunk)
        try:
            return b"".join(chunks).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Custom PII rules file is not valid UTF-8") from exc
    finally:
        os.close(fd)


def load_custom_pii_rules(path: Path) -> tuple[tuple[str, ...], tuple[re.Pattern[str], ...]]:
    """Load bounded JSON custom PII rules without importing ledgercomb."""
    raw_text = _read_bounded_rules_file(path)
    try:
        data: Any = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON in custom PII rules file") from exc
    if not isinstance(data, dict):
        raise ValueError("Custom PII rules root must be a JSON object")

    literals: list[str] = []
    if "forbidden_literals" in data and data["forbidden_literals"] is not None:
        raw_literals = data["forbidden_literals"]
        if not isinstance(raw_literals, list) or len(raw_literals) > _MAX_FORBIDDEN_LITERALS:
            raise ValueError(
                f"forbidden_literals must be a list of at most {_MAX_FORBIDDEN_LITERALS} strings"
            )
        for idx, item in enumerate(raw_literals):
            if not isinstance(item, str):
                raise ValueError(f"forbidden_literals[{idx}] must be a string")
            stripped = item.strip()
            if not (_MIN_LITERAL_LEN <= len(stripped) <= _MAX_LITERAL_LEN):
                raise ValueError(
                    f"forbidden_literals[{idx}] stripped length must be between "
                    f"{_MIN_LITERAL_LEN} and {_MAX_LITERAL_LEN}"
                )
            literals.append(stripped)

    regexes: list[re.Pattern[str]] = []
    if "forbidden_regexes" in data and data["forbidden_regexes"] is not None:
        raw_regexes = data["forbidden_regexes"]
        if not isinstance(raw_regexes, list) or len(raw_regexes) > _MAX_FORBIDDEN_REGEXES:
            raise ValueError(
                f"forbidden_regexes must be a list of at most {_MAX_FORBIDDEN_REGEXES} strings"
            )
        for idx, item in enumerate(raw_regexes):
            if not isinstance(item, str):
                raise ValueError(f"forbidden_regexes[{idx}] must be a string")
            regexes.append(_compile_safe_custom_regex(item, idx))

    return (tuple(literals), tuple(regexes))


def scan_custom_pii(
    text: str,
    rel_path: str,
    literals: Sequence[str],
    regexes: Sequence[re.Pattern[str]],
) -> list[str]:
    """Scan text against custom PII literals and regexes without echoing matches."""
    folded_literals = tuple(item.casefold() for item in literals if item)
    if not folded_literals and not regexes:
        return []
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        folded_line = line.casefold() if folded_literals else ""
        if any(lit in folded_line for lit in folded_literals) or any(
            pattern.search(line) is not None for pattern in regexes
        ):
            findings.append(f"{rel_path}:{lineno}: custom PII rule violation")
    return findings


def luhn_valid(digits: str) -> bool:
    """Return True if a digit string passes the Luhn check digit."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _any_luhn_candidate(candidate: str) -> bool:
    """Check the whole match and every contiguous run of its separator-delimited groups.

    The candidate regex is greedy, so a PAN followed by a space-delimited numeric
    field would otherwise be rejected as one over-long non-Luhn number.
    """
    groups = re.split(r"[ -]", candidate)
    for start in range(len(groups)):
        digits = ""
        for group in groups[start:]:
            digits += group
            if len(digits) > MAX_PAN_DIGITS:
                break  # longer windows can never be a PAN; keeps work linear
            if luhn_valid(digits):
                return True
    return False


def _any_overlapping_luhn(numeric_run: str) -> bool:
    """Check whether a numeric run ends in a Luhn-valid 13-19 digit PAN.

    Handles date-prefixed numeric fields (e.g. 'YYYYMMDD' + PAN with no separator)
    by checking the trailing 13-19 digits only. Interior windows are not checked,
    so a long benign numeric field is not flagged merely because some embedded
    window happens to pass Luhn.
    """
    digits = re.sub(r"[ -]", "", numeric_run)
    return any(luhn_valid(digits[-length:]) for length in range(13, 20) if length <= len(digits))


def decode_for_scan(data: bytes) -> str:
    """Decode bytes for scanning without letting UTF-16/NUL padding hide patterns."""
    if b"\x00" in data:
        # UTF-16 (with or without BOM) interleaves NULs between ASCII characters.
        data = data.replace(b"\x00", b"")
    return data.decode("utf-8-sig", errors="replace")


def scan_text(text: str, rel_path: str) -> list[str]:
    """Scan a single text payload and return human-readable violation strings."""
    findings: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = HASH_LINE_RE.sub("", raw_line)
        scanned_run_ends: set[int] = set()
        for match in PAN_CANDIDATE_RE.finditer(line):
            # Also scan the full numeric run from the match start so a PAN that follows
            # other numeric fields (e.g. a date) is not truncated by the greedy match.
            # Runs sharing an end are suffixes of one another, so scan each only once.
            run = NUMERIC_RUN_RE.match(line, match.start())
            candidates = [match.group(0)]
            if run and run.end() not in scanned_run_ends:
                scanned_run_ends.add(run.end())
                candidates.append(run.group(0))
            if any(_any_luhn_candidate(c) for c in candidates):
                findings.append(f"{rel_path}:{lineno}: possible Luhn-valid payment card number")
                break
        else:
            # Check for overlapping PANs in numeric runs longer than 19 digits,
            # but only if immediately preceded by a 4-digit year pattern (YYYY).
            # This targets date-prefixed sequences like YYYY-MM-DD + PAN.
            for run_match in NUMERIC_RUN_RE.finditer(line):
                run_text = run_match.group(0)
                digits_only = re.sub(r"[ -]", "", run_text)
                # Only check if >19 digits and starts with year-like pattern (19xx or 20xx).
                if len(digits_only) > 19:
                    year_prefix = int(digits_only[:4])
                    if 1900 <= year_prefix < 2100 and _any_overlapping_luhn(run_text):
                        msg = f"{rel_path}:{lineno}: possible Luhn-valid payment card number"
                        findings.append(msg)
                        break
        if SSN_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: possible US SSN pattern")
        if PRIVATE_PATH_RE.search(line):
            findings.append(f"{rel_path}:{lineno}: private local path or repo reference")
    return findings


IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        "mutants",
        "build",
        "dist",
    }
)


def list_tracked_files(root: Path) -> list[Path]:
    """Return all git-tracked files under root, or walk non-ignored dirs if git is absent."""
    if shutil.which("git") is None or not (root / ".git").exists():
        found: list[Path] = []
        for path in sorted(root.rglob("*")):
            rel_parts = path.relative_to(root).parts
            if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in rel_parts):
                continue
            if path.is_file():
                found.append(path)
        return found
    proc = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
    )
    items = proc.stdout.decode("utf-8", errors="replace").split("\0")
    return [root / item for item in items if item]


def main(argv: Sequence[str] | None = None) -> int:
    """Run PII checks across tracked repository files."""
    parser = argparse.ArgumentParser(description="Fail-closed Zero-PII repository scanner.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args(argv)
    root = args.root.resolve()

    custom_literals: tuple[str, ...] = ()
    custom_regexes: tuple[re.Pattern[str], ...] = ()
    rules_env = os.environ.get(PII_RULES_FILE_ENV, "").strip()
    if rules_env:
        if "\x00" in rules_env:
            sys.stderr.write(f"PII CHECK FAILED: {PII_RULES_FILE_ENV} contains NUL byte\n")
            return 1
        rules_path = Path(os.path.expanduser(rules_env))
        try:
            custom_literals, custom_regexes = load_custom_pii_rules(rules_path)
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"PII CHECK FAILED: {exc}\n")
            return 1

    violations: list[str] = []
    for path in list_tracked_files(root):
        if path.suffix.lower() in EXCLUDED_SUFFIXES or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        # Fail closed: scan non-UTF-8 files too instead of skipping them.
        content = decode_for_scan(path.read_bytes())
        violations.extend(scan_text(content, rel))
        if custom_literals or custom_regexes:
            violations.extend(scan_custom_pii(content, rel, custom_literals, custom_regexes))

    if violations:
        for item in violations:
            sys.stderr.write(f"PII CHECK FAILED: {item}\n")
        return 1
    sys.stdout.write("OK: zero PII patterns detected.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
