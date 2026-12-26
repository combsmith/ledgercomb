"""Isolated Beancount validation, plugin refusal, and atomic staging rollback gate."""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ledgercomb._safe_io import (
    DIR_FD_SUPPORTED,
    PinnedDir,
    read_bounded_text,
    resolve_ledger_root,
)
from ledgercomb.exceptions import (
    ConfigurationError,
    InputLimitError,
    LedgerRollbackError,
    PluginRefusedError,
)
from ledgercomb.sanitizers import terminal_safe_text

STAGING_DIR_NAME = ".ledgercomb-staging"
MANIFEST_NAME = "manifest.json"
_DEFAULT_TIMEOUT_SECONDS = 60.0
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_REPORTED_ERRORS = 10
_MAX_SCAN_FILES = 2_000

_BACKUP_NAME_RE = re.compile(r"bak_[0-9]+\.bin")
_PLUGIN_LINE_RE = re.compile(r"^[ \t]*plugin\s+(.+)$")
_INCLUDE_LINE_RE = re.compile(r'^[ \t]*include\s+"((?:\\.|[^"\\])*)"')
_BEAN_ERROR_LINE_RE = re.compile(r"^(.+?):(\d+)(?::(\d+))?:\s*(.+)$")
_QUOTED_SUBJECT_RE = re.compile(r"'([^']+)'|\"([^\"]+)\"")
_LINE_COLON_RE = re.compile(r":\d+(?::\d+)?:")
_LINE_WORD_RE = re.compile(r"\bline\s+\d+\b", re.IGNORECASE)
_ABS_PATH_RE = re.compile(r"/[^\s:'\"<>]+")


@dataclass(frozen=True, slots=True)
class BeanCheckErrorIdentity:
    """Line-number-independent identity for a ``bean-check`` diagnostic."""

    rel_file: str
    error_kind: str
    subject: str
    normalized_message: str


@dataclass(frozen=True, slots=True)
class _StagedChange:
    rel_path: str
    parts: tuple[str, ...]
    existed: bool
    old_bytes: bytes | None
    new_bytes: bytes


def _parse_rel_ledger_path(raw: str) -> tuple[str, ...]:
    """Validate and split a relative POSIX path confined inside the ledger root."""
    if not isinstance(raw, str) or not raw:
        raise ConfigurationError(f"Invalid relative ledger path: {raw!r}")
    if "\x00" in raw or "\\" in raw or raw.startswith("/") or raw.endswith("/"):
        raise ConfigurationError(f"Unsafe relative ledger path: {raw!r}")
    parts = tuple(raw.split("/"))
    for part in parts:
        if not part or part in (".", ".."):
            raise ConfigurationError(f"Unsafe path segment in ledger path: {raw!r}")
    if parts[0] == STAGING_DIR_NAME:
        raise ConfigurationError(f"Refusing write inside staging directory: {raw!r}")
    return parts


def _unescape_bean_string(raw: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = raw[idx + 1]
            out.append(nxt)
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _check_no_symlink_chain(resolved_root: Path, parts: tuple[str, ...]) -> None:
    """Raise ``ConfigurationError`` if any existing segment under root is a symlink."""
    cur = resolved_root
    for part in parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ConfigurationError(f"Cannot inspect path {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ConfigurationError(f"Refusing symlink inside ledger root: {part!r}")


def _open_parent_pinned_dir(
    resolved_root: Path,
    parts: tuple[str, ...],
    *,
    create: bool,
) -> PinnedDir:
    """Open a ``PinnedDir`` for the parent directory of ``parts`` under ``resolved_root``."""
    _check_no_symlink_chain(resolved_root, parts[:-1])
    target_dir = resolved_root
    for seg in parts[:-1]:
        target_dir = target_dir / seg
    try:
        return PinnedDir(target_dir, create=create)
    except (OSError, ValueError) as exc:
        raise ConfigurationError(
            f"Cannot open ledger directory {terminal_safe_text(target_dir)}: "
            f"{terminal_safe_text(exc)}"
        ) from exc


def _resolve_include_rel(
    resolved_root: Path,
    current_rel: str,
    raw_include: str,
) -> str:
    """Resolve an ``include`` target relative to the current file and verify root confinement."""
    if not raw_include or "\x00" in raw_include or "\\" in raw_include:
        raise ConfigurationError(
            f"Unsafe include target in {terminal_safe_text(current_rel)}: "
            f"{terminal_safe_text(raw_include)!r}"
        )
    if any(ch in raw_include for ch in "*?[]"):
        raise ConfigurationError("Glob patterns in Beancount include directives are forbidden")
    if os.path.isabs(raw_include):
        raise ConfigurationError(
            f"Absolute include path is forbidden in {terminal_safe_text(current_rel)}: "
            f"{terminal_safe_text(raw_include)!r}"
        )
    current_dir = os.path.dirname(current_rel)
    joined = (
        os.path.normpath(os.path.join(current_dir, raw_include))
        if current_dir
        else (os.path.normpath(raw_include))
    )
    posix_joined = joined.replace(os.sep, "/")
    parts = _parse_rel_ledger_path(posix_joined)
    candidate_abs = os.path.normpath(str(resolved_root.joinpath(*parts)))
    try:
        Path(candidate_abs).relative_to(resolved_root)
    except ValueError as exc:
        raise ConfigurationError(
            f"Include target escapes ledger root in {terminal_safe_text(current_rel)}: "
            f"{terminal_safe_text(raw_include)!r}"
        ) from exc
    _check_no_symlink_chain(resolved_root, parts)
    return "/".join(parts)


def _walk_disk_bean_files(resolved_root: Path) -> list[str]:
    """Return sorted relative POSIX paths for existing ``.bean`` files, refusing symlinks."""
    if not os.path.exists(resolved_root):
        return []
    found: list[str] = []
    stack: list[tuple[Path, str]] = [(resolved_root, "")]
    while stack:
        current_dir, prefix = stack.pop()
        try:
            entries = sorted(os.scandir(current_dir), key=lambda e: e.name)
        except OSError as exc:
            raise ConfigurationError(f"Cannot scan ledger directory {current_dir}: {exc}") from exc
        for entry in entries:
            if entry.name == STAGING_DIR_NAME:
                continue
            rel = f"{prefix}/{entry.name}" if prefix else entry.name
            if entry.is_symlink():
                if entry.name.endswith(".bean"):
                    raise ConfigurationError(
                        f"Refusing symlinked Beancount file: {terminal_safe_text(rel)}"
                    )
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append((current_dir / entry.name, rel))
            elif entry.name.endswith(".bean") and entry.is_file(follow_symlinks=False):
                found.append(rel)
                if len(found) > _MAX_SCAN_FILES:
                    raise ConfigurationError("Ledger exceeds maximum scannable .bean file count")
    return sorted(found)


def _load_candidate_map(
    resolved_root: Path,
    candidate_texts: Mapping[str, str] | None,
) -> dict[str, str]:
    normalized: dict[str, str] = {}
    if not candidate_texts:
        return normalized
    for raw_key, text in candidate_texts.items():
        parts = _parse_rel_ledger_path(raw_key)
        _check_no_symlink_chain(resolved_root, parts)
        normalized["/".join(parts)] = text
    return normalized


def scan_for_beancount_plugins(
    ledger_root: Path,
    candidate_texts: Mapping[str, str] | None = None,
) -> list[str]:
    """Scan disk and candidate ``.bean`` files (following safe includes) for ``plugin`` lines."""
    resolved_root = resolve_ledger_root(ledger_root)
    overrides = _load_candidate_map(resolved_root, candidate_texts)
    disk_files = _walk_disk_bean_files(resolved_root)

    queue: list[str] = sorted(set(disk_files) | {k for k in overrides if k.endswith(".bean")})
    visited: set[str] = set()
    plugins: set[str] = set()

    while queue:
        rel = queue.pop(0)
        if rel in visited:
            continue
        if len(visited) >= _MAX_SCAN_FILES:
            raise ConfigurationError("Ledger include graph exceeds maximum scannable file count")
        visited.add(rel)

        if rel in overrides:
            text = overrides[rel]
        else:
            parts = _parse_rel_ledger_path(rel)
            _check_no_symlink_chain(resolved_root, parts)
            file_path = resolved_root.joinpath(*parts)
            if not os.path.exists(file_path):
                continue
            try:
                text = read_bounded_text(file_path)
            except InputLimitError as exc:
                raise ConfigurationError(
                    f"Cannot read ledger file {terminal_safe_text(rel)}: {terminal_safe_text(exc)}"
                ) from exc

        text = text.lstrip("\ufeff")
        for line in text.splitlines():
            stripped = line.lstrip()
            if not stripped or stripped.startswith(";") or stripped.startswith("*"):
                continue
            plugin_match = _PLUGIN_LINE_RE.match(line)
            if plugin_match:
                spec = terminal_safe_text(plugin_match.group(1))
                plugins.add(f"{rel}: plugin {spec}")
                continue
            include_match = _INCLUDE_LINE_RE.match(line)
            if include_match:
                raw_inc = _unescape_bean_string(include_match.group(1))
                inc_rel = _resolve_include_rel(resolved_root, rel, raw_inc)
                if inc_rel not in visited:
                    queue.append(inc_rel)

    return sorted(plugins)


def _remove_staging_dir(resolved_root: Path, staging_dir: PinnedDir) -> None:
    """Remove all files inside ``.ledgercomb-staging`` and remove the staging directory itself."""
    for entry_name in staging_dir.list_entries():
        staging_dir.unlink(entry_name, missing_ok=True)
    staging_dir._fsync()
    staging_dir.close()
    if DIR_FD_SUPPORTED:
        with PinnedDir(resolved_root) as root_pdir:
            if root_pdir.fd is not None:
                with contextlib.suppress(FileNotFoundError):
                    os.rmdir(STAGING_DIR_NAME, dir_fd=root_pdir.fd)
            else:
                with contextlib.suppress(FileNotFoundError):
                    os.rmdir(resolved_root / STAGING_DIR_NAME)
            root_pdir._fsync()
    else:
        with contextlib.suppress(FileNotFoundError):
            os.rmdir(resolved_root / STAGING_DIR_NAME)
        with PinnedDir(resolved_root) as root_pdir:
            root_pdir._fsync()


def _parse_manifest(raw_bytes: bytes) -> list[tuple[str, tuple[str, ...], bool, str]]:
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigurationError(f"Corrupt staging manifest: {terminal_safe_text(exc)}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), list):
        raise ConfigurationError("Staging manifest must be an object with a 'files' list")
    parsed: list[tuple[str, tuple[str, ...], bool, str]] = []
    for item in payload["files"]:
        if not isinstance(item, dict):
            raise ConfigurationError("Staging manifest entry must be an object")
        rel_path = item.get("rel_path")
        existed = item.get("existed")
        backup_name = item.get("backup_name", "")
        if not isinstance(rel_path, str):
            raise ConfigurationError("Staging manifest 'rel_path' must be a string")
        parts = _parse_rel_ledger_path(rel_path)
        if not isinstance(existed, bool):
            raise ConfigurationError("Staging manifest 'existed' must be a bool")
        if existed:
            if not isinstance(backup_name, str) or not _BACKUP_NAME_RE.fullmatch(backup_name):
                raise ConfigurationError(
                    f"Staging manifest has unsafe backup_name: {backup_name!r}"
                )
        elif not isinstance(backup_name, str):
            raise ConfigurationError("Staging manifest 'backup_name' must be a string")
        parsed.append(("/".join(parts), parts, existed, backup_name))
    return parsed


def recover_interrupted_staging(ledger_root: Path) -> bool:
    """Restore backed-up files and clean up ``.ledgercomb-staging`` if a manifest exists."""
    resolved_root = resolve_ledger_root(ledger_root)
    staging_path = resolved_root / STAGING_DIR_NAME
    try:
        st = os.lstat(staging_path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ConfigurationError(f"Staging path is not a regular directory: {staging_path}")

    with PinnedDir(staging_path) as staging_dir:
        entry_names = staging_dir.list_entries()
        if MANIFEST_NAME not in entry_names:
            if all(_BACKUP_NAME_RE.fullmatch(name) for name in entry_names):
                _remove_staging_dir(resolved_root, staging_dir)
                return True
            return False
        manifest_bytes = staging_dir.open_bytes(MANIFEST_NAME, limit=_MAX_MANIFEST_BYTES)
        entries = _parse_manifest(manifest_bytes)

        for _rel_path, parts, existed, backup_name in entries:
            if existed:
                backup_bytes = staging_dir.open_bytes(backup_name)
                with _open_parent_pinned_dir(resolved_root, parts, create=True) as parent:
                    parent.write_atomic_bytes(parts[-1], backup_bytes, mode=0o600)
            else:
                try:
                    _check_no_symlink_chain(resolved_root, parts)
                    with _open_parent_pinned_dir(resolved_root, parts, create=False) as parent:
                        parent.unlink(parts[-1], missing_ok=True)
                        parent._fsync()
                except FileNotFoundError:
                    continue

        _remove_staging_dir(resolved_root, staging_dir)
    return True


def _normalize_error_path(raw_file: str, resolved_root: Path, ledger_root: Path) -> str:
    cleaned = terminal_safe_text(raw_file)
    if not cleaned:
        return "<unknown>"
    if cleaned.startswith("<") and cleaned.endswith(">"):
        return cleaned
    for base in (resolved_root, ledger_root):
        base_str = str(base).rstrip("/")
        if base_str and cleaned.startswith(base_str + "/"):
            return cleaned[len(base_str) + 1 :]
    try:
        real_candidate = os.path.realpath(cleaned)
        rel = Path(real_candidate).relative_to(resolved_root)
        return rel.as_posix()
    except (OSError, ValueError):
        pass
    if os.path.isabs(cleaned):
        return f"<PATH>/{os.path.basename(cleaned)}"
    return cleaned.replace("\\", "/")


def _extract_error_kind(message: str) -> str:
    if not message:
        return "bean_check_error"
    head = message.split(":", 1)[0].strip()
    head = head.split(" for ", 1)[0].strip()
    head = head.split(",", 1)[0].strip()
    if not head:
        head = message
    return terminal_safe_text(head)[:80]


def _normalize_error_message(message: str, resolved_root: Path, ledger_root: Path) -> str:
    norm = terminal_safe_text(message)
    for base in (str(resolved_root), str(ledger_root)):
        if base:
            norm = norm.replace(base, "<ROOT>")
    norm = _LINE_COLON_RE.sub(":<LINE>:", norm)
    norm = _LINE_WORD_RE.sub("line <LINE>", norm)
    norm = _ABS_PATH_RE.sub(
        lambda m: (
            f"<PATH>/{m.group(0).rsplit('/', 1)[-1]}" if m.group(0).count("/") >= 2 else m.group(0)
        ),
        norm,
    )
    return norm[:240]


def parse_bean_check_output(output: str, ledger_root: Path) -> tuple[BeanCheckErrorIdentity, ...]:
    """Parse ``bean-check`` output into sorted, line-number-stripped error identities."""
    resolved_root = resolve_ledger_root(ledger_root)
    identities: set[BeanCheckErrorIdentity] = set()
    for line in output.splitlines():
        if not line or line[:1].isspace():
            continue
        match = _BEAN_ERROR_LINE_RE.match(line)
        if not match:
            continue
        raw_file, _line_no, _col_no, raw_msg = match.groups()
        rel_file = _normalize_error_path(raw_file, resolved_root, ledger_root)
        msg_clean = terminal_safe_text(raw_msg)
        error_kind = _extract_error_kind(msg_clean)
        subj_match = _QUOTED_SUBJECT_RE.search(msg_clean)
        subject = terminal_safe_text(
            subj_match.group(1) or subj_match.group(2) if subj_match else ""
        )
        normalized_message = _normalize_error_message(msg_clean, resolved_root, ledger_root)
        identities.add(
            BeanCheckErrorIdentity(
                rel_file=rel_file,
                error_kind=error_kind,
                subject=subject,
                normalized_message=normalized_message,
            )
        )
    return tuple(
        sorted(
            identities,
            key=lambda e: (e.rel_file, e.error_kind, e.subject, e.normalized_message),
        )
    )


def _resolve_bean_check_executable(bean_check_executable: str | None) -> str:
    candidate = bean_check_executable if bean_check_executable is not None else "bean-check"
    if not candidate or "\x00" in candidate:
        raise ConfigurationError("bean-check executable not found")
    if os.sep in candidate:
        if not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
            raise ConfigurationError(f"bean-check executable not found: {candidate}")
        return candidate
    resolved = shutil.which(candidate)
    if resolved is None:
        raise ConfigurationError("bean-check executable not found")
    return resolved


def _resolve_entry_bean_path(entry_bean: Path, resolved_root: Path) -> Path:
    raw = str(entry_bean)
    if not raw or "\x00" in raw or ".." in entry_bean.parts:
        raise ConfigurationError(f"Invalid entry bean path: {entry_bean!r}")
    if entry_bean.is_absolute():
        abs_entry = Path(os.path.abspath(raw))
        try:
            rel_parts = abs_entry.relative_to(resolved_root).parts
        except ValueError as exc:
            raise ConfigurationError(
                f"Entry bean path escapes ledger root: {terminal_safe_text(entry_bean)}"
            ) from exc
    else:
        rel_parts = _parse_rel_ledger_path(entry_bean.as_posix())
    if not rel_parts:
        raise ConfigurationError(f"Invalid entry bean path: {entry_bean!r}")
    _check_no_symlink_chain(resolved_root, rel_parts)
    return resolved_root.joinpath(*rel_parts)


def run_isolated_bean_check(
    entry_bean: Path,
    *,
    ledger_root: Path,
    allow_beancount_plugins: bool = False,
    bean_check_executable: str | None = None,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
) -> tuple[BeanCheckErrorIdentity, ...]:
    """Run ``bean-check`` in a secret-free minimal environment with plugin refusal."""
    if isinstance(timeout_seconds, bool) or not math.isfinite(timeout_seconds):
        raise ConfigurationError(f"Invalid timeout_seconds: {timeout_seconds!r}")
    if timeout_seconds <= 0:
        raise ConfigurationError(f"timeout_seconds must be positive: {timeout_seconds!r}")

    resolved_root = resolve_ledger_root(ledger_root)
    entry_path = _resolve_entry_bean_path(entry_bean, resolved_root)
    plugins = scan_for_beancount_plugins(resolved_root)
    if plugins and not allow_beancount_plugins:
        joined = "; ".join(plugins[:5])
        raise PluginRefusedError(
            f"Refusing Beancount plugin directive(s) without explicit opt-in: {joined}"
        )
    exe = _resolve_bean_check_executable(bean_check_executable)

    with tempfile.TemporaryDirectory(prefix="ledgercomb-bc-home-") as tmp_home:
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": tmp_home,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        try:
            proc = subprocess.run(  # noqa: S603
                [exe, str(entry_path)],
                env=clean_env,
                cwd=str(resolved_root),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise LedgerRollbackError(
                f"Isolated bean-check execution failed: {terminal_safe_text(exc)}"
            ) from exc

    if proc.returncode == 0:
        return ()
    combined = f"{proc.stderr}\n{proc.stdout}".strip()
    parsed = parse_bean_check_output(combined, resolved_root)
    if parsed:
        return parsed
    return (
        BeanCheckErrorIdentity(
            rel_file="<unknown>",
            error_kind="bean_check_failure",
            subject="",
            normalized_message=terminal_safe_text(combined)[:200],
        ),
    )


def _inspect_staged_changes(
    resolved_root: Path,
    staged_files: Mapping[str, bytes],
) -> tuple[list[_StagedChange], dict[str, str]]:
    seen_rel: set[str] = set()
    changes: list[_StagedChange] = []
    candidate_texts: dict[str, str] = {}

    for raw_key, new_bytes in sorted(staged_files.items()):
        parts = _parse_rel_ledger_path(raw_key)
        rel_path = "/".join(parts)
        if rel_path in seen_rel:
            raise ConfigurationError(f"Duplicate staged file path: {rel_path!r}")
        if not isinstance(new_bytes, bytes):
            raise ConfigurationError(f"Staged content for {rel_path!r} must be bytes")
        seen_rel.add(rel_path)
        _check_no_symlink_chain(resolved_root, parts)
        if rel_path.endswith(".bean"):
            candidate_texts[rel_path] = new_bytes.decode("utf-8", errors="replace")

        existed = False
        old_bytes: bytes | None = None
        try:
            with _open_parent_pinned_dir(resolved_root, parts, create=False) as parent:
                old_bytes = parent.open_bytes(parts[-1])
                existed = True
        except FileNotFoundError:
            existed = False
        except InputLimitError as exc:
            raise ConfigurationError(
                f"Refusing unsafe existing ledger file {rel_path!r}: {terminal_safe_text(exc)}"
            ) from exc

        if not existed or old_bytes != new_bytes:
            changes.append(
                _StagedChange(
                    rel_path=rel_path,
                    parts=parts,
                    existed=existed,
                    old_bytes=old_bytes,
                    new_bytes=new_bytes,
                )
            )

    return changes, candidate_texts


def _format_rollback_error(new_errors: list[BeanCheckErrorIdentity]) -> str:
    summary = "; ".join(
        f"{err.rel_file} [{err.error_kind}] {err.normalized_message}"
        for err in new_errors[:_MAX_REPORTED_ERRORS]
    )
    remaining = len(new_errors) - _MAX_REPORTED_ERRORS
    suffix = f" (+{remaining} more)" if remaining > 0 else ""
    return f"Ledger rolled back after {len(new_errors)} new bean-check error(s): {summary}{suffix}"


def _write_staging_backups(resolved_root: Path, changes: list[_StagedChange]) -> None:
    staging_path = resolved_root / STAGING_DIR_NAME
    manifest_entries: list[dict[str, object]] = []
    with PinnedDir(staging_path, create=True) as staging_dir:
        try:
            for idx, change in enumerate(changes):
                backup_name = ""
                if change.existed and change.old_bytes is not None:
                    backup_name = f"bak_{idx}.bin"
                    staging_dir.write_atomic_bytes(backup_name, change.old_bytes, mode=0o600)
                manifest_entries.append(
                    {
                        "rel_path": change.rel_path,
                        "existed": change.existed,
                        "backup_name": backup_name,
                    }
                )
            manifest_bytes = json.dumps(
                {"files": manifest_entries},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            staging_dir.write_atomic_bytes(MANIFEST_NAME, manifest_bytes, mode=0o600)
        except BaseException:
            _remove_staging_dir(resolved_root, staging_dir)
            raise


def atomic_validated_commit(
    ledger_root: Path,
    staged_files: Mapping[str, bytes],
    *,
    entry_filename: str = "main.bean",
    validate_with_bean_check: bool = True,
    allow_beancount_plugins: bool = False,
    bean_check_executable: str | None = None,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
    on_commit_cursors: Callable[[], None] | None = None,
) -> list[str]:
    """Commit staged ledger files atomically with isolated ``bean-check`` rollback protection.

    ``on_commit_cursors``, when provided, is invoked only after validation succeeds and the
    staging backup has been cleared. Callers should commit cursors atomically inside the
    callback.
    """
    entry_parts = _parse_rel_ledger_path(entry_filename)
    resolved_root = resolve_ledger_root(ledger_root)
    with PinnedDir(resolved_root, create=True):
        pass
    recover_interrupted_staging(resolved_root)

    changes, candidate_texts = _inspect_staged_changes(resolved_root, staged_files)
    plugins = scan_for_beancount_plugins(resolved_root, candidate_texts)
    if plugins and not allow_beancount_plugins:
        joined = "; ".join(plugins[:5])
        raise PluginRefusedError(
            f"Refusing Beancount plugin directive(s) without explicit opt-in: {joined}"
        )

    if not changes:
        if on_commit_cursors is not None:
            on_commit_cursors()
        return []

    entry_path = resolved_root.joinpath(*entry_parts)
    entry_rel = entry_parts[0] if len(entry_parts) == 1 else "/".join(entry_parts)
    entry_will_exist = entry_rel in candidate_texts or (
        entry_path.is_file() and not entry_path.is_symlink()
    )
    if validate_with_bean_check and not entry_will_exist:
        raise ConfigurationError(
            f"Entry file {entry_filename!r} is missing and required for bean-check validation"
        )
    baseline_errors: tuple[BeanCheckErrorIdentity, ...] = ()
    if validate_with_bean_check and entry_path.is_file() and not entry_path.is_symlink():
        baseline_errors = run_isolated_bean_check(
            entry_path,
            ledger_root=resolved_root,
            allow_beancount_plugins=allow_beancount_plugins,
            bean_check_executable=bean_check_executable,
            timeout_seconds=timeout_seconds,
        )

    _write_staging_backups(resolved_root, changes)

    rolled_back = False
    try:
        for change in changes:
            with _open_parent_pinned_dir(resolved_root, change.parts, create=True) as parent:
                parent.write_atomic_bytes(change.parts[-1], change.new_bytes, mode=0o600)

        if validate_with_bean_check and entry_path.is_file() and not entry_path.is_symlink():
            post_errors = run_isolated_bean_check(
                entry_path,
                ledger_root=resolved_root,
                allow_beancount_plugins=allow_beancount_plugins,
                bean_check_executable=bean_check_executable,
                timeout_seconds=timeout_seconds,
            )
            new_errors = sorted(
                set(post_errors) - set(baseline_errors),
                key=lambda e: (e.rel_file, e.error_kind, e.subject, e.normalized_message),
            )
            if new_errors:
                recover_interrupted_staging(resolved_root)
                rolled_back = True
                raise LedgerRollbackError(_format_rollback_error(new_errors))
    except BaseException:
        if not rolled_back:
            recover_interrupted_staging(resolved_root)
        raise

    with PinnedDir(resolved_root / STAGING_DIR_NAME) as staging_dir:
        _remove_staging_dir(resolved_root, staging_dir)

    if on_commit_cursors is not None:
        on_commit_cursors()

    return sorted(change.rel_path for change in changes)


__all__ = [
    "BeanCheckErrorIdentity",
    "MANIFEST_NAME",
    "STAGING_DIR_NAME",
    "atomic_validated_commit",
    "parse_bean_check_output",
    "recover_interrupted_staging",
    "run_isolated_bean_check",
    "scan_for_beancount_plugins",
]
