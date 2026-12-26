"""Safe file I/O, bounded readers, YAML guards, and DNS-pinned SSRF-resistant HTTP helpers."""

from __future__ import annotations

import base64
import contextlib
import errno
import http.client
import io
import ipaddress
import os
import socket
import ssl
import stat
import urllib.parse
import urllib.request
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any, NoReturn

import yaml

from ledgercomb.exceptions import ConfigurationError, InputLimitError, UnsafeEndpointError
from ledgercomb.sanitizers import redact_secrets

MAX_LINE_BYTES_ENV = "LEDGERCOMB_MAX_LINE_BYTES"
MAX_DOCUMENT_BYTES_ENV = "LEDGERCOMB_MAX_DOCUMENT_BYTES"

DEFAULT_MAX_LINE_BYTES = 1 << 20  # 1 MiB
DEFAULT_MAX_DOCUMENT_BYTES = 128 << 20  # 128 MiB
DEFAULT_MAX_YAML_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_YAML_DEPTH = 32
DEFAULT_MAX_YAML_NODES = 5_000

_CHUNK_BYTES = 65_536

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

DIR_FD_SUPPORTED = (
    bool(_O_NOFOLLOW and _O_DIRECTORY)
    and all(fn in os.supports_dir_fd for fn in (os.open, os.mkdir, os.rename, os.unlink, os.stat))
    and os.listdir in os.supports_fd
)

_SYMLINK_ERRNOS = frozenset({errno.ELOOP, errno.EMLINK, errno.ENOTDIR})

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA_NET = ipaddress.ip_network("fc00::/7")
_NAT64_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
_SIXTOFOUR_NET = ipaddress.ip_network("2002::/16")


def _env_limit(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}") from exc
    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {raw!r}")
    return value


def _check_positive_int(value: int, name: str) -> int:
    if isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def max_line_bytes() -> int:
    """Return configured maximum byte length for a single line."""
    return _env_limit(MAX_LINE_BYTES_ENV, DEFAULT_MAX_LINE_BYTES)


def max_document_bytes() -> int:
    """Return configured maximum byte length for a document or HTTP response."""
    return _env_limit(MAX_DOCUMENT_BYTES_ENV, DEFAULT_MAX_DOCUMENT_BYTES)


def resolve_ledger_root(path: Path) -> Path:
    """Resolve the configured ledger root once so symlinked ancestors work safely.

    Rejects empty paths, NUL bytes, and '..' traversal segments. Any symlinked
    child inside the returned directory remains blocked by PinnedDir/O_NOFOLLOW.
    """
    raw = str(path)
    if not raw or "\x00" in raw:
        raise ConfigurationError(f"Invalid ledger root path: {path!r}")
    if ".." in Path(raw).parts:
        raise ConfigurationError(f"Path traversal ('..') is forbidden: {path!r}")
    return Path(os.path.realpath(raw))


def _check_name(name: str) -> None:
    if not name or name in (".", "..") or "/" in name or os.sep in name or "\x00" in name:
        raise ValueError(f"Invalid path component: {name!r}")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError(errno.EIO, "Short write to file descriptor")
        written += count


def _fsync_path_dir(path: Path) -> None:
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _open_dir_at(parent_fd: int, name: str, create: bool, display: Path) -> int:
    flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"Refusing symlink or non-directory component: {display}") from exc
        raise
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in _SYMLINK_ERRNOS:
            raise ValueError(f"Refusing symlink or non-directory component: {display}") from exc
        raise


def _open_pinned_fd(path: Path, create: bool) -> int:
    abs_path = Path(os.path.abspath(str(path)))
    parts = abs_path.parts
    if not parts:
        raise ValueError(f"Empty path: {path}")
    fd = os.open(parts[0], os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    cur = Path(parts[0])
    try:
        for part in parts[1:]:
            cur = cur / part
            nxt = _open_dir_at(fd, part, create, cur)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


class PinnedDir:
    """Directory handle anchored via dir_fd/O_NOFOLLOW to prevent path-swap TOCTOU races."""

    def __init__(self, path: Path, *, create: bool = False) -> None:
        raw = str(path)
        if not raw or "\x00" in raw or ".." in Path(raw).parts:
            raise ValueError(f"Unsafe directory path: {path!r}")
        self.path = Path(os.path.abspath(raw))
        if DIR_FD_SUPPORTED:
            self.fd: int | None = _open_pinned_fd(self.path, create)
            self._identity: tuple[int, int] | None = None
        else:
            self.fd = None
            if create:
                self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(self.path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing symlink or non-directory: {self.path}")
            self._identity = (st.st_dev, st.st_ino)

    def __enter__(self) -> PinnedDir:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying directory descriptor."""
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def _target(self, name: str) -> str:
        if self.fd is not None:
            return name
        st = os.lstat(self.path)
        if stat.S_ISLNK(st.st_mode) or (st.st_dev, st.st_ino) != self._identity:
            raise ValueError(f"Directory identity changed: {self.path}")
        return str(self.path / name)

    def _dir_kw(self) -> dict[str, int]:
        return {"dir_fd": self.fd} if self.fd is not None else {}

    def _fsync(self) -> None:
        if self.fd is not None:
            os.fsync(self.fd)
        else:
            self._target(".")
            _fsync_path_dir(self.path)

    def _refuse_symlink_target(self, name: str) -> None:
        try:
            st = os.lstat(self._target(name), **self._dir_kw())
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink target: {self.path / name}")

    def _discard(self, name: str) -> None:
        with contextlib.suppress(OSError, ValueError):
            os.unlink(self._target(name), **self._dir_kw())

    def open_bytes(self, name: str, *, limit: int | None = None) -> bytes:
        """Read regular file name inside this pinned directory up to limit bytes."""
        _check_name(name)
        cap = max_document_bytes() if limit is None else _check_positive_int(limit, "limit")
        flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK
        try:
            fd = os.open(self._target(name), flags, **self._dir_kw())
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InputLimitError(f"Refusing symlink file: {self.path / name}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InputLimitError(f"Refusing non-regular file: {self.path / name}")
            if _O_NONBLOCK:
                os.set_blocking(fd, True)
            if st.st_size > cap:
                raise InputLimitError(f"{self.path / name} exceeds {cap} bytes")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, min(_CHUNK_BYTES, cap - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise InputLimitError(f"{self.path / name} exceeds {cap} bytes")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def write_atomic_bytes(
        self,
        name: str,
        data: bytes,
        *,
        mode: int = 0o600,
    ) -> Path:
        """Atomically write bytes to name via sibling temp file, fsync, replace, and dir fsync."""
        _check_name(name)
        self._refuse_symlink_target(name)
        tmp_name = f".{name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        fd = os.open(self._target(tmp_name), flags, mode, **self._dir_kw())
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
            _write_all(fd, data)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            self._discard(tmp_name)
            raise
        os.close(fd)
        try:
            if self.fd is not None:
                os.replace(tmp_name, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
            else:
                os.replace(self._target(tmp_name), self._target(name))
        except BaseException:
            self._discard(tmp_name)
            raise
        self._fsync()
        return self.path / name

    def unlink(self, name: str, *, missing_ok: bool = False) -> None:
        """Unlink name inside this pinned directory."""
        _check_name(name)
        try:
            os.unlink(self._target(name), **self._dir_kw())
        except FileNotFoundError:
            if not missing_ok:
                raise

    def list_entries(self) -> list[str]:
        """Return sorted directory entry names inside this pinned directory."""
        if self.fd is not None:
            return sorted(os.listdir(self.fd))
        self._target(".")
        return sorted(os.listdir(self.path))


def read_bounded_bytes(path: Path, limit: int | None = None) -> bytes:
    """Read a regular file up to limit bytes via PinnedDir parent-FD confinement."""
    raw = str(path)
    if not raw or "\x00" in raw or ".." in path.parts or not path.name:
        raise InputLimitError(f"Unsafe file path: {path!r}")
    abs_path = Path(os.path.abspath(raw))
    if os.path.islink(abs_path):
        raise InputLimitError(f"Refusing symlink file: {path}")
    if not abs_path.name:
        raise InputLimitError(f"Refusing directory root: {path}")
    with PinnedDir(abs_path.parent) as pdir:
        return pdir.open_bytes(abs_path.name, limit=limit)


def read_bounded_text(path: Path, limit: int | None = None) -> str:
    """Read a regular UTF-8 file up to limit bytes, replacing invalid bytes safely."""
    return read_bounded_bytes(path, limit=limit).decode("utf-8", errors="replace")


def read_bounded_lines(
    stream: io.BufferedIOBase | IO[bytes],
    limit: int | None = None,
) -> Iterator[bytes]:
    """Yield lines from a binary stream, raising InputLimitError if any line exceeds limit."""
    cap = max_line_bytes() if limit is None else _check_positive_int(limit, "limit")
    while True:
        line = stream.readline(cap + 1)
        if not line:
            break
        if len(line) > cap:
            raise InputLimitError(f"Input line exceeds {cap} bytes ({MAX_LINE_BYTES_ENV})")
        yield line


def read_bounded_response(resp: Any, limit: int | None = None) -> bytes:
    """Read an HTTP response stream in 64 KiB chunks enforcing a strict byte ceiling."""
    cap = max_document_bytes() if limit is None else _check_positive_int(limit, "limit")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(_CHUNK_BYTES, cap - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise InputLimitError(f"HTTP response exceeds {cap} bytes ({MAX_DOCUMENT_BYTES_ENV})")
        chunks.append(chunk)
    return b"".join(chunks)


def preflight_writable_dir(target_dir: Path) -> None:
    """Ensure target_dir exists (0o700) and supports atomic file creation and fsync.

    Run this before consuming single-use setup tokens so disk/permission errors fail fast.
    """
    with PinnedDir(target_dir, create=True) as pdir:
        probe_name = f".preflight.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
        fd = os.open(pdir._target(probe_name), flags, 0o600, **pdir._dir_kw())
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            _write_all(fd, b"ok")
            os.fsync(fd)
        finally:
            os.close(fd)
            pdir.unlink(probe_name, missing_ok=True)
        pdir._fsync()


def atomic_write_0600(target: Path, data: bytes) -> None:
    """Atomically write data to target with mode 0o600, fsyncing file and parent dir."""
    raw = str(target)
    if not raw or "\x00" in raw or ".." in target.parts or not target.name:
        raise ValueError(f"Unsafe target path: {target!r}")
    abs_path = Path(os.path.abspath(raw))
    if not abs_path.name:
        raise ValueError(f"Refusing directory root: {target}")
    if os.path.islink(abs_path):
        raise ValueError(f"Refusing symlink target: {target}")
    with PinnedDir(abs_path.parent) as pdir:
        pdir.write_atomic_bytes(abs_path.name, data, mode=0o600)


def _validate_yaml_structure(data: Any, *, max_depth: int, max_nodes: int) -> None:
    stack: list[tuple[Any, int, bool]] = [(data, 0, False)]
    active_ids: set[int] = set()
    nodes = 0
    while stack:
        value, depth, exiting = stack.pop()
        if exiting:
            active_ids.remove(id(value))
            continue
        if depth > max_depth:
            raise InputLimitError(f"YAML nesting depth exceeds {max_depth}")
        nodes += 1
        if nodes > max_nodes:
            raise InputLimitError(f"YAML node count exceeds {max_nodes}")
        if isinstance(value, dict):
            obj_id = id(value)
            if obj_id in active_ids:
                raise InputLimitError("YAML document contains a cyclic alias")
            active_ids.add(obj_id)
            stack.append((value, depth, True))
            for key, item in value.items():
                stack.append((item, depth + 1, False))
                stack.append((key, depth + 1, False))
        elif isinstance(value, list | tuple | set | frozenset):
            obj_id = id(value)
            if obj_id in active_ids:
                raise InputLimitError("YAML document contains a cyclic alias")
            active_ids.add(obj_id)
            stack.append((value, depth, True))
            for item in value:
                stack.append((item, depth + 1, False))


def load_bounded_yaml(
    source: Path | str | bytes,
    *,
    limit: int = DEFAULT_MAX_YAML_BYTES,
    max_depth: int = DEFAULT_MAX_YAML_DEPTH,
    max_nodes: int = DEFAULT_MAX_YAML_NODES,
) -> Any:
    """Parse YAML via safe_load enforcing byte, nesting-depth, cycle, and node-count caps."""
    cap = _check_positive_int(limit, "limit")
    depth_cap = _check_positive_int(max_depth, "max_depth")
    node_cap = _check_positive_int(max_nodes, "max_nodes")
    if isinstance(source, Path):
        text = read_bounded_bytes(source, limit=cap).decode("utf-8")
    elif isinstance(source, bytes):
        if len(source) > cap:
            raise InputLimitError(f"YAML payload exceeds {cap} bytes")
        text = source.decode("utf-8")
    else:
        if len(source.encode("utf-8")) > cap:
            raise InputLimitError(f"YAML payload exceeds {cap} bytes")
        text = source
    data = yaml.safe_load(text)
    _validate_yaml_structure(data, max_depth=depth_cap, max_nodes=node_cap)
    return data


def _safe_port_value(parsed: urllib.parse.SplitResult) -> int | None:
    try:
        return parsed.port
    except ValueError:
        return None


def redact_url(raw_url: str) -> str:
    """Return URL with embedded userinfo and /claim/ tokens replaced for safe logging/errors."""
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.username is not None or parsed.password is not None:
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port = _safe_port_value(parsed)
        netloc = f"<REDACTED>@{host}:{port}" if port is not None else f"<REDACTED>@{host}"
        cleaned = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
    else:
        cleaned = raw_url
    return redact_secrets(cleaned)


def _parse_port(parsed: urllib.parse.SplitResult, scheme: str) -> int:
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeEndpointError(f"Invalid port in URL: {redact_url(parsed.geturl())}") from exc
    if port is not None:
        if port <= 0 or port > 65535:
            raise UnsafeEndpointError(f"Invalid port in URL: {redact_url(parsed.geturl())}")
        return port
    return 443 if scheme == "https" else 80


def extract_basic_auth_from_url(raw_url: str) -> tuple[str, str | None]:
    """Strip user:pass from a URL into an Authorization header value."""
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.username is None and parsed.password is None:
        return raw_url, None
    user = urllib.parse.unquote(parsed.username or "")
    password = urllib.parse.unquote(parsed.password or "")
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = _safe_port_value(parsed)
    netloc = f"{host}:{port}" if port is not None else host
    clean = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, ""))
    return clean, f"Basic {token}"


def _unwrap_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _is_disallowed_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    addr = _unwrap_ip(ip_obj)
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _CGNAT_NET or any(addr in net for net in _RFC1918_NETS)
    return addr in _ULA_NET or addr in _SIXTOFOUR_NET or any(addr in net for net in _NAT64_NETS)


def _is_disallowed_private_optin_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    addr = _unwrap_ip(ip_obj)
    return bool(addr.is_link_local or addr.is_multicast or addr.is_unspecified)


def _normalize_allowed_hosts(allowed_private_hosts: frozenset[str]) -> frozenset[str]:
    return frozenset(host.lower() for host in allowed_private_hosts)


def _getaddrinfo_or_raise(hostname: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeEndpointError(f"Cannot resolve host: {redact_secrets(hostname)}") from exc
    if not infos:
        raise UnsafeEndpointError(f"Cannot resolve host: {redact_secrets(hostname)}")
    return [str(info[4][0]) for info in infos]


def _resolve_and_validate_addresses(
    hostname: str,
    port: int,
    *,
    allow_private: bool,
) -> list[str]:
    if "%" in hostname:
        raise UnsafeEndpointError(
            f"IPv6 zone IDs in host are not supported: {redact_secrets(hostname)}"
        )
    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        raw_candidates = _getaddrinfo_or_raise(hostname, port)
    else:
        raw_candidates = [str(ip_literal)]

    validated: list[str] = []
    for raw_addr in raw_candidates:
        if "%" in raw_addr:
            raise UnsafeEndpointError(
                f"IPv6 zone IDs in resolved address are not supported: {redact_secrets(raw_addr)}"
            )
        resolved = ipaddress.ip_address(raw_addr)
        if allow_private:
            if _is_disallowed_private_optin_ip(resolved):
                raise UnsafeEndpointError(
                    f"Blocked unsafe resolved address for host {redact_secrets(hostname)}: "
                    f"{resolved}"
                )
        elif _is_disallowed_public_ip(resolved):
            raise UnsafeEndpointError(
                f"Blocked non-public resolved address for host {redact_secrets(hostname)}: "
                f"{resolved}"
            )
        validated.append(str(resolved))
    return validated


def validate_endpoint_url(
    raw_url: str,
    *,
    allowed_private_hosts: frozenset[str] = frozenset(),
    allow_credentials_in_url: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate scheme, port, credentials policy, and IP safety for outbound endpoints."""
    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise UnsafeEndpointError(f"Unsupported URL scheme: {scheme!r}")
    if (parsed.username is not None or parsed.password is not None) and not (
        allow_credentials_in_url
    ):
        raise UnsafeEndpointError(f"Credentials in URL are rejected for {redact_url(raw_url)}")
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeEndpointError(f"Missing hostname in URL: {redact_url(raw_url)}")
    if "%" in hostname:
        raise UnsafeEndpointError(
            f"IPv6 zone IDs in host are not supported: {redact_secrets(hostname)}"
        )
    allowed = _normalize_allowed_hosts(allowed_private_hosts)
    allow_private = hostname.lower() in allowed
    if scheme == "http" and not allow_private:
        raise UnsafeEndpointError(
            f"Plaintext HTTP is rejected unless explicitly allowed: {redact_url(raw_url)}"
        )
    port = _parse_port(parsed, scheme)
    if not allow_private and port != 443:
        raise UnsafeEndpointError(
            f"Non-443 port {port} is rejected for endpoint: {redact_url(raw_url)}"
        )
    if resolve_dns:
        _resolve_and_validate_addresses(hostname, port, allow_private=allow_private)
    return raw_url


def resolve_pinned_address(
    raw_url: str,
    *,
    allowed_private_hosts: frozenset[str] = frozenset(),
) -> str:
    """Validate raw_url and return one resolved IP to pin the TCP connection to."""
    validate_endpoint_url(
        raw_url,
        allowed_private_hosts=allowed_private_hosts,
        resolve_dns=False,
    )
    parsed = urllib.parse.urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or ""
    port = _parse_port(parsed, scheme)
    allow_private = hostname.lower() in _normalize_allowed_hosts(allowed_private_hosts)
    addrs = _resolve_and_validate_addresses(hostname, port, allow_private=allow_private)
    return addrs[0]


class _PinState:
    """Supplies a validated IP for connection pinning."""

    def __init__(
        self,
        initial_address: str | None,
        *,
        allowed_private_hosts: frozenset[str],
    ) -> None:
        self._initial_address = initial_address
        self._allowed_private_hosts = _normalize_allowed_hosts(allowed_private_hosts)

    def resolve_for(self, req: urllib.request.Request) -> str:
        if self._initial_address is not None:
            validate_endpoint_url(
                req.full_url,
                allowed_private_hosts=self._allowed_private_hosts,
                resolve_dns=False,
            )
            addr = self._initial_address
            self._initial_address = None
            return addr
        return resolve_pinned_address(
            req.full_url,
            allowed_private_hosts=self._allowed_private_hosts,
        )


class _RefuseAllRedirectsHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every HTTP 3xx redirect without following it."""

    def _refuse(self, fp: Any, code: int, headers: Any) -> NoReturn:
        if fp is not None:
            with contextlib.suppress(OSError):
                fp.close()
        location = ""
        if headers is not None and hasattr(headers, "get"):
            location = str(headers.get("location") or headers.get("uri") or "")
        detail = f" to {redact_url(location)}" if location else ""
        raise UnsafeEndpointError(f"Refusing HTTP {code} redirect{detail}")

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> NoReturn:
        del req, msg, headers
        if fp is not None:
            with contextlib.suppress(OSError):
                fp.close()
        raise UnsafeEndpointError(f"Refusing HTTP {code} redirect to {redact_url(newurl)}")

    def http_error_301(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> NoReturn:
        del req, msg
        self._refuse(fp, code, headers)

    def http_error_302(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> NoReturn:
        del req, msg
        self._refuse(fp, code, headers)

    def http_error_303(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> NoReturn:
        del req, msg
        self._refuse(fp, code, headers)

    def http_error_307(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> NoReturn:
        del req, msg
        self._refuse(fp, code, headers)

    def http_error_308(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> NoReturn:
        del req, msg
        self._refuse(fp, code, headers)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    pinned_address: str = ""
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self.pinned_address, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    pinned_address: str = ""
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        sock = socket.create_connection(
            (self.pinned_address, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            context: ssl.SSLContext | None = getattr(self, "_context", None)
            if context is None:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_default_certs()
            else:
                min_ver = context.minimum_version
                if not isinstance(min_ver, int) or min_ver < ssl.TLSVersion.TLSv1_2:
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.sock = context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, pin_state: _PinState) -> None:
        urllib.request.HTTPHandler.__init__(self)
        self._pin_state = pin_state

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        address = self._pin_state.resolve_for(req)

        class _Conn(_PinnedHTTPConnection):
            pinned_address = address

        return self.do_open(_Conn, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, pin_state: _PinState) -> None:
        urllib.request.HTTPSHandler.__init__(self)
        self._pin_state = pin_state

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        address = self._pin_state.resolve_for(req)

        class _Conn(_PinnedHTTPSConnection):
            pinned_address = address

        return self.do_open(_Conn, req, context=getattr(self, "_context", None))


class _RejectNonHttpHandler(
    urllib.request.FileHandler,
    urllib.request.FTPHandler,
    urllib.request.DataHandler,
):
    """Block file:, ftp:, and data: handlers on safe openers."""

    handler_order = 0

    def file_open(self, req: urllib.request.Request) -> NoReturn:
        del req
        raise UnsafeEndpointError("Unsupported URL scheme: 'file'")

    def ftp_open(self, req: urllib.request.Request) -> NoReturn:
        del req
        raise UnsafeEndpointError("Unsupported URL scheme: 'ftp'")

    def data_open(self, req: urllib.request.Request) -> NoReturn:
        del req
        raise UnsafeEndpointError("Unsupported URL scheme: 'data'")


def build_safe_opener(
    *,
    allowed_private_hosts: frozenset[str] = frozenset(),
    pinned_address: str | None = None,
    use_env_proxy: bool = False,
) -> urllib.request.OpenerDirector:
    """Create a urllib opener enforcing DNS pinning, TLS 1.2+, SSRF checks, and zero redirects."""
    pin_state = _PinState(pinned_address, allowed_private_hosts=allowed_private_hosts)
    proxy_handler = (
        urllib.request.ProxyHandler() if use_env_proxy else urllib.request.ProxyHandler({})
    )
    handlers: list[Any] = [
        proxy_handler,
        _RejectNonHttpHandler(),
        _RefuseAllRedirectsHandler(),
        _PinnedHTTPHandler(pin_state=pin_state),
        _PinnedHTTPSHandler(pin_state=pin_state),
    ]
    return urllib.request.build_opener(*handlers)
