"""Tests for Ring 0 safe I/O, YAML bounds, and DNS-pinned SSRF guards."""

from __future__ import annotations

import base64
import errno
import io
import os
import socket
import ssl
import stat
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml

from ledgercomb import _safe_io
from ledgercomb._safe_io import (
    PinnedDir,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _PinState,
    _RefuseAllRedirectsHandler,
    _RejectNonHttpHandler,
    atomic_write_0600,
    build_safe_opener,
    extract_basic_auth_from_url,
    load_bounded_yaml,
    max_document_bytes,
    max_line_bytes,
    preflight_writable_dir,
    read_bounded_bytes,
    read_bounded_lines,
    read_bounded_response,
    read_bounded_text,
    redact_url,
    resolve_ledger_root,
    resolve_pinned_address,
    validate_endpoint_url,
)
from ledgercomb.exceptions import ConfigurationError, InputLimitError, UnsafeEndpointError


class _FakeResponse:
    def __init__(self, payload: bytes, *, chunk_size: int = 1024) -> None:
        self._buf = io.BytesIO(payload)
        self._chunk_size = chunk_size

    def read(self, n: int = -1) -> bytes:
        size = self._chunk_size if n < 0 else min(n, self._chunk_size)
        return self._buf.read(size)


class _FakeSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeSSLContext:
    def __init__(
        self,
        minimum_version: Any = ssl.TLSVersion.TLSv1_2,
        *,
        check_hostname: bool = True,
        verify_mode: ssl.VerifyMode = ssl.CERT_REQUIRED,
    ) -> None:
        self.minimum_version = minimum_version
        self.check_hostname = check_hostname
        self.verify_mode = verify_mode
        self.wrapped_with: str | None = None
        self.default_certs_loaded = False
        self.fail = False

    def load_default_certs(self) -> None:
        self.default_certs_loaded = True

    def wrap_socket(self, sock: Any, *, server_hostname: str | None = None) -> Any:
        self.wrapped_with = server_hostname
        if self.fail:
            raise ssl.SSLError("boom")
        return ("wrapped", sock, server_hostname)


class TestEnvLimitsAndRootResolution:
    def test_env_limits_default_and_validation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(_safe_io.MAX_LINE_BYTES_ENV, raising=False)
        monkeypatch.delenv(_safe_io.MAX_DOCUMENT_BYTES_ENV, raising=False)
        assert max_line_bytes() == _safe_io.DEFAULT_MAX_LINE_BYTES
        assert max_document_bytes() == _safe_io.DEFAULT_MAX_DOCUMENT_BYTES

        monkeypatch.setenv(_safe_io.MAX_LINE_BYTES_ENV, "   ")
        assert max_line_bytes() == _safe_io.DEFAULT_MAX_LINE_BYTES

        monkeypatch.setenv(_safe_io.MAX_LINE_BYTES_ENV, "2048")
        assert max_line_bytes() == 2048

        for bad in ("abc", "0", "-5"):
            monkeypatch.setenv(_safe_io.MAX_LINE_BYTES_ENV, bad)
            with pytest.raises(ValueError):
                max_line_bytes()

    def test_resolve_ledger_root_symlinked_ancestor_vs_child_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_parent = tmp_path / "real_parent"
        real_root = real_parent / "real_ledger"
        real_root.mkdir(parents=True)
        (real_root / "main.beancount").write_bytes(b"ok")
        link_parent = tmp_path / "link_parent"
        link_parent.symlink_to(real_parent)

        resolved = resolve_ledger_root(link_parent / "real_ledger")
        assert resolved == real_root.resolve()
        assert read_bounded_bytes(resolved / "main.beancount") == b"ok"

        # Non-existent leaf inside a symlinked ancestor also resolves cleanly.
        assert resolve_ledger_root(link_parent / "future_ledger") == real_parent / "future_ledger"

        # Final-component symlink (with or without trailing slash) is rejected.
        link_root = tmp_path / "link_ledger"
        link_root.symlink_to(real_root)
        with pytest.raises(ConfigurationError, match="symlink"):
            resolve_ledger_root(link_root)
        with pytest.raises(ConfigurationError, match="symlink"):
            resolve_ledger_root(Path(f"{link_root}{os.sep}"))

        # Symlink loop in ancestor is converted to ConfigurationError.
        loop_a = tmp_path / "loop_a"
        loop_b = tmp_path / "loop_b"
        loop_a.symlink_to(loop_b)
        loop_b.symlink_to(loop_a)
        with pytest.raises(ConfigurationError, match="Cannot resolve"):
            resolve_ledger_root(loop_a / "ledger")

        # OSError from realpath on parent is converted to ConfigurationError.
        def _boom_realpath(*_args: Any, **_kwargs: Any) -> str:
            raise OSError(errno.EACCES, "denied")

        monkeypatch.setattr(os.path, "realpath", _boom_realpath)
        with pytest.raises(ConfigurationError, match="Cannot resolve"):
            resolve_ledger_root(tmp_path / "nonexistent_leaf")

        secret = tmp_path / "outside.txt"
        secret.write_bytes(b"nope")
        child_link = resolved / "child.beancount"
        child_link.symlink_to(secret)
        with pytest.raises(InputLimitError):
            read_bounded_bytes(child_link)

        child_dir_link = resolved / "linked_dir"
        child_dir_link.symlink_to(tmp_path)
        with pytest.raises(ValueError):
            PinnedDir(child_dir_link)

    def test_resolve_ledger_root_rejects_bad_paths(self) -> None:
        empty: Any = ""
        for bad in (empty, Path("a\x00b"), Path("a/../b")):
            with pytest.raises(ConfigurationError):
                resolve_ledger_root(bad)


class TestPinnedDirAndAtomicIO:
    def test_pinned_dir_crud_and_permissions(self, tmp_path: Path) -> None:
        target_dir = tmp_path / "sub" / "state"
        with PinnedDir(target_dir, create=True) as pdir:
            assert stat.S_IMODE(target_dir.stat().st_mode) == 0o700
            out = pdir.write_atomic_bytes("data.bin", b"hello world", mode=0o600)
            assert out == target_dir / "data.bin"
            assert stat.S_IMODE(out.stat().st_mode) == 0o600
            assert pdir.open_bytes("data.bin") == b"hello world"
            assert pdir.list_entries() == ["data.bin"]
            pdir.write_atomic_bytes("empty.bin", b"", mode=0o600)
            assert pdir.open_bytes("empty.bin") == b""
            pdir.unlink("data.bin")
            pdir.unlink("data.bin", missing_ok=True)
            with pytest.raises(FileNotFoundError):
                pdir.unlink("data.bin")
            assert pdir.list_entries() == ["empty.bin"]
        # Calling close again is a no-op.
        pdir.close()

    def test_pinned_dir_fallback_without_dir_fd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_safe_io, "DIR_FD_SUPPORTED", False)
        target_dir = tmp_path / "fallback"
        with PinnedDir(target_dir, create=True) as pdir:
            assert pdir.fd is None
            pdir.write_atomic_bytes("a.txt", b"payload", mode=0o600)
            assert pdir.open_bytes("a.txt") == b"payload"
            assert pdir.list_entries() == ["a.txt"]
            pdir.unlink("a.txt")
            assert pdir.list_entries() == []

        # Symlink target rejected in fallback mode too.
        link_dir = tmp_path / "link_dir"
        link_dir.symlink_to(target_dir)
        with pytest.raises(ValueError):
            PinnedDir(link_dir)

        # Directory identity change detected.
        moved = tmp_path / "moved"
        with PinnedDir(target_dir) as pdir:
            target_dir.rename(moved)
            target_dir.mkdir()
            with pytest.raises(ValueError, match="identity changed"):
                pdir.list_entries()

    def test_pinned_dir_rejects_invalid_names_and_symlinks(self, tmp_path: Path) -> None:
        empty: Any = ""
        for bad_dir in (empty, Path("a\x00b"), Path("a/../b")):
            with pytest.raises(ValueError):
                PinnedDir(bad_dir)

        outside = tmp_path / "outside.txt"
        outside.write_bytes(b"secret")
        with PinnedDir(tmp_path) as pdir:
            for bad in ("", ".", "..", "a/b", "a\x00b"):
                with pytest.raises(ValueError):
                    pdir.open_bytes(bad)
            link = tmp_path / "sym.txt"
            link.symlink_to(outside)
            with pytest.raises(InputLimitError):
                pdir.open_bytes("sym.txt")
            with pytest.raises(ValueError, match="symlink"):
                pdir.write_atomic_bytes("sym.txt", b"overwrite")
            sub = tmp_path / "sub"
            sub.mkdir()
            with pytest.raises(InputLimitError, match="non-regular"):
                pdir.open_bytes("sub")

        file_path = tmp_path / "plain_file"
        file_path.write_bytes(b"x")
        with pytest.raises(ValueError, match="symlink or non-directory"):
            PinnedDir(file_path / "child", create=True)
        with pytest.raises(ValueError, match="symlink or non-directory"):
            PinnedDir(file_path)

    def test_pinned_dir_create_symlink_race_and_write_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_open = os.open
        calls = 0

        def _eloop_on_second_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            nonlocal calls
            if path == "race":
                calls += 1
                if calls == 2:
                    raise OSError(errno.ELOOP, "symlink race")
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", _eloop_on_second_open)
        with pytest.raises(ValueError, match="symlink or non-directory"):
            PinnedDir(tmp_path / "race", create=True)

        # Concurrent mkdir FileExistsError retries open(..., O_DIRECTORY | O_NOFOLLOW).
        monkeypatch.setattr(os, "open", real_open)
        real_mkdir = os.mkdir

        def _exists_mkdir(name: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
            real_mkdir(name, mode, dir_fd=dir_fd)
            raise FileExistsError(errno.EEXIST, "race")

        monkeypatch.setattr(os, "mkdir", _exists_mkdir)
        with PinnedDir(tmp_path / "race_ok", create=True) as raced:
            assert raced.list_entries() == []
        monkeypatch.setattr(os, "mkdir", real_mkdir)

        with PinnedDir(tmp_path) as pdir:
            monkeypatch.setattr(os, "write", lambda _fd, _buf: 0)
            with pytest.raises(OSError, match="Short write"):
                pdir.write_atomic_bytes("fail.txt", b"abc")
            assert list(tmp_path.glob("*.tmp")) == []

        # Failure in os.close still discards the temp file.
        real_close = os.close

        def _fail_close_once(fd: int) -> None:
            real_close(fd)
            if not getattr(_fail_close_once, "fired", False):
                _fail_close_once.fired = True  # type: ignore[attr-defined]
                raise OSError(errno.EIO, "close failed")

        with PinnedDir(tmp_path) as pdir:
            monkeypatch.setattr(os, "close", _fail_close_once)
            with pytest.raises(OSError, match="close failed"):
                pdir.write_atomic_bytes("close_fail.txt", b"abc")
            monkeypatch.setattr(os, "close", real_close)
            assert list(tmp_path.glob("*.tmp")) == []

    def test_pinned_dir_replace_failure_cleans_temp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*_args: Any, **_kwargs: Any) -> None:
            raise OSError(errno.EIO, "replace failed")

        monkeypatch.setattr(os, "replace", _boom)
        with PinnedDir(tmp_path) as pdir, pytest.raises(OSError, match="replace failed"):
            pdir.write_atomic_bytes("target.txt", b"abc")
        assert list(tmp_path.glob("*.tmp")) == []

    def test_atomic_write_0600_and_preflight(self, tmp_path: Path) -> None:
        state_dir = tmp_path / "new_dir"
        preflight_writable_dir(state_dir)
        assert state_dir.is_dir()
        assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
        assert list(state_dir.iterdir()) == []

        target = state_dir / "access.json"
        atomic_write_0600(target, b'{"ok": true}')
        assert target.read_bytes() == b'{"ok": true}'
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

        link = state_dir / "link.json"
        link.symlink_to(target)
        with pytest.raises(ValueError, match="symlink"):
            atomic_write_0600(link, b"nope")
        for bad in (Path(""), Path("."), Path("a\x00b"), Path("a/../b"), Path("/")):
            with pytest.raises(ValueError):
                atomic_write_0600(bad, b"nope")

    def test_preflight_refuses_symlink_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link_dir = tmp_path / "link"
        link_dir.symlink_to(real_dir)
        with pytest.raises(ValueError):
            preflight_writable_dir(link_dir)

        # Group/other accessible directory is refused.
        open_dir = tmp_path / "open_dir"
        open_dir.mkdir()
        open_dir.chmod(0o755)
        with pytest.raises(ConfigurationError, match="group/other"):
            preflight_writable_dir(open_dir)

        # Wrong owner is refused.
        owned_dir = tmp_path / "owned"
        owned_dir.mkdir(mode=0o700)
        real_fstat = os.fstat

        def _other_uid_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid + 1,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        with monkeypatch.context() as mp:
            mp.setattr(os, "fstat", _other_uid_fstat)
            with pytest.raises(ConfigurationError, match="not owned"):
                preflight_writable_dir(owned_dir)

        # Probe files are still cleaned up when os.close fails.
        real_close = os.close
        fired = False

        def _fail_close(fd: int) -> None:
            nonlocal fired
            is_reg = stat.S_ISREG(real_fstat(fd).st_mode)
            real_close(fd)
            if is_reg and not fired:
                fired = True
                raise OSError(errno.EIO, "close failed")

        with monkeypatch.context() as mp:
            mp.setattr(os, "close", _fail_close)
            with pytest.raises(OSError, match="close failed"):
                preflight_writable_dir(owned_dir)
        assert list(owned_dir.iterdir()) == []

    def test_pinned_dir_open_bytes_detects_growth_past_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f = tmp_path / "sample.bin"
        f.write_bytes(b"abcd")
        real_fstat = os.fstat

        def _small_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid,
                    st.st_gid,
                    1,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        monkeypatch.setattr(os, "fstat", _small_fstat)
        with PinnedDir(tmp_path) as pdir, pytest.raises(InputLimitError, match="exceeds 2 bytes"):
            pdir.open_bytes("sample.bin", limit=2)


class TestBoundedReadersAndYAML:
    def test_read_bounded_bytes_and_text(self, tmp_path: Path) -> None:
        f = tmp_path / "data.txt"
        f.write_bytes(b"hello \xff world")
        assert read_bounded_bytes(f, limit=32) == b"hello \xff world"
        assert read_bounded_text(f, limit=32) == "hello \ufffd world"
        with pytest.raises(InputLimitError):
            read_bounded_bytes(f, limit=4)
        for bad in (Path(""), Path("."), Path("a\x00b"), Path("a/../b"), Path("/")):
            with pytest.raises(InputLimitError):
                read_bounded_bytes(bad)
        with pytest.raises(ValueError):
            read_bounded_bytes(f, limit=0)

    def test_read_bounded_lines_and_response(self) -> None:
        stream = io.BytesIO(b"abc\ndef\n")
        assert list(read_bounded_lines(stream, limit=4)) == [b"abc\n", b"def\n"]
        with pytest.raises(InputLimitError):
            list(read_bounded_lines(io.BytesIO(b"123456\n"), limit=4))

        resp = _FakeResponse(b"x" * 150_000, chunk_size=10_000)
        assert len(read_bounded_response(resp, limit=200_000)) == 150_000
        with pytest.raises(InputLimitError):
            read_bounded_response(_FakeResponse(b"y" * 20, chunk_size=7), limit=10)
        with pytest.raises(ValueError):
            read_bounded_response(_FakeResponse(b"x"), limit=True)

    def test_load_bounded_yaml_sources_and_limits(self, tmp_path: Path) -> None:
        yaml_path = tmp_path / "rules.yaml"
        yaml_path.write_text("rules:\n  - name: demo\n", encoding="utf-8")
        assert load_bounded_yaml(yaml_path) == {"rules": [{"name": "demo"}]}
        assert load_bounded_yaml(b"k: [1, 2]\n") == {"k": [1, 2]}
        assert load_bounded_yaml("k: v\n") == {"k": "v"}

        with pytest.raises(InputLimitError):
            load_bounded_yaml("k: " + "a" * 50, limit=10)
        with pytest.raises(InputLimitError):
            load_bounded_yaml(b"k: " + b"a" * 50, limit=10)
        with pytest.raises(InputLimitError):
            load_bounded_yaml(yaml_path, limit=5)
        assert load_bounded_yaml("") is None
        assert load_bounded_yaml("ratio: 1.5\n") == {"ratio": 1.5}

    def test_load_bounded_yaml_depth_node_alias_bomb_and_cycle(self) -> None:
        deep = "[" * 2000 + "1" + "]" * 2000
        with pytest.raises(InputLimitError, match="depth"):
            load_bounded_yaml(deep, max_depth=32)

        with pytest.raises(InputLimitError, match="node count"):
            load_bounded_yaml("a: 1\nb: 2\n", max_nodes=2)

        alias_depth = "a0: &a0 [1]\n" + "\n".join(f"a{i}: &a{i} [*a{i - 1}]" for i in range(1, 35))
        with pytest.raises(InputLimitError, match="depth"):
            load_bounded_yaml(alias_depth, max_depth=32, max_nodes=50_000)

        many_aliases = "a: &a 1\nb: [" + ", ".join(["*a"] * 105) + "]\n"
        with pytest.raises(InputLimitError, match="alias count"):
            load_bounded_yaml(many_aliases, max_aliases=100)

        bomb_lines = ["a: &a [x, x]"]
        prev = "a"
        for idx in range(15):
            name = f"b{idx}"
            bomb_lines.append(f"{name}: &{name} [*{prev}, *{prev}]")
            prev = name
        bomb = "\n".join(bomb_lines)
        with pytest.raises(InputLimitError, match="node count"):
            load_bounded_yaml(bomb, max_nodes=5_000)

        cyclic_map = "a: &a\n  self: *a\n"
        with pytest.raises(InputLimitError, match="cyclic"):
            load_bounded_yaml(cyclic_map)

        cyclic_list = "a: &a\n  - *a\n"
        with pytest.raises(InputLimitError, match="cyclic"):
            load_bounded_yaml(cyclic_list)

        with pytest.raises(ConfigurationError, match="Duplicate"):
            load_bounded_yaml("a: 1\na: 2\n")

        for bad_key_doc in ("1: a\n", "true: b\n", "[1, 2]: c\n"):
            with pytest.raises(ConfigurationError, match="must be strings"):
                load_bounded_yaml(bad_key_doc)

        with pytest.raises(ConfigurationError, match="binary"):
            load_bounded_yaml("blob: !!binary YWJj\n")

        for bad_float in ("v: .nan\n", "v: .inf\n", "v: -.inf\n"):
            with pytest.raises(ConfigurationError, match="Non-finite"):
                load_bounded_yaml(bad_float)

        with pytest.raises(yaml.YAMLError):
            load_bounded_yaml("obj: !!python/object/apply:os.system ['echo no']")


class TestURLRedactionAndBasicAuth:
    def test_redact_url_and_extract_basic_auth(self) -> None:
        url = "https://alice%40demo:s3cr%3At@bridge.example:443/simplefin/accounts?a=1#frag"
        assert redact_url(url) == (
            "https://<REDACTED>@bridge.example:443/simplefin/accounts?a=<REDACTED>"
        )
        assert redact_url("https://bridge.example/claim/tok123?token=secret&bare&#frag") == (
            "https://bridge.example/claim/<REDACTED>?token=<REDACTED>&<REDACTED>&"
        )
        assert redact_url("https://bridge.example/path#secretfrag") == (
            "https://bridge.example/path"
        )
        assert redact_url("https://bridge.example:443/path?k=v") == (
            "https://bridge.example:443/path?k=<REDACTED>"
        )
        assert redact_url("https://u:p@[2606:2800:220:1:248:1893:25c8:1946]:443/x") == (
            "https://<REDACTED>@[2606:2800:220:1:248:1893:25c8:1946]:443/x"
        )
        assert redact_url("https://u:p@bridge.example:bad/x") == (
            "https://<REDACTED>@bridge.example/x"
        )
        assert redact_url("https://[invalid-ipv6") == "<REDACTED_URL>"

        clean, header = extract_basic_auth_from_url(url)
        assert clean == "https://bridge.example:443/simplefin/accounts?a=1"
        expected = base64.b64encode(b"alice@demo:s3cr:t").decode("ascii")
        assert header == f"Basic {expected}"

        clean6, _ = extract_basic_auth_from_url(
            "https://u:p@[2606:2800:220:1:248:1893:25c8:1946]/x"
        )
        assert clean6 == "https://[2606:2800:220:1:248:1893:25c8:1946]/x"

        assert extract_basic_auth_from_url("https://bridge.example/noauth") == (
            "https://bridge.example/noauth",
            None,
        )


class TestSSRFAndRedirects:
    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",  # noqa: S104 - synthetic SSRF test vector
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "fec0::1",
        ],
    )
    def test_blocks_non_global_and_transition_ips(
        self, blocked_ip: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_gai(*_args: Any, **_kwargs: Any) -> list[Any]:
            return [(socket.AF_UNSPEC, socket.SOCK_STREAM, 0, "", (blocked_ip, 443))]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_gai)
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address("https://bridge.example/accounts")

    def test_blocks_dual_record_mixed_public_and_private(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _fake_gai(*_args: Any, **_kwargs: Any) -> list[Any]:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.1", 443)),
            ]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_gai)
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address("https://bridge.example/accounts")

    def test_blocks_zone_ids_bad_schemes_ports_creds_and_dns_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "ftp://bridge.example/data",
            "data:text/plain,hello",
            "http://bridge.example/api",
            "https://bridge.example:8443/api",
            "https://bridge.example:0/api",
            "https://bridge.example:bad/api",
            "https:///nohost",
            "https://[fe80::1%25eth0]/api",
            "https://[bad/api",
            "https://bridge.example/api\r\nX-Injected: 1",
            "https://bridge.example\\@evil.example/api",
        ):
            with pytest.raises(UnsafeEndpointError):
                validate_endpoint_url(bad_url)

        with pytest.raises(UnsafeEndpointError) as excinfo:
            validate_endpoint_url("https://demo:secret@bridge.example/claim/tok123")
        assert "secret" not in str(excinfo.value)
        assert "tok123" not in str(excinfo.value)
        assert "<REDACTED>" in str(excinfo.value)

        def _fake_zone_gai(*_args: Any, **_kwargs: Any) -> list[Any]:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("fe80::1%eth0", 443))]

        monkeypatch.setattr(socket, "getaddrinfo", _fake_zone_gai)
        with pytest.raises(UnsafeEndpointError, match="zone ID"):
            resolve_pinned_address("https://bridge.example/api")

        def _gai_fail(*_args: Any, **_kwargs: Any) -> list[Any]:
            raise socket.gaierror("fail")

        monkeypatch.setattr(socket, "getaddrinfo", _gai_fail)
        with pytest.raises(UnsafeEndpointError, match="Cannot resolve"):
            resolve_pinned_address("https://bridge.example/api")

        monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [])
        with pytest.raises(UnsafeEndpointError, match="Cannot resolve"):
            resolve_pinned_address("https://bridge.example/api")

    def test_public_ip_literal_and_dns_pinning(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert resolve_pinned_address("https://93.184.216.34/accounts") == "93.184.216.34"
        assert (
            resolve_pinned_address("https://[::ffff:93.184.216.34]/accounts")
            == "::ffff:93.184.216.34"
        )
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))],
        )
        assert resolve_pinned_address("https://bridge.example/accounts") == "93.184.216.34"

    def test_allowed_private_hosts_opt_in(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("10.0.0.5", 8080))],
        )
        allowed = frozenset({"Webhook.Internal."})
        assert (
            resolve_pinned_address(
                "http://webhook.internal:8080/hook",
                allowed_private_hosts=allowed,
            )
            == "10.0.0.5"
        )
        assert (
            resolve_pinned_address(
                "http://webhook.internal.:8080/hook",
                allowed_private_hosts=frozenset({"webhook.internal"}),
            )
            == "10.0.0.5"
        )
        # Other hosts remain restricted.
        with pytest.raises(UnsafeEndpointError):
            resolve_pinned_address(
                "http://other.internal:8080/hook",
                allowed_private_hosts=allowed,
            )
        # Even opt-in hosts refuse link-local, multicast, unspecified, broadcast,
        # cloud metadata, and embedded IPv4 transition addresses.
        for unsafe_ip in (
            "169.254.169.254",
            "224.0.0.1",
            "0.0.0.0",  # noqa: S104
            "255.255.255.255",
            "100.100.100.200",
            "fd00:ec2::254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::100.100.100.200",
            "2002:a9fe:a9fe::1",
            "::169.254.169.254",
            "2001:0000:a9fe:a9fe:0000:0000:5601:5601",
            "2001:0000:4136:e378:8000:63bf:5601:5601",
        ):
            with pytest.raises(UnsafeEndpointError):
                resolve_pinned_address(
                    f"http://[{unsafe_ip}]:8080/hook"
                    if ":" in unsafe_ip
                    else f"http://{unsafe_ip}:8080/hook",
                    allowed_private_hosts=frozenset({unsafe_ip}),
                )

    @pytest.mark.parametrize("code", [300, 301, 302, 303, 305, 306, 307, 308])
    def test_refuses_all_3xx_redirects(self, code: int) -> None:
        handler = _RefuseAllRedirectsHandler()
        req = urllib.request.Request("https://bridge.example/accounts")
        closed = False

        class _FP:
            def close(self) -> None:
                nonlocal closed
                closed = True

        method = getattr(handler, f"http_error_{code}")
        with pytest.raises(UnsafeEndpointError, match=f"HTTP {code} redirect"):
            method(req, _FP(), code, "Redirect", {"location": "https://u:p@evil.example/x"})
        assert closed is True

        with pytest.raises(UnsafeEndpointError, match=f"HTTP {code} redirect"):
            handler.redirect_request(
                req,
                _FP(),
                code,
                "Redirect",
                {},
                "https://u:p@evil.example/claim/tok123",
            )

    def test_refuses_302_without_location_and_non_http_handlers(self) -> None:
        handler = _RefuseAllRedirectsHandler()
        req = urllib.request.Request("https://bridge.example/accounts")
        with pytest.raises(UnsafeEndpointError, match="HTTP 302 redirect"):
            handler.http_error_302(req, None, 302, "Found", {})

        opener = build_safe_opener()
        for url in ("file:///etc/passwd", "ftp://bridge.example/x", "data:text/plain,hi"):
            with pytest.raises(UnsafeEndpointError):
                opener.open(url)

        reject = _RejectNonHttpHandler()
        for method_name in ("file_open", "ftp_open", "data_open"):
            with pytest.raises(UnsafeEndpointError):
                getattr(reject, method_name)(req)

    def test_pinned_connections_tls_and_opener_proxy_modes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        connect_calls: list[tuple[str, int]] = []
        fake_sock = _FakeSocket()

        def _fake_create(addr: tuple[str, int], _timeout: Any, _src: Any) -> _FakeSocket:
            connect_calls.append(addr)
            return fake_sock

        monkeypatch.setattr(socket, "create_connection", _fake_create)

        http_conn = _PinnedHTTPConnection("webhook.internal", 8080)
        http_conn.pinned_address = "10.0.0.5"
        http_conn.connect()
        assert connect_calls[-1] == ("10.0.0.5", 8080)

        # Valid caller SSL context succeeds without mutation.
        strict_ctx = _FakeSSLContext(minimum_version=ssl.TLSVersion.TLSv1_2)
        https_conn = _PinnedHTTPSConnection(
            "bridge.example",
            443,
            context=strict_ctx,  # type: ignore[arg-type]
        )
        https_conn.pinned_address = "93.184.216.34"
        https_conn.connect()
        assert connect_calls[-1] == ("93.184.216.34", 443)
        assert strict_ctx.wrapped_with == "bridge.example"

        # Weak caller SSL contexts are rejected without mutating caller state.
        for weak_ctx in (
            _FakeSSLContext(minimum_version=ssl.TLSVersion.TLSv1),
            _FakeSSLContext(check_hostname=False),
            _FakeSSLContext(verify_mode=ssl.CERT_NONE),
        ):
            weak_sock = _FakeSocket()
            monkeypatch.setattr(
                socket,
                "create_connection",
                lambda _addr, _timeout, _src, s=weak_sock: s,
            )
            bad_conn = _PinnedHTTPSConnection(
                "bridge.example",
                443,
                context=weak_ctx,  # type: ignore[arg-type]
            )
            bad_conn.pinned_address = "93.184.216.34"
            with pytest.raises(UnsafeEndpointError):
                bad_conn.connect()
            assert weak_sock.closed is True
        assert weak_ctx.verify_mode == ssl.CERT_NONE

        # Default SSL context creation path + cleanup on wrap error.
        monkeypatch.setattr(socket, "create_connection", _fake_create)
        created_ctx = _FakeSSLContext(minimum_version=ssl.TLSVersion.TLSv1_3)
        created_ctx.fail = True
        err_conn = _PinnedHTTPSConnection("bridge.example", 443)
        err_conn._context = None  # type: ignore[attr-defined]
        err_conn.pinned_address = "93.184.216.34"
        with monkeypatch.context() as mp:
            mp.setattr(ssl, "SSLContext", lambda _proto: created_ctx)
            with pytest.raises(ssl.SSLError):
                err_conn.connect()
        assert created_ctx.default_certs_loaded is True
        assert created_ctx.check_hostname is True
        assert created_ctx.verify_mode == ssl.CERT_REQUIRED
        assert fake_sock.closed is True

        # Opener isolates proxy env vars and fails closed on use_env_proxy=True.
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
        isolated = build_safe_opener(
            pinned_address="93.184.216.34",
            target_url="https://bridge.example/accounts",
        )
        isolated_proxies = [
            h.proxies for h in isolated.handlers if isinstance(h, urllib.request.ProxyHandler)
        ]
        assert isolated_proxies == []

        with pytest.raises(ConfigurationError, match="use_env_proxy"):
            build_safe_opener(use_env_proxy=True)

        # Pre-supplied pinned_address requires target_url and enforces exact target binding.
        with pytest.raises(UnsafeEndpointError, match="target_url"):
            build_safe_opener(pinned_address="93.184.216.34")
        with pytest.raises(UnsafeEndpointError, match="zone ID"):
            _PinState(
                "fe80::1%eth0",
                allowed_private_hosts=frozenset(),
                pinned_target=("https", "bridge.example", 443),
            )
        with pytest.raises(UnsafeEndpointError, match="Invalid pinned"):
            _PinState(
                "not-an-ip",
                allowed_private_hosts=frozenset(),
                pinned_target=("https", "bridge.example", 443),
            )
        with pytest.raises(UnsafeEndpointError, match="bound to a target"):
            _PinState("93.184.216.34", allowed_private_hosts=frozenset())

        pin_state = _PinState(
            "93.184.216.34",
            allowed_private_hosts=frozenset(),
            pinned_target=("https", "Bridge.Example.", 443),
        )
        with pytest.raises(UnsafeEndpointError, match="mismatch"):
            pin_state.resolve_for(urllib.request.Request("https://other.example/accounts"))
        assert (
            pin_state.resolve_for(urllib.request.Request("https://bridge.example./accounts"))
            == "93.184.216.34"
        )
        # Subsequent request re-resolves via DNS after pin consumption.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.35", 443))],
        )
        assert (
            pin_state.resolve_for(urllib.request.Request("https://bridge.example/accounts"))
            == "93.184.216.35"
        )

        # Disallowed pinned IP is refused during resolve_for.
        bad_pin = _PinState(
            "127.0.0.1",
            allowed_private_hosts=frozenset(),
            pinned_target=("https", "bridge.example", 443),
        )
        with pytest.raises(UnsafeEndpointError, match="non-public"):
            bad_pin.resolve_for(urllib.request.Request("https://bridge.example/accounts"))

        # Pre-supplied pinned_address still enforces scheme/port policy.
        with pytest.raises(UnsafeEndpointError):
            isolated.open("http://bridge.example/accounts")
