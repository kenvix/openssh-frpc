#!/usr/bin/env python3
"""Loopback-only FRPX regression tests for a Linux OpenSSH build.

Run with: python3 regress/frpx.py --build-dir /path/to/build
The build must contain sshd, sshd-session, sshd-auth and ssh-keygen. The
configured privilege-separation user and directory must exist.
"""

import argparse
import contextlib
import hmac
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest


BUILD_DIR = Path(__file__).resolve().parents[1]
TIMEOUT = 8


def wait_until(predicate, description):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {description}")


class MockProxy:
    def __init__(self, path, key, lookup_reply=b"OK 203.0.113.42 2345\n", reply_key=None):
        self.path = path
        self.key = key
        self.reply_key = key if reply_key is None else reply_key
        self.lookup_reply = lookup_reply
        self.requests = []
        self.replies_sent = []
        self.errors = []
        self.stopped = threading.Event()

    def __enter__(self):
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()
        return self

    def serve(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(0.5)
                try:
                    challenge = os.urandom(32)
                    conn.sendall(challenge)
                    request_mac = self.read_exact(conn, 32)
                    request = bytearray()
                    while not request.endswith(b"\n") and len(request) < 256:
                        request.extend(self.read_exact(conn, 1))
                    request = bytes(request)
                    if not request.endswith(b"\n"):
                        raise ValueError("unterminated request")
                    expected = hmac.digest(self.key, challenge + request, "sha256")
                    if not hmac.compare_digest(request_mac, expected):
                        raise ValueError("invalid request authentication")
                    self.requests.append(request)
                    if request.startswith(b"LOOKUP "):
                        reply = self.lookup_reply
                    elif request.startswith(b"BAN "):
                        reply = b"QUEUED\n"
                    else:
                        reply = b"ERR\n"
                    reply_mac = hmac.digest(
                        self.reply_key, challenge + request_mac + reply, "sha256"
                    )
                    conn.sendall(reply_mac + reply)
                    self.replies_sent.append(reply)
                except (OSError, EOFError, ValueError) as exc:
                    self.errors.append(str(exc))
                    continue

    @staticmethod
    def read_exact(conn, length):
        data = bytearray()
        while len(data) < length:
            part = conn.recv(length - len(data))
            if not part:
                raise EOFError("incomplete request")
            data.extend(part)
        return bytes(data)

    def __exit__(self, *_):
        self.stopped.set()
        self.thread.join(TIMEOUT)
        self.listener.close()


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux sshd")
class FrpxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = Path(tempfile.mkdtemp(prefix="frpx-regress-"))
        cls.host_key = cls.directory / "host_key"
        cls.ipc_key = secrets.token_hex(32).encode("ascii")
        cls.ipc_key_file = cls.directory / "ipc_key"
        fd = os.open(cls.ipc_key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(cls.ipc_key)
        subprocess.run(
            [str(BUILD_DIR / "ssh-keygen"), "-q", "-t", "ed25519",
             "-N", "", "-f", str(cls.host_key)],
            check=True, stdin=subprocess.DEVNULL,
        )

    @classmethod
    def tearDownClass(cls):
        # Use the system Trash when available. Preserve the directory if the
        # system cannot trash it.
        gio = shutil.which("gio")
        if gio:
            result = subprocess.run(
                [gio, "trash", str(cls.directory)], capture_output=True, text=True,
            )
            if result.returncode == 0:
                return
        print(f"Test files retained at {cls.directory}", file=sys.stderr)

    @contextlib.contextmanager
    def server(self, name, proxy=None):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        config = self.directory / f"{name}.conf"
        log = self.directory / f"{name}.log"
        config.write_text(
            f"Port {port}\nListenAddress 127.0.0.1\n"
            f'HostKey "{self.host_key}"\n'
            f'SshdSessionPath "{BUILD_DIR / "sshd-session"}"\n'
            f'SshdAuthPath "{BUILD_DIR / "sshd-auth"}"\n'
            + (f'FrpcSocket "{proxy}"\nFrpcKeyFile "{self.ipc_key_file}"\n'
               if proxy is not None else "")
            +
            "PidFile none\nLogLevel VERBOSE\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            "PubkeyAuthentication no\nPerSourcePenalties noauth:3s min:1s max:5s\n",
            encoding="utf-8",
        )
        env = {key: value for key, value in os.environ.items() if not key.startswith("FRPX_")}
        with log.open("wb") as output:
            process = subprocess.Popen(
                [str(BUILD_DIR / "sshd"), "-D", "-e", "-f", str(config)],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                env=env, start_new_session=True,
            )
            try:
                def ready():
                    contents = log.read_text(errors="replace")
                    if process.poll() is not None:
                        raise AssertionError(f"sshd exited: {contents}")
                    return f"Server listening on 127.0.0.1 port {port}" in contents

                wait_until(ready, "sshd startup")
                yield port, log, process
            except Exception:
                print(log.read_text(errors="replace"), file=sys.stderr)
                raise
            finally:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=TIMEOUT)

    def banner(self, port):
        client = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        try:
            data = b""
            while b"\n" not in data and len(data) < 256:
                chunk = client.recv(256 - len(data))
                if not chunk:
                    break
                data += chunk
            self.assertEqual(data.splitlines()[0] if data else b"", b"SSH-2.0-MoeNetSSH_10.6")
            return client
        except BaseException:
            client.close()
            raise

    def test_proxy_peer_and_penalty(self):
        with MockProxy(self.directory / "proxy.sock", self.ipc_key) as proxy:
            with self.server("proxy", proxy.path) as (port, log, _):
                with self.banner(port) as client:
                    source_port = client.getsockname()[1]
                    wait_until(
                        lambda: "Connection from 203.0.113.42 port 2345" in log.read_text(errors="replace"),
                        "forwarded peer in sshd log",
                    )
                wait_until(lambda: b"BAN 203.0.113.42\n" in proxy.requests, "ban callback")
                self.assertIn(
                    f"LOOKUP 127.0.0.1 {source_port} 127.0.0.1 {port}\n".encode(),
                    proxy.requests,
                )
                self.assertEqual(proxy.errors, [])

    def test_direct_mode(self):
        with self.server("direct") as (port, log, _):
            with self.banner(port) as client:
                source_port = client.getsockname()[1]
                wait_until(
                    lambda: f"Connection from 127.0.0.1 port {source_port}" in log.read_text(errors="replace"),
                    "direct peer in sshd log",
                )

    def assert_rejected(self, port, process):
        with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as client:
            try:
                self.assertEqual(client.recv(256), b"")
            except ConnectionResetError:
                pass
        self.assertIsNone(process.poll())

    def test_missing_lookup_fails_closed(self):
        with self.server("missing", self.directory / "missing.sock") as (port, _, process):
            self.assert_rejected(port, process)

    def test_invalid_lookup_fails_closed(self):
        with MockProxy(self.directory / "invalid.sock", self.ipc_key, b"ERR\n") as proxy:
            with self.server("invalid", proxy.path) as (port, _, process):
                self.assert_rejected(port, process)
                self.assertTrue(any(request.startswith(b"LOOKUP ") for request in proxy.requests))
                self.assertEqual(proxy.errors, [])

    def test_wrong_key_reply_fails_closed(self):
        with MockProxy(self.directory / "wrong-key.sock", self.ipc_key, reply_key=b"X" * 64) as proxy:
            with self.server("wrong-key", proxy.path) as (port, _, process):
                self.assert_rejected(port, process)
                wait_until(lambda: bool(proxy.replies_sent), "authenticated reply")
                self.assertEqual(proxy.replies_sent, [b"OK 203.0.113.42 2345\n"])
                self.assertEqual(proxy.errors, [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--build-dir", type=Path, default=BUILD_DIR)
    options, remaining = parser.parse_known_args()
    BUILD_DIR = options.build_dir.resolve()
    unittest.main(argv=[sys.argv[0], *remaining])
