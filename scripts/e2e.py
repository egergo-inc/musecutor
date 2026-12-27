#!/usr/bin/env python3
"""End-to-end test: start every musecutor binary and drive them.

Spawns the real binaries (keygens, server, executor, root helper,
client) on localhost with a temp directory and throwaway keys from
the keygens. Approval goes through the real OIDC flow against a
stub provider in this harness (discovery, authorize redirect, token
endpoint, HS256 ID token signed with the test client secret); there
is no test hook or backdoor in server code. The Discord webhook
points at the same stub. The executor channel runs over wss://
through a TLS-terminating proxy in this harness, presenting a
throwaway localhost leaf certificate signed by a throwaway harness
CA the executor trusts through SSL_CERT_FILE; the client and
browser use plain http on localhost.
Noise still runs end to end inside the TLS.

Usage: cargo build --workspace --locked && python3 scripts/e2e.py
       [--bin-dir target/debug] [--log-dir DIR]

With --log-dir, spawned-process logs (server/executor/helper) are
written there and the executor/helper audit logs are copied there
best-effort, so CI can upload them as a failure artifact. Only
those whitelisted log files leave the temp directory; throwaway
key material and session files never do.
"""

import argparse
import base64
import getpass
import grp
import html
import hashlib
import hmac
import http.client
import json
import os
import re
import signal
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MACHINE = "e2e-host"
CLIENT_ID = "musecutor-e2e"
CLIENT_SECRET = "e2e-test-client-secret-not-production"
KID = "e2e-test"
# Throwaway harness CA (CA:TRUE, pathlen:0) and localhost leaf
# certificate (CA:FALSE, SAN IP:127.0.0.1/DNS:localhost, EKU
# serverAuth) signed by it, plus the leaf key, for the harness TLS
# proxy. Test-only material, never used outside this harness; the
# proxy presents the leaf with the CA as its chain and the executor
# trusts the CA through SSL_CERT_FILE. A CA certificate must not be
# presented as the end-entity certificate: rustls-webpki rejects
# that (CaUsedAsEndEntity).
TLS_CA_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIBjTCCATOgAwIBAgIUBiMe0NMSXlcDBeG11qwzRnFXKzgwCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBoYXJuZXNzIENBMB4XDTI2MTIyNTA3
NDkwN1oXDTM2MTIyMjA3NDkwN1owIzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBo
YXJuZXNzIENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEiDoO6jIopNSNGng4
cyWnE7KDJBLXt7Wt/hDFsZPyZ7ln1HDRr41a724mFheVCFUfaMnkk+J4Yvb2kWLO
mydHxqNFMEMwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYD
VR0OBBYEFJ9skO068ZT0t0DlR9qpq2eavG+bMAoGCCqGSM49BAMCA0gAMEUCIGuN
MzIaQo9eB5fhMbfBKhzm4kfZMRQd/aP92NZ/GhuDAiEAumzEr3sQwQ82oHcYrkha
ApU50be3bkNVDRLeDZeEoag=
-----END CERTIFICATE-----
"""
TLS_LEAF_CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIByzCCAXKgAwIBAgIUWDIcV5yf+AtTQ3I3yzMET950A2owCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYbXVzZWN1dG9yIGUyZSBoYXJuZXNzIENBMB4XDTI2MTIyNTA3
NDkwN1oXDTM2MTIyMjA3NDkwN1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYH
KoZIzj0CAQYIKoZIzj0DAQcDQgAEIyYu06bXsPIpIjdjjv6L7ZTchMn1HPMQRSXe
T9YXYTESnHpn6Vk7lVvKSGnu1ujfSx1UAUZspwF7QPoiNhSh2qOBkjCBjzAMBgNV
HRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAa
BgNVHREEEzARhwR/AAABgglsb2NhbGhvc3QwHQYDVR0OBBYEFJ557fcLW0ZZgaUH
gbh/e6cVmtipMB8GA1UdIwQYMBaAFJ9skO068ZT0t0DlR9qpq2eavG+bMAoGCCqG
SM49BAMCA0cAMEQCIF8nqnk/jYh9dCvaK5SxPwLV0/YAzBDCKRdL1Ru+kNh/AiAV
hE21tfCdeb0+En85a8EQtiWTuOCqkte2cfuUAcxKpQ==
-----END CERTIFICATE-----
"""
TLS_LEAF_KEY_PEM = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIBKZ2wx2B5lL1cBfVgctIwkJljQTzrzxM19ziSO24yonoAoGCCqGSM49
AwEHoUQDQgAEIyYu06bXsPIpIjdjjv6L7ZTchMn1HPMQRSXeT9YXYTESnHpn6Vk7
lVvKSGnu1ujfSx1UAUZspwF7QPoiNhSh2g==
-----END EC PRIVATE KEY-----
"""


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"ok: {message}")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class Stub:
    """OIDC provider + Discord webhook stub, recording messages."""

    def __init__(self):
        self.codes = {}
        self.messages = []  # (kind, content)
        self.lock = threading.Lock()
        self.counter = 0
        # Seconds subtracted from auth_time; the next-UI smoke
        # sets this so its login is stale for sudo and the
        # fresh-auth step is exercised. A prompt=login
        # authorize (fresh re-authentication) resets it.
        self.auth_age_secs = 0
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, body=b"", headers=None):
                self.send_response(code)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def reply_json(self, code, value):
                self.reply(
                    code,
                    json.dumps(value).encode(),
                    {"Content-Type": "application/json"},
                )

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                query = dict(urllib.parse.parse_qsl(parsed.query))
                base = f"http://127.0.0.1:{stub.port}"
                if parsed.path == "/.well-known/openid-configuration":
                    self.reply_json(200, {
                        "issuer": base,
                        "authorization_endpoint": f"{base}/authorize",
                        "token_endpoint": f"{base}/token",
                        "jwks_uri": f"{base}/jwks",
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["HS256"],
                        "scopes_supported": ["openid", "profile", "groups"],
                        "grant_types_supported": ["authorization_code"],
                        "token_endpoint_auth_methods_supported": [
                            "client_secret_basic"
                        ],
                    })
                elif parsed.path == "/jwks":
                    # HS256 verifies against the client secret; no
                    # asymmetric keys to publish.
                    self.reply_json(200, {"keys": []})
                elif parsed.path == "/authorize":
                    if query.get("prompt") == "login":
                        stub.auth_age_secs = 0
                    with stub.lock:
                        stub.counter += 1
                        code = f"e2e-code-{stub.counter}"
                    stub.codes[code] = query
                    location = (
                        query["redirect_uri"]
                        + "?"
                        + urllib.parse.urlencode(
                            {"code": code, "state": query["state"]}
                        )
                    )
                    self.reply(302, headers={"Location": location})
                else:
                    self.reply(404)

            def do_POST(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                if parsed.path == "/token":
                    form = dict(urllib.parse.parse_qsl(raw.decode()))
                    auth = stub.codes.pop(form.get("code", ""), None)
                    if auth is None or form.get("grant_type") != "authorization_code":
                        self.reply_json(400, {"error": "invalid_grant"})
                        return
                    # PKCE S256: verifier must hash to the challenge
                    # from the authorize request.
                    verifier = form.get("code_verifier", "")
                    challenge = b64url(
                        hashlib.sha256(verifier.encode()).digest()
                    )
                    if challenge != auth.get("code_challenge"):
                        self.reply_json(400, {"error": "invalid_grant"})
                        return
                    now = int(time.time())
                    header = {"alg": "HS256", "typ": "JWT"}
                    claims = {
                        "iss": f"http://127.0.0.1:{stub.port}",
                        "aud": CLIENT_ID,
                        "sub": "e2e-admin",
                        "exp": now + 600,
                        "iat": now,
                        "auth_time": now - stub.auth_age_secs,
                        "nonce": auth["nonce"],
                        "groups": ["admins"],
                        "amr": ["pwd", "totp"],
                    }
                    # preferred_username lands in the ID token
                    # only when the claims parameter asks for it
                    # there (#627), like a minimal-ID-token
                    # provider.
                    requested = json.loads(auth.get("claims") or "{}")
                    if "preferred_username" in requested.get(
                        "id_token", {}
                    ):
                        claims["preferred_username"] = "alice-e2e"
                    signing = (
                        b64url(json.dumps(header).encode())
                        + "."
                        + b64url(json.dumps(claims).encode())
                    )
                    signature = hmac.new(
                        CLIENT_SECRET.encode(),
                        signing.encode(),
                        hashlib.sha256,
                    ).digest()
                    self.reply_json(200, {
                        "access_token": "e2e-access-token",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "id_token": signing + "." + b64url(signature),
                    })
                elif parsed.path == "/discord/webhook":
                    content = json.loads(raw)["content"]
                    with stub.lock:
                        stub.counter += 1
                        message_id = f"msg-{stub.counter}"
                        stub.messages.append(("send", content))
                    self.reply_json(200, {"id": message_id})
                else:
                    self.reply(404)

            def do_PATCH(self):
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                if parsed.path.startswith("/discord/webhook/messages/"):
                    with stub.lock:
                        stub.messages.append(
                            ("edit", json.loads(raw)["content"])
                        )
                    self.reply_json(200, {})
                else:
                    self.reply(404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def wait_message(self, needle, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                for kind, content in self.messages:
                    if needle in content:
                        return kind, content
            time.sleep(0.1)
        raise AssertionError(f"no stub message containing {needle!r}")


class TlsProxy:
    """TLS-terminating TCP proxy in front of the plain server.

    The executor dials wss:// to this proxy; bytes are forwarded
    verbatim to the server port, so the WebSocket upgrade and the
    Noise channel inside it run exactly as through a deployment
    reverse proxy. Records each TLS connection version so the
    harness can assert the channel really arrived over TLS.
    """

    def __init__(self, cert_file, key_file, upstream_port):
        self.versions = []
        self.lock = threading.Lock()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        proxy = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    tls = context.wrap_socket(
                        self.request, server_side=True
                    )
                except (ssl.SSLError, OSError):
                    return
                with proxy.lock:
                    proxy.versions.append(tls.version())
                try:
                    upstream = socket.create_connection(
                        ("127.0.0.1", upstream_port), timeout=30
                    )
                except OSError:
                    tls.close()
                    return
                threads = [
                    threading.Thread(
                        target=proxy._pump, args=(tls, upstream),
                        daemon=True,
                    ),
                    threading.Thread(
                        target=proxy._pump, args=(upstream, tls),
                        daemon=True,
                    ),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()

        self.server = socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), Handler
        )
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    @staticmethod
    def _pump(source, sink):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                sink.sendall(data)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()


class Browser:
    """Minimal cookie-keeping HTTP client; redirects are manual.

    Cookies are replayed verbatim, so the Secure attribute on the
    UI session and CSRF cookies does not block plain-http localhost.
    """

    def __init__(self):
        self.cookies = {}

    def request(self, method, url, form=None, json_body=None):
        parsed = urllib.parse.urlparse(url)
        body = None
        headers = {}
        if self.cookies:
            headers["Cookie"] = "; ".join(
                f"{name}={value}" for name, value in self.cookies.items()
            )
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if json_body is not None:
            body = json.dumps(json_body).encode()
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection(
            parsed.hostname, parsed.port, timeout=30
        )
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read().decode(errors="replace")
        for name, value in response.getheaders():
            if name.lower() == "set-cookie":
                pair = value.split(";", 1)[0]
                if "=" in pair:
                    cookie_name, cookie_value = pair.split("=", 1)
                    if cookie_value:
                        self.cookies[cookie_name.strip()] = cookie_value.strip()
                    else:
                        self.cookies.pop(cookie_name.strip(), None)
        location = response.getheader("Location")
        conn.close()
        return response.status, location, data


class WsClient:
    """Minimal WebSocket client for the next-UI invalidation feed.

    Stdlib only: raw HTTP upgrade, then unmasked server frames.
    Client frames are masked as the protocol requires.
    """

    def __init__(self, base, cookies):
        parsed = urllib.parse.urlparse(base)
        self.sock = socket.create_connection(
            (parsed.hostname, parsed.port), timeout=30
        )
        self.buf = b""
        key = base64.b64encode(os.urandom(16)).decode()
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        self.sock.sendall((
            "GET /ui/next/events HTTP/1.1\r\n"
            f"Host: {parsed.hostname}:{parsed.port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            f"Origin: {base}\r\nCookie: {cookie}\r\n\r\n"
        ).encode())
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            check(bool(chunk), "next-UI events upgrade answers")
            self.buf += chunk
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        check(
            b" 101 " in head.split(b"\r\n", 1)[0],
            f"next-UI events upgrade is 101 ({head[:80]!r})",
        )

    def _read(self, count):
        while len(self.buf) < count:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise AssertionError("next-UI events socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:count], self.buf[count:]
        return out

    def recv_json(self, timeout=30):
        self.sock.settimeout(timeout)
        while True:
            first, second = self._read(2)
            opcode = first & 0x0F
            length = second & 0x7F
            if length == 126:
                length = int.from_bytes(self._read(2), "big")
            elif length == 127:
                length = int.from_bytes(self._read(8), "big")
            payload = self._read(length) if length else b""
            if opcode == 1:
                return json.loads(payload)
            if opcode == 8:
                raise AssertionError("next-UI events socket closed by server")
            # Ping/pong/control frames carry no event; keep reading.

    def wait_invalidate(self, kind, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            event = self.recv_json(timeout=max(1, deadline - time.time()))
            if event.get("type") == "invalidate" and kind in event.get(
                "kinds", []
            ):
                return event
        raise AssertionError(f"no {kind} invalidation over the socket")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def clean_env(extra):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("MUSECUTOR_")
        and key.lower() not in ("http_proxy", "https_proxy", "all_proxy")
    }
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env.update(extra)
    return env


def run(binary, args, env=None, timeout=60):
    result = subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", default="target/debug")
    parser.add_argument(
        "--log-dir",
        default=None,
        help="write spawned-process logs here and copy audit logs "
        "here, for CI failure artifacts",
    )
    args = parser.parse_args()
    bin_dir = os.path.abspath(args.bin_dir)
    log_dir = os.path.abspath(args.log_dir) if args.log_dir else None
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    user = getpass.getuser()

    def binary(name):
        path = os.path.join(bin_dir, name)
        check(os.access(path, os.X_OK), f"binary exists: {name}")
        return path

    keygen = binary("musecutor-keygen")
    channel_keygen = binary("musecutor-channel-keygen")
    server_bin = binary("musecutor-server")
    executor_bin = binary("musecutor-executor")
    helper_bin = binary("musecutor-root-helper")
    client_bin = binary("musecutor-client")

    stub = Stub()
    processes = []
    proxies = []
    # Not a TemporaryDirectory context manager: the finally
    # block copies audit logs out before removing the directory.
    work = tempfile.mkdtemp(prefix="musecutor-e2e-")
    try:
            # --- key ceremony with the real keygens ---
            issuer_dir = os.path.join(work, "issuer")
            result = run(keygen, [issuer_dir, KID])
            check(result.returncode == 0, f"keygen runs: {result.stderr}")
            match = re.search(
                r"MUSECUTOR_MASTER_TOKEN_SHA384_HEX=([0-9a-f]{96})",
                result.stdout,
            )
            check(match is not None, "keygen prints master-token hash")
            master_hash = match.group(1)
            match = re.search(
                r"vapid public key: ([A-Za-z0-9_-]{87})", result.stdout
            )
            check(match is not None, "keygen prints VAPID public key")
            vapid_public = base64.urlsafe_b64decode(
                match.group(1) + "=="
            )
            check(
                len(vapid_public) == 65 and vapid_public[0] == 0x04,
                "VAPID public key is an uncompressed P-256 point",
            )
            vapid_path = os.path.join(issuer_dir, "vapid-private.key")
            check(
                os.path.getsize(vapid_path) == 32,
                "vapid-private.key holds a raw 32-byte scalar",
            )
            check(
                stat.S_IMODE(os.stat(vapid_path).st_mode) == 0o600,
                "vapid-private.key is owner-only",
            )
            with open(os.path.join(issuer_dir, "master-token")) as handle:
                master_token = handle.read().strip()

            channel_hex = {}
            for name in ("coordinator", "executor"):
                result = run(
                    channel_keygen, [os.path.join(work, name)]
                )
                check(
                    result.returncode == 0,
                    f"channel-keygen {name}: {result.stderr}",
                )
                match = re.search(
                    r"channel public key hex: ([0-9a-f]{64})",
                    result.stdout,
                )
                check(match is not None, f"channel-keygen {name} prints hex")
                channel_hex[name] = match.group(1)

            server_port = free_port()
            base = f"http://127.0.0.1:{server_port}"
            stub_base = f"http://127.0.0.1:{stub.port}"

            def spawn(name, argv, env):
                log = open(
                    os.path.join(log_dir or work, f"{name}.log"), "wb"
                )
                proc = subprocess.Popen(
                    argv, stdout=log, stderr=subprocess.STDOUT, env=env
                )
                processes.append((name, proc, log))
                return proc

            # --- root helper ---
            # Elevated execution requires the helper to run as
            # root (execution-identity check); use passwordless
            # sudo where the harness itself is not root, as on
            # CI runners.
            helper_dir = os.path.join(work, "helper")
            os.mkdir(helper_dir)
            helper_socket = os.path.join(helper_dir, "helper.sock")
            if os.geteuid() != 0:
                # Model the deployment trust shape the helper
                # enforces (#555): issuer public keys root-owned
                # and not group/other-writable, socket parent
                # root-owned 0750 with the socket group. The
                # keygen ran as the harness user, so hand the
                # public keys and socket directory to root; the
                # executor still reads the keys and traverses
                # the directory through group access.
                group = grp.getgrgid(os.getgid()).gr_name
                for argv in (
                    ["sudo", "-n", "chown", "root:root",
                     os.path.join(issuer_dir, "issuer-ed25519.pub"),
                     os.path.join(issuer_dir, "issuer-ml-dsa-65.pub")],
                    ["sudo", "-n", "chmod", "0644",
                     os.path.join(issuer_dir, "issuer-ed25519.pub"),
                     os.path.join(issuer_dir, "issuer-ml-dsa-65.pub")],
                    ["sudo", "-n", "chown", f"root:{group}", helper_dir],
                    ["sudo", "-n", "chmod", "0750", helper_dir],
                ):
                    result = subprocess.run(
                        argv, capture_output=True, text=True,
                    )
                    check(
                        result.returncode == 0,
                        f"helper trust setup {' '.join(argv[2:4])}: "
                        f"{result.stderr}",
                    )
            helper_env = clean_env({
                "MUSECUTOR_MACHINE": MACHINE,
                "MUSECUTOR_SUDO_ALLOWED_USERS": user,
                "MUSECUTOR_ISSUER_KID": KID,
                "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.pub"),
                "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.pub"),
                "MUSECUTOR_HELPER_AUDIT_LOG": os.path.join(work, "helper-audit.jsonl"),
                "MUSECUTOR_HELPER_SOCKET": helper_socket,
                # Executor (harness user) must connect to the
                # root-owned socket: group access, mode 0660.
                "MUSECUTOR_HELPER_SOCKET_GROUP":
                    grp.getgrgid(os.getgid()).gr_name,
            })
            if os.geteuid() == 0:
                helper_argv = [helper_bin]
                elevated_user = user
            else:
                helper_argv = [
                    "sudo", "-n", "env",
                    *(
                        f"{key}={value}"
                        for key, value in helper_env.items()
                        if key.startswith("MUSECUTOR_")
                    ),
                    helper_bin,
                ]
                elevated_user = "root"
            spawn("helper", helper_argv, helper_env)

            # --- server ---
            spawn("server", [server_bin], clean_env({
                "MUSECUTOR_BIND": f"127.0.0.1:{server_port}",
                "MUSECUTOR_DB": os.path.join(work, "server.sqlite3"),
                "MUSECUTOR_MASTER_TOKEN_SHA384_HEX": master_hash,
                "MUSECUTOR_ALLOWED_MACHINES": MACHINE,
                "MUSECUTOR_ALLOWED_USERS": user,
                "MUSECUTOR_DISCORD_WEBHOOK_URL":
                    f"{stub_base}/discord/webhook",
                "MUSECUTOR_ISSUER_KID": KID,
                "MUSECUTOR_ISSUER_ED25519_SEED_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.seed"),
                "MUSECUTOR_ISSUER_ML_DSA_65_SEED_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.seed"),
                "MUSECUTOR_APPROVAL_BASE": base,
                "MUSECUTOR_OIDC_ISSUER": stub_base,
                "MUSECUTOR_OIDC_CLIENT_ID": CLIENT_ID,
                "MUSECUTOR_OIDC_REDIRECT_URI": f"{base}/ui/callback",
                "MUSECUTOR_OIDC_CLIENT_SECRET": CLIENT_SECRET,
                "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE": os.path.join(
                    work, "coordinator", "channel-private.key"
                ),
                "MUSECUTOR_EXECUTOR_ALLOWLIST":
                    f"{MACHINE}/{user}={channel_hex['executor']}",
                # Push configured from the keygen-generated
                # VAPID key (#768): server startup below proves
                # the loader accepts the generated scalar.
                "MUSECUTOR_VAPID_PRIVATE_KEY_FILE": vapid_path,
                "MUSECUTOR_VAPID_SUBJECT": "mailto:ops@example.test",
            }))

            browser = Browser()
            deadline = time.time() + 30
            while True:
                try:
                    status, _, body = browser.request(
                        "GET", f"{base}/healthz"
                    )
                    if status == 200 and body.strip() == "ok":
                        break
                except OSError:
                    pass
                check(time.time() < deadline, "server healthz within 30s")
                time.sleep(0.2)
            print("ok: server healthz")

            # --- TLS proxy for the executor channel (wss://) ---
            tls_ca = os.path.join(work, "tls-ca.pem")
            tls_chain = os.path.join(work, "tls-leaf-chain.pem")
            tls_key = os.path.join(work, "tls-leaf-key.pem")
            with open(tls_ca, "w") as handle:
                handle.write(TLS_CA_CERT_PEM)
            with open(tls_chain, "w") as handle:
                handle.write(TLS_LEAF_CERT_PEM)
                handle.write(TLS_CA_CERT_PEM)
            with open(tls_key, "w") as handle:
                handle.write(TLS_LEAF_KEY_PEM)
            os.chmod(tls_key, 0o600)
            tls_proxy = TlsProxy(tls_chain, tls_key, server_port)
            proxies.append(tls_proxy)

            # --- executor as the current user ---
            audit_log = os.path.join(work, "executor-audit.jsonl")

            def spawn_executor():
                return spawn("executor", [executor_bin], clean_env({
                    "MUSECUTOR_MACHINE": MACHINE,
                    "MUSECUTOR_USER": user,
                    "MUSECUTOR_HELPER_SOCKET": helper_socket,
                    # Executor (harness user) must connect to the
                    # root-owned socket: group access, mode 0660.
                    "MUSECUTOR_HELPER_SOCKET_GROUP":
                    grp.getgrgid(os.getgid()).gr_name,
                    "MUSECUTOR_ISSUER_KID": KID,
                    "MUSECUTOR_ISSUER_ED25519_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ed25519.pub"),
                    "MUSECUTOR_ISSUER_ML_DSA_65_PUBLIC_KEY_FILE":
                    os.path.join(issuer_dir, "issuer-ml-dsa-65.pub"),
                    "MUSECUTOR_AUDIT_LOG": audit_log,
                    "MUSECUTOR_JOB_DIR": os.path.join(work, "jobs"),
                    "MUSECUTOR_CHANNEL_URL":
                    f"wss://127.0.0.1:{tls_proxy.port}/v1/channel",
                    # Trust the harness CA on top of the webpki roots.
                "SSL_CERT_FILE": tls_ca,
                    "MUSECUTOR_CHANNEL_PRIVATE_KEY_FILE": os.path.join(
                    work, "executor", "channel-private.key"
                ),
                    "MUSECUTOR_COORDINATOR_PUBLIC_KEY_HEX":
                    channel_hex["coordinator"],
                    # Transfer is refused without both explicit
                    # limits; size for the payload below.
                    "MUSECUTOR_TRANSFER_MAX_FILE_BYTES": "1048576",
                    "MUSECUTOR_TRANSFER_MAX_CONCURRENT": "2",
                }))

            executor_proc = spawn_executor()
            deadline = time.time() + 30
            while not os.path.exists(helper_socket):
                check(time.time() < deadline, "helper socket within 30s")
                time.sleep(0.1)
            print("ok: root helper bound its socket")
            time.sleep(1)  # executor channel connect + hello

            client_env = clean_env({
                "MUSECUTOR_BASE_URL": base,
                "MUSECUTOR_BEARER_TOKEN": master_token,
            })

            # --- negative: wrong master token ---
            wrong = run(client_bin, [
                "start-session", MACHINE, user,
                "--session-file", os.path.join(work, "wrong.json"),
                "E2E wrong-token probe.",
            ], env=clean_env({
                "MUSECUTOR_BASE_URL": base,
                "MUSECUTOR_BEARER_TOKEN": "wrong-token",
            }))
            check(wrong.returncode != 0, "wrong master token refused")

            # --- login through the stub OIDC provider ---
            status, location, _ = browser.request("GET", f"{base}/ui/login")
            check(
                status in (302, 303) and location
                and location.startswith(f"{stub_base}/authorize"),
                f"login redirects to provider ({status})",
            )
            status, location, _ = browser.request("GET", location)
            check(
                status == 302 and location
                and location.startswith(f"{base}/ui/callback"),
                "provider redirects back with code",
            )
            status, location, _ = browser.request("GET", location)
            check(
                status in (302, 303),
                f"callback establishes UI session ({status})",
            )
            status, _, body = browser.request("GET", f"{base}/ui/next/pending")
            check(status == 200, "pending page loads after login")

            def start_session(session_file, purpose, sudo=False):
                argv = [
                    client_bin, "start-session", MACHINE, user,
                    "--session-file", session_file,
                ]
                if sudo:
                    argv.append("--sudo")
                argv.append(purpose)
                return subprocess.Popen(
                    argv,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=client_env,
                )

            def csrf_from(page):
                match = re.search(
                    r'name="csrf-token" content="([^"]+)"', page
                )
                check(match is not None, "CSRF token present in shell")
                return html.unescape(match.group(1))

            def approve(request_id, sudo=False):
                status, _, page = browser.request(
                    "GET", f"{base}/ui/next/requests/{request_id}"
                )
                check(status == 200, "approval page renders")
                status, _, body = browser.request(
                    "POST",
                    f"{base}/ui/next/api/requests/{request_id}/approve",
                    json_body={
                        "csrf": csrf_from(page),
                        "ttl_secs": 1800,
                        "sudo": sudo,
                    },
                )
                return status, body

            # --- approve a session, run commands ---
            session_file = os.path.join(work, "session.json")
            create_started = time.time()
            client = start_session(session_file, "E2E approved session.")
            _, ping = stub.wait_message("session request")
            match = re.search(r"/ui/next/requests/([A-Za-z0-9_-]+)", ping)
            check(match is not None, "Discord ping carries approval link")
            request_id = match.group(1)
            check(
                "E2E approved session." in ping,
                "Discord ping carries purpose",
            )
            status, body = approve(request_id)
            check(
                status == 200
                and json.loads(body).get("status") == "approved",
                f"approve succeeds ({status} {body.strip()})",
            )
            stdout, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"start-session completes ({stderr.strip()})",
            )
            metadata = json.loads(stdout)
            jti = metadata["jti"]
            check(metadata["machine"] == MACHINE, "session metadata machine")
            mode = stat.S_IMODE(os.stat(session_file).st_mode)
            check(mode == 0o600, f"session file mode 0600 (got {oct(mode)})")
            stub.wait_message("session minted")
            print("ok: Discord mint ping")

            # --- next-UI JSON snapshots over the same session ---
            for name in ("pending", "sessions", "audit", "executors"):
                status, _, body = browser.request(
                    "GET", f"{base}/ui/next/api/{name}"
                )
                snapshot = json.loads(body) if status == 200 else {}
                check(
                    status == 200 and "server_time" in snapshot,
                    f"next-UI {name} snapshot serves ({status})",
                )
            status, _, body = browser.request(
                "GET", f"{base}/ui/next/api/requests/{request_id}"
            )
            snapshot = json.loads(body) if status == 200 else {}
            check(
                snapshot.get("request", {}).get("status") == "approved",
                "next-UI request snapshot shows approved status",
            )
            status, _, body = browser.request(
                "GET", f"{base}/ui/next/api/sessions"
            )
            snapshot = json.loads(body) if status == 200 else {}
            check(
                any(
                    entry.get("jti") == jti
                    and entry.get("status") == "active"
                    for entry in snapshot.get("sessions", [])
                ),
                "next-UI sessions snapshot lists the minted session",
            )
            check(
                "token" not in body and "public_key" not in body,
                "next-UI sessions snapshot carries no token material",
            )
            entry = next(
                e for e in snapshot.get("sessions", [])
                if e.get("jti") == jti
            )
            check(
                entry.get("approver_username") == "alice-e2e"
                and entry.get("approver_subject") == "e2e-admin"
                and entry.get("command_count") == 0
                and entry.get("last_command_at") is None,
                "sessions snapshot approver username + idle activity",
            )
            status, _, body = Browser().request(
                "GET", f"{base}/ui/next/api/pending"
            )
            check(
                status == 401
                and json.loads(body).get("error") == "unauthorized",
                f"next-UI snapshot unauthenticated is JSON 401 ({status})",
            )

            def run_command(
                purpose, argv, session=None, elevate=False,
                timeout_secs=None,
            ):
                command = ["run-command"]
                if elevate:
                    command.append("--elevate")
                if timeout_secs is not None:
                    command += ["--timeout-secs", str(timeout_secs)]
                command += [session or session_file, purpose, "--", *argv]
                return run(
                    client_bin, command, env=client_env, timeout=60
                )

            result = run_command("E2E echo check.", ["echo", "e2e-hello"])
            check(
                result.returncode == 0 and "e2e-hello" in result.stdout,
                f"run-command echo (rc={result.returncode} "
                f"stdout={result.stdout.strip()[:200]!r} "
                f"stderr={result.stderr.strip()[:200]!r})",
            )
            status, _, body = browser.request(
                "GET", f"{base}/ui/next/api/sessions"
            )
            entry = next(
                e for e in json.loads(body).get("sessions", [])
                if e.get("jti") == jti
            )
            check(
                entry.get("command_count", 0) >= 1
                and entry.get("last_command_at") is not None,
                "sessions snapshot activity counts the command",
            )
            check(
                tls_proxy.versions
                and all(
                    version and version.startswith("TLSv1.")
                    for version in tls_proxy.versions
                ),
                "executor channel arrived over TLS "
                f"({tls_proxy.versions})",
            )
            time.sleep(1.1)  # command_id is jti + whole seconds
            result = run_command("E2E whoami check.", ["whoami"])
            check(
                result.returncode == 0 and user in result.stdout,
                f"run-command whoami is {user}",
            )
            with open(audit_log) as handle:
                audit = handle.read()
            check(
                "E2E echo check." in audit,
                "executor audit log records command purpose",
            )
            status, _, body = browser.request(
                "GET", f"{base}/ui/next/api/audit"
            )
            entries = json.loads(body).get("entries", []) if status == 200 else []
            decoded = ""
            for entry in entries:
                encoded = (entry.get("completion") or {}).get(
                    "stdout_base64url"
                )
                if encoded:
                    decoded += base64.urlsafe_b64decode(
                        encoded + "=" * (-len(encoded) % 4)
                    ).decode(errors="replace")
            check(
                status == 200 and "e2e-hello" in decoded,
                "coordinator audit snapshot shows recorded command output",
            )

            # --- command duration in audit (#622) ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            result = run_command(
                "E2E duration check.", ["sh", "-c", "sleep 1.2"]
            )
            check(result.returncode == 0, "duration sleep command exits 0")
            status, _, body = browser.request(
                "GET", f"{base}/ui/next/api/audit"
            )
            entries = json.loads(body).get("entries", []) if status == 200 else []
            duration_entry = next(
                (e for e in entries if e.get("purpose") == "E2E duration check."),
                {},
            )
            duration_ms = (duration_entry.get("completion") or {}).get(
                "duration_ms"
            )
            check(
                isinstance(duration_ms, int) and 1200 <= duration_ms < 30000,
                f"audit snapshot records command duration ({duration_ms}ms)",
            )

            # --- large streamed output, both streams ---
            # Well over the 32 KiB channel frame cap on stdout
            # and stderr: the whole output must survive the
            # executor stream, the coordinator NDJSON relay,
            # and client assembly byte-exact (#68, #328).
            time.sleep(1.1)  # command_id is jti + whole seconds
            stdout_len = 200_000
            stderr_len = 50_000
            result = run_command(
                "E2E large streamed output check.",
                [
                    "sh", "-c",
                    f"head -c {stdout_len} /dev/zero | tr '\\0' x; "
                    f"head -c {stderr_len} /dev/zero | tr '\\0' y >&2",
                ],
            )
            check(
                result.returncode == 0,
                "large streamed command exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            payload = json.loads(result.stdout)
            response = payload["response"]
            check(
                response["stdout"] == "x" * stdout_len,
                "large streamed stdout is byte-exact "
                f"({len(response['stdout'])} of {stdout_len} bytes)",
            )
            check(
                response["stderr"] == "y" * stderr_len,
                "large streamed stderr is byte-exact "
                f"({len(response['stderr'])} of {stderr_len} bytes)",
            )
            with open(audit_log) as handle:
                completions = [
                    json.loads(line) for line in handle
                    if line.strip()
                ]
            completion = [
                entry for entry in completions
                if entry.get("event") == "completion"
                and entry.get("purpose")
                == "E2E large streamed output check."
            ]
            check(
                len(completion) == 1,
                "executor audit log has one large-output "
                f"completion record ({len(completion)})",
            )
            completion = completion[0]
            check(
                completion["stdout_bytes"] == stdout_len
                and completion["stderr_bytes"] == stderr_len,
                "audit completion byte counts match streamed "
                f"output ({completion['stdout_bytes']}/"
                f"{completion['stderr_bytes']})",
            )
            check(
                completion["stdout_truncated"] is True
                and completion["stderr_truncated"] is False,
                "audit output cap truncates only the stream "
                "over the cap",
            )
            print("ok: large streamed output byte-exact")

            # --- file upload and download, byte-exact ---
            # 700,001 deterministic bytes span multiple
            # 18 KiB transfer chunks and multiple 32-chunk
            # upload batches (#58, #353).
            payload = bytes(
                (index * 31 + 7) % 256 for index in range(700_001)
            )
            payload_hash = hashlib.sha384(payload).hexdigest()
            upload_src = os.path.join(work, "upload-src.bin")
            upload_dst = os.path.join(work, "upload-dst.bin")
            download_dst = os.path.join(work, "download-dst.bin")
            with open(upload_src, "wb") as handle:
                handle.write(payload)
            result = run(client_bin, [
                "upload", session_file,
                "E2E file upload check.", "--",
                upload_src, upload_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(upload_dst, "rb") as handle:
                uploaded = handle.read()
            check(
                uploaded == payload
                and hashlib.sha384(uploaded).hexdigest()
                == payload_hash,
                "uploaded bytes are byte-exact "
                f"({len(uploaded)} of {len(payload)} bytes)",
            )
            result = run(client_bin, [
                "download", session_file,
                "E2E file download check.", "--",
                upload_dst, download_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "download exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(download_dst, "rb") as handle:
                downloaded = handle.read()
            check(
                downloaded == payload
                and hashlib.sha384(downloaded).hexdigest()
                == payload_hash,
                "downloaded bytes are byte-exact "
                f"({len(downloaded)} of {len(payload)} bytes)",
            )
            with open(audit_log) as handle:
                audit = handle.read()
            check(
                "E2E file upload check." in audit
                and "E2E file download check." in audit,
                "executor audit log records transfer purposes",
            )
            print("ok: file upload and download byte-exact")

            # --- interrupted download resumes by transfer ID ---
            # A retained temp holding the first 100,000 bytes
            # plus the printed transfer ID is the whole resume
            # state: a new client process re-prepares under
            # that ID, the start body carries offset 100000
            # under a fresh proof, and only the tail streams.
            resume_dst = os.path.join(work, "download-resume.bin")
            resume_id = "BwcHBwcHBwcHBwcHBwcHBw"
            resume_temp = os.path.join(
                work, f".musecutor-download-{resume_id}.part"
            )
            with open(resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "download", "--transfer-id", resume_id,
                session_file,
                "E2E resumed download check.", "--",
                upload_dst, resume_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "resumed download exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(resume_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(resume_temp),
                "resumed download byte-exact, temp landed "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: interrupted download resumed byte-exact")

            # --- interrupted upload resumes by transfer ID ---
            # A retained executor temp holding the first
            # 100,000 bytes plus the transfer ID is the whole
            # resume state (#550): re-presenting the identical
            # body under a fresh proof acks the retained
            # offset and only the tail streams. Same session
            # first, then a fresh approved session.
            upload_resume_id = "CAgICAgICAgICAgICAgICA"
            upload_resume_dst = os.path.join(work, "upload-resume.bin")
            upload_resume_temp = os.path.join(
                work, f".musecutor-upload-{upload_resume_id}.part"
            )
            with open(upload_resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "upload", "--transfer-id", upload_resume_id,
                session_file,
                "E2E resumed upload check.", "--",
                upload_src, upload_resume_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "resumed upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(upload_resume_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(upload_resume_temp),
                "resumed upload byte-exact, temp landed "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: interrupted upload resumed byte-exact")

            # --- detached job survives into a fresh session ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            result = run(client_bin, [
                "run-command", "--detach", session_file,
                "E2E detached job check.", "--",
                "sh", "-c", "printf detached-hello; sleep 60",
            ], env=client_env, timeout=60)
            check(
                result.returncode == 0,
                "detached start exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            job_record = json.loads(result.stdout)
            job_id = job_record["id"]
            check(
                job_record["state"] == "running"
                and len(job_id) == 32,
                f"detached start returns running job {job_id}",
            )

            # Fresh session: a second approval re-authorizes
            # the same transfer ID and hash (#550).
            wait = create_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            fresh_file = os.path.join(work, "fresh-session.json")
            fresh_started = time.time()
            client = start_session(fresh_file, "E2E fresh session.")
            _, ping = stub.wait_message("E2E fresh session.")
            request_id = re.search(
                r"/ui/next/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, body = approve(request_id)
            check(
                status == 200
                and json.loads(body).get("status") == "approved",
                f"fresh approve succeeds ({status} {body.strip()})",
            )
            _, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"fresh start-session completes ({stderr.strip()})",
            )
            stub.wait_message("session minted")
            fresh_dst = os.path.join(work, "upload-fresh-resume.bin")
            with open(upload_resume_temp, "wb") as handle:
                handle.write(payload[:100_000])
            result = run(client_bin, [
                "upload", "--transfer-id", upload_resume_id,
                fresh_file,
                "E2E fresh-session resumed upload check.", "--",
                upload_src, fresh_dst,
            ], env=client_env, timeout=120)
            check(
                result.returncode == 0,
                "fresh-session resumed upload exits 0 "
                f"({result.returncode} {result.stderr.strip()[:200]})",
            )
            with open(fresh_dst, "rb") as handle:
                resumed = handle.read()
            check(
                resumed == payload
                and hashlib.sha384(resumed).hexdigest()
                == payload_hash
                and not os.path.exists(upload_resume_temp),
                "fresh-session resumed upload byte-exact "
                f"({len(resumed)} of {len(payload)} bytes)",
            )
            print("ok: upload resumed under fresh session byte-exact")

            # Poll, read, and kill the detached job from the
            # fresh session (#671).
            time.sleep(1.1)
            result = run(client_bin, [
                "job-status", fresh_file,
                "E2E detached job status check.", "--", job_id,
            ], env=client_env, timeout=60)
            check(
                result.returncode == 0
                and json.loads(result.stdout)["state"] == "running",
                "fresh-session job-status reports running "
                f"({result.stdout.strip()[:200]})",
            )
            time.sleep(1.1)
            result = run(client_bin, [
                "job-output", "--offset", "9", fresh_file,
                "E2E detached job output check.", "--", job_id,
            ], env=client_env, timeout=60)
            check(
                result.returncode == 0
                and result.stdout == "hello"
                and "next_offset=14" in result.stderr,
                "fresh-session job-output resumes at offset "
                f"({result.stdout!r} {result.stderr.strip()[:200]})",
            )
            time.sleep(1.1)
            result = run(client_bin, [
                "job-kill", fresh_file,
                "E2E detached job kill check.", "--", job_id,
            ], env=client_env, timeout=60)
            check(
                result.returncode == 0
                and json.loads(result.stdout)["killed"] is True,
                "fresh-session job-kill signals the job",
            )
            with open(audit_log) as handle:
                audit = handle.read()
            check(
                '"event":"job_started"' in audit
                and '"event":"job_killed"' in audit
                and "job-start sh -c" in audit,
                "executor audit records job lifecycle",
            )
            print("ok: detached job polled, read, killed from fresh session")

            # --- command timeout kills the process group ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            pid_file = os.path.join(work, "timeout-child.pid")
            started = time.time()
            result = run_command(
                "E2E command timeout check.",
                [
                    "sh", "-c",
                    f"sleep 30 & echo $! > {pid_file}; wait",
                ],
                timeout_secs=2,
            )
            elapsed = time.time() - started
            check(
                elapsed < 20,
                f"timeout returns promptly ({elapsed:.1f}s)",
            )
            payload = json.loads(result.stdout)
            check(
                payload["response"]["timed_out"] is True,
                "timed-out final reported "
                f"({result.stdout.strip()[:200]})",
            )
            with open(pid_file) as handle:
                child_pid = int(handle.read().strip())
            deadline = time.time() + 5
            while True:
                try:
                    os.kill(child_pid, 0)
                except ProcessLookupError:
                    break
                check(
                    time.time() < deadline,
                    "timeout kills the whole process group "
                    f"(child {child_pid} still alive)",
                )
                time.sleep(0.1)
            print("ok: command timeout kills process group")

            # --- executor death mid-command fails fast (#599) ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            child_pid_file = os.path.join(work, "orphan-child.pid")
            long_client = subprocess.Popen(
                [
                    client_bin, "run-command", session_file,
                    "E2E executor death check.", "--",
                    "sh", "-c",
                    f"echo $$ > {child_pid_file}; exec sleep 30",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=client_env,
            )
            deadline = time.time() + 30
            while not os.path.exists(child_pid_file):
                check(
                    time.time() < deadline,
                    "executor-death command child started",
                )
                time.sleep(0.1)
            with open(child_pid_file) as handle:
                orphan_pid = int(handle.read().strip())
            killed_at = time.time()
            executor_proc.kill()  # SIGKILL: no cleanup runs
            executor_proc.wait(timeout=10)
            stdout, stderr = long_client.communicate(timeout=60)
            check(
                time.time() - killed_at < 30,
                "executor death ends the long command promptly "
                f"({time.time() - killed_at:.1f}s, not the 130s "
                "relay deadline)",
            )
            check(
                long_client.returncode != 0
                and "executor_disconnected" in stdout,
                "executor death yields executor_disconnected "
                f"({stdout.strip()[:200]} {stderr.strip()[:200]})",
            )
            # The orphaned sleep is the documented residual
            # (#599): PDEATHSIG would need unsafe pre_exec in a
            # zero-unsafe workspace, so only the coordinator
            # fast-fail is asserted; clean the orphan up here.
            try:
                os.kill(orphan_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            print("ok: executor death fails fast")
            executor_proc = spawn_executor()
            time.sleep(2)  # channel reconnect + hello
            result = run_command(
                "E2E after executor restart.", ["echo", "back"]
            )
            check(
                result.returncode == 0 and "back" in result.stdout,
                "respawned executor serves commands",
            )

            # --- double fault: recovered drop, then death
            # inside the first grace keeps the full second
            # grace (#607) ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            child_pid_file = os.path.join(work, "double-fault.pid")
            long_client = subprocess.Popen(
                [
                    client_bin, "run-command", session_file,
                    "E2E double fault check.", "--",
                    "sh", "-c",
                    f"echo $$ > {child_pid_file}; exec sleep 60",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=client_env,
            )
            deadline = time.time() + 30
            while not os.path.exists(child_pid_file):
                check(
                    time.time() < deadline,
                    "double-fault command child started",
                )
                time.sleep(0.1)
            with open(child_pid_file) as handle:
                orphan_pid = int(handle.read().strip())
            # Brief drop that recovers: kill and respawn at
            # once, so the instance reconnects well inside the
            # 15-second grace and the relay stays pending.
            dropped_at = time.time()
            executor_proc.kill()
            executor_proc.wait(timeout=10)
            executor_proc = spawn_executor()
            time.sleep(2)  # channel reconnect + hello
            # Die again 13 seconds after the first drop: the
            # stale first timer would fire 2 seconds later,
            # but the client must get the full second grace.
            while time.time() - dropped_at < 13:
                time.sleep(0.1)
            killed_at = time.time()
            executor_proc.kill()
            executor_proc.wait(timeout=10)
            stdout, stderr = long_client.communicate(timeout=60)
            elapsed = time.time() - killed_at
            check(
                12 <= elapsed < 30,
                "second absence gets its full grace "
                f"({elapsed:.1f}s after the kill, not the "
                "stale timer's ~2s)",
            )
            check(
                long_client.returncode != 0
                and "executor_disconnected" in stdout,
                "double fault yields executor_disconnected "
                f"({stdout.strip()[:200]} {stderr.strip()[:200]})",
            )
            try:
                os.kill(orphan_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            print("ok: double fault keeps full second grace")
            executor_proc = spawn_executor()
            time.sleep(2)  # channel reconnect + hello
            result = run_command(
                "E2E after double fault.", ["echo", "back"]
            )
            check(
                result.returncode == 0 and "back" in result.stdout,
                "executor serves after double fault",
            )

            # --- revoke mid-command cancels it ---
            time.sleep(1.1)  # command_id is jti + whole seconds
            long_client = subprocess.Popen(
                [
                    client_bin, "run-command", session_file,
                    "E2E revoke mid-command check.", "--",
                    "sleep", "30",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=client_env,
            )
            deadline = time.time() + 30
            while True:
                with open(audit_log) as handle:
                    if "E2E revoke mid-command check." in handle.read():
                        break
                check(
                    time.time() < deadline,
                    "long command reached executor audit log",
                )
                time.sleep(0.1)

            # --- revoke, next command refused ---
            status, _, page = browser.request(
                "GET", f"{base}/ui/next/sessions"
            )
            check(status == 200, "sessions page loads")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/next/api/sessions/{jti}/revoke",
                json_body={"csrf": csrf_from(page)},
            )
            check(
                status == 200
                and json.loads(body).get("status") == "revoked",
                f"revoke succeeds ({status})",
            )
            started = time.time()
            stdout, stderr = long_client.communicate(timeout=60)
            check(
                time.time() - started < 20,
                "revoke ends the long command promptly",
            )
            check(
                long_client.returncode == 125
                and "session_revoked" in stdout,
                "revoke mid-command yields session_revoked "
                f"({stdout.strip()[:200]} {stderr.strip()[:200]})",
            )
            deadline = time.time() + 10
            while True:
                with open(audit_log) as handle:
                    completions = [
                        json.loads(line) for line in handle
                        if line.strip()
                    ]
                cancelled = [
                    entry for entry in completions
                    if entry.get("event") == "completion"
                    and entry.get("purpose")
                    == "E2E revoke mid-command check."
                    and entry.get("cancelled") is True
                ]
                if cancelled:
                    break
                check(
                    time.time() < deadline,
                    "executor audit records cancelled completion",
                )
                time.sleep(0.1)
            print("ok: revoke mid-command cancels")
            time.sleep(1.1)
            result = run_command("E2E after revoke.", ["echo", "nope"])
            check(
                result.returncode != 0 or "nope" not in result.stdout,
                "command after revoke refused",
            )

            # --- deny a second request (create rate limit 10s) ---
            # The fresh-session create above is the most recent
            # create consuming the rate-limit budget, so the wait
            # is timed from it, not from the first create (#712).
            wait = fresh_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            denied_file = os.path.join(work, "denied.json")
            denied_started = time.time()
            client = start_session(denied_file, "E2E denied session.")
            _, ping = stub.wait_message("E2E denied session.")
            request_id = re.search(
                r"/ui/next/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, _, page = browser.request(
                "GET", f"{base}/ui/next/requests/{request_id}"
            )
            check(status == 200, "second approval page renders")
            status, _, body = browser.request(
                "POST",
                f"{base}/ui/next/api/requests/{request_id}/deny",
                json_body={"csrf": csrf_from(page)},
            )
            check(
                status == 200
                and json.loads(body).get("status") == "denied",
                "deny succeeds",
            )
            _, stderr = client.communicate(timeout=60)
            check(
                client.returncode != 0,
                f"denied start-session fails ({stderr.strip()})",
            )
            check(
                not os.path.exists(denied_file),
                "denied session file discarded",
            )

            # --- elevated command through the root helper ---
            wait = denied_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            sudo_file = os.path.join(work, "sudo-session.json")
            client = start_session(
                sudo_file, "E2E sudo session.", sudo=True
            )
            _, ping = stub.wait_message("E2E sudo session.")
            request_id = re.search(
                r"/ui/next/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            status, body = approve(request_id, sudo=True)
            check(
                status == 200
                and json.loads(body).get("status") == "approved",
                f"sudo approve succeeds ({status} {body.strip()})",
            )
            stdout, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"sudo start-session completes ({stderr.strip()})",
            )
            stub.wait_message("session minted")
            result = run_command(
                "E2E elevated whoami check.",
                ["whoami"],
                session=sudo_file,
                elevate=True,
            )
            check(
                result.returncode == 0 and elevated_user in result.stdout,
                "elevated run-command executes through helper "
                f"({result.stdout.strip()[:200]} "
                f"{result.stderr.strip()[:200]})",
            )
            # The helper audit log is owner-only (0600) and
            # root-owned when the helper ran via sudo, so the
            # unprivileged harness reads it back through sudo.
            helper_audit_path = os.path.join(
                work, "helper-audit.jsonl"
            )
            if os.geteuid() == 0:
                with open(helper_audit_path) as handle:
                    helper_audit = handle.read()
            else:
                helper_audit = subprocess.run(
                    ["sudo", "-n", "cat", helper_audit_path],
                    capture_output=True, text=True, check=True,
                ).stdout
            check(
                "E2E elevated whoami check." in helper_audit,
                "helper audit log records elevated command purpose",
            )
            print("ok: elevated command through root helper")

            # Sudo jobs are not detached (#672): the client
            # refuses --detach with --elevate and --elevate
            # on the job subcommands at parse time.
            for argv in (
                ["run-command", "--detach", "--elevate", sudo_file,
                 "E2E elevated detach refusal check.", "--",
                 "sleep", "60"],
                ["job-status", "--elevate", sudo_file,
                 "E2E elevated job-status refusal check.", "--",
                 job_id],
            ):
                result = run(client_bin, argv, env=client_env, timeout=60)
                check(
                    result.returncode != 0,
                    f"elevated detach surface refused {argv[:3]} "
                    f"({result.returncode} {result.stderr.strip()[:200]})",
                )
            print("ok: sudo jobs are not detached")


            # --- next-UI smoke: the assembled app surface ---
            # Fresh browser: shell requires login, login returns
            # to the shell, and every action below goes through
            # the real JSON endpoints and invalidation socket the
            # embedded app uses.
            nb = Browser()
            # Old entry points redirect to the next-UI
            # equivalents, preserving deep links; the
            # server-rendered pages and form endpoints are
            # deleted (#677).
            for old, new in (
                ("/ui/pending", "/ui/next/pending"),
                ("/ui/sessions", "/ui/next/sessions"),
                ("/ui/audit", "/ui/next/audit"),
                ("/ui/executors", "/ui/next/executors"),
                ("/ui/requests/some-request",
                 "/ui/next/requests/some-request"),
            ):
                status, location, _ = nb.request("GET", base + old)
                check(
                    status in (302, 303) and location
                    and location.endswith(new),
                    f"old entry {old} redirects to {new} ({status})",
                )
            status, location, _ = nb.request(
                "GET", f"{base}/ui/pending?legacy=1"
            )
            check(
                status in (302, 303) and location
                and location.endswith("/ui/next/pending"),
                f"legacy query redirects like the bare path ({status})",
            )
            status, _, _ = nb.request(
                "POST", f"{base}/ui/logout",
                form={"csrf": "x"},
            )
            check(
                status == 404,
                f"deleted form endpoint answers 404 ({status})",
            )
            # Stale second factor at login, so the sudo approval
            # below must go through fresh re-authentication.
            stub.auth_age_secs = 3600
            # Path routing (#632): the app root canonicalizes to
            # the first screen before any login redirect.
            status, location, _ = nb.request("GET", f"{base}/ui/next/")
            check(
                status in (302, 303)
                and location
                and location.endswith("/ui/next/pending"),
                f"next-UI root canonicalizes to pending ({status})",
            )
            status, location, _ = nb.request(
                "GET", f"{base}/ui/next/pending"
            )
            check(
                status in (302, 303)
                and location
                and "return_to=/ui/next/pending" in location,
                f"next-UI shell unauthenticated redirects to login ({status})",
            )
            if location.startswith("/"):
                location = base + location
            status, location, _ = nb.request("GET", location)
            check(
                status in (302, 303) and location
                and location.startswith(f"{stub_base}/authorize"),
                "next-UI login reaches the provider",
            )
            status, location, _ = nb.request("GET", location)
            status, location, _ = nb.request("GET", location)
            check(
                status in (302, 303),
                "next-UI login callback establishes the session",
            )
            status, _, shell = nb.request("GET", f"{base}/ui/next/pending")
            csrf_match = re.search(
                r'name="csrf-token" content="([^"]+)"', shell
            )
            check(
                status == 200 and csrf_match is not None
                and "__CSRF_TOKEN__" not in shell,
                "next-UI shell serves with CSRF token substituted",
            )
            next_csrf = html.unescape(csrf_match.group(1))
            for asset in ("app.css", "js/main.js", "js/api.js",
                          "js/dom.js", "js/mascot.js", "js/screens.js"):
                status, _, _ = nb.request(
                    "GET", f"{base}/ui/next/{asset}"
                )
                check(status == 200, f"next-UI asset {asset} serves")
            # The /ui/next/requests/{id} deep link (fresh-auth
            # return target) is covered by the regression test
            # in #655, not here: this smoke must pass without
            # that fix.

            events = WsClient(base, nb.cookies)
            hello = events.recv_json()
            check(
                hello.get("type") == "hello"
                and isinstance(hello.get("revision"), int),
                "next-UI events hello carries the revision",
            )

            # Sudo request arrives live over the socket; approval
            # from the notification link with a stale second
            # factor goes through fresh re-authentication, then
            # approves narrowed (TTL cut) as JSON.
            time.sleep(11)  # session-request create rate limit
            next_file = os.path.join(work, "next-session.json")
            next_started = time.time()
            client = start_session(
                next_file, "E2E next-UI session.", sudo=True
            )
            _, ping = stub.wait_message("E2E next-UI session.")
            next_request = re.search(
                r"/ui/next/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            check(
                f"/ui/next/requests/{next_request}" in ping,
                "approval link lands on the canonical next UI",
            )
            # Follow the notification link itself: the shell
            # serves at the deep link for this session.
            status, _, shell = nb.request(
                "GET", f"{base}/ui/next/requests/{next_request}"
            )
            check(
                status == 200 and "csrf-token" in shell,
                "notification deep link serves the next-UI shell",
            )
            events.wait_invalidate("pending")
            print("ok: next-UI pending invalidation arrives live")
            status, _, body = nb.request(
                "GET", f"{base}/ui/next/api/pending"
            )
            pending = json.loads(body).get("requests", [])
            check(
                any(
                    entry.get("request_id") == next_request
                    and entry.get("sudo") is True
                    for entry in pending
                ),
                "next-UI pending snapshot lists the sudo request",
            )
            status, _, body = nb.request(
                "POST",
                f"{base}/ui/next/api/requests/{next_request}/approve",
                json_body={
                    "csrf": next_csrf, "ttl_secs": 900, "sudo": True,
                },
            )
            check(
                status == 428
                and json.loads(body).get("error")
                == "fresh_auth_required",
                f"stale sudo approve demands fresh auth ({status})",
            )
            redirect = json.loads(body).get("redirect", "")
            check(
                redirect == "/ui/login?fresh=1&return_to="
                f"/ui/next/requests/{next_request}",
                "fresh-auth redirect returns to the request",
            )
            status, location, _ = nb.request("GET", base + redirect)
            check(
                status in (302, 303) and location
                and location.startswith(f"{stub_base}/authorize"),
                "fresh-auth login reaches the provider",
            )
            status, location, _ = nb.request("GET", location)
            status, location, _ = nb.request("GET", location)
            check(
                status in (302, 303) and location
                and location.endswith(
                    f"/ui/next/requests/{next_request}"
                ),
                "fresh-auth callback returns to the request",
            )
            status, _, shell = nb.request(
                "GET", f"{base}/ui/next/requests/{next_request}"
            )
            csrf_match = re.search(
                r'name="csrf-token" content="([^"]+)"', shell
            )
            check(
                status == 200 and csrf_match is not None,
                "request shell serves after fresh auth",
            )
            next_csrf = html.unescape(csrf_match.group(1))
            # Fresh re-authentication replaced the UI session,
            # so the server closed the events socket bound to
            # the old one; reconnect as the app would.
            events.close()
            events = WsClient(base, nb.cookies)
            hello = events.recv_json()
            check(
                hello.get("type") == "hello",
                "next-UI events reconnect after fresh auth",
            )
            status, _, body = nb.request(
                "POST",
                f"{base}/ui/next/api/requests/{next_request}/approve",
                json_body={
                    "csrf": next_csrf, "ttl_secs": 900, "sudo": True,
                },
            )
            check(
                status == 200
                and json.loads(body).get("status") == "approved",
                f"next-UI sudo approve succeeds ({status} {body})",
            )
            stdout, stderr = client.communicate(timeout=60)
            check(
                client.returncode == 0,
                f"next-UI start-session completes ({stderr.strip()})",
            )
            metadata = json.loads(stdout)
            check(
                metadata["sudo"] is True
                and metadata["remaining_secs"] <= 900,
                "next-UI approval narrowed TTL, kept sudo",
            )
            stub.wait_message("session minted")

            # A command in the first moments after minting can
            # transiently 401 while the executor channel settles
            # (observed in #611); retry briefly.
            for _ in range(10):
                result = run_command(
                    "E2E next-UI echo check.",
                    ["echo", "next-ui-smoke-output"],
                    session=next_file,
                )
                if result.returncode == 0:
                    break
                time.sleep(1)
            check(
                result.returncode == 0
                and "next-ui-smoke-output" in result.stdout,
                "next-UI approved session runs a command",
            )
            # Audit expansion data: recorded output decodes from
            # the snapshot exactly as the app renders it.
            deadline = time.time() + 30
            while True:
                status, _, body = nb.request(
                    "GET", f"{base}/ui/next/api/audit"
                )
                entries = json.loads(body).get("entries", [])
                recorded = [
                    entry for entry in entries
                    if entry.get("purpose") == "E2E next-UI echo check."
                    and (entry.get("completion") or {}).get(
                        "stdout_base64url"
                    )
                ]
                if recorded:
                    break
                check(
                    time.time() < deadline,
                    "next-UI audit snapshot records the command",
                )
                time.sleep(0.2)
            encoded = recorded[0]["completion"]["stdout_base64url"]
            decoded = base64.urlsafe_b64decode(
                encoded + "=" * (-len(encoded) % 4)
            ).decode(errors="replace")
            check(
                "next-ui-smoke-output" in decoded,
                "next-UI audit recorded output decodes",
            )

            # Revoke through JSON; the next command is refused.
            status, _, body = nb.request(
                "POST",
                f"{base}/ui/next/api/sessions/{metadata['jti']}/revoke",
                json_body={"csrf": next_csrf},
            )
            check(
                status == 200
                and json.loads(body).get("status") == "revoked",
                f"next-UI revoke succeeds ({status} {body})",
            )
            time.sleep(1.1)
            result = run_command(
                "E2E next-UI after revoke.",
                ["echo", "nope"],
                session=next_file,
            )
            check(
                result.returncode != 0 or "nope" not in result.stdout,
                "command after next-UI revoke refused",
            )

            # Deny through JSON; the waiting client fails.
            wait = next_started + 11 - time.time()
            if wait > 0:
                time.sleep(wait)
            deny_file = os.path.join(work, "next-denied.json")
            client = start_session(deny_file, "E2E next-UI denied.")
            _, ping = stub.wait_message("E2E next-UI denied.")
            deny_request = re.search(
                r"/ui/next/requests/([A-Za-z0-9_-]+)", ping
            ).group(1)
            events.wait_invalidate("pending")
            print("ok: next-UI second pending invalidation arrives live")
            status, _, body = nb.request(
                "POST",
                f"{base}/ui/next/api/requests/{deny_request}/deny",
                json_body={"csrf": next_csrf},
            )
            check(
                status == 200
                and json.loads(body).get("status") == "denied",
                f"next-UI deny succeeds ({status} {body})",
            )
            _, stderr = client.communicate(timeout=60)
            check(
                client.returncode != 0
                and not os.path.exists(deny_file),
                "next-UI denied start-session fails and discards file",
            )

            # Logout through JSON ends the UI session.
            status, _, body = nb.request(
                "POST", f"{base}/ui/next/api/logout",
                json_body={"csrf": next_csrf},
            )
            check(
                status == 200
                and json.loads(body).get("status") == "logged_out",
                f"next-UI logout succeeds ({status} {body})",
            )
            status, _, body = nb.request(
                "GET", f"{base}/ui/next/api/pending"
            )
            check(
                status == 401
                and json.loads(body).get("error") == "unauthorized",
                "next-UI snapshot after logout is JSON 401",
            )
            events.close()
            print("ok: next-UI smoke")

            print("E2E PASSED")
    except BaseException:
        for name, proc, log in processes:
            log.flush()
            try:
                with open(log.name) as handle:
                    tail = handle.read()[-2000:]
            except OSError:
                tail = ""
            print(f"--- {name} log tail ---\n{tail}", file=sys.stderr)
        raise
    finally:
        for _, proc, log in processes:
            if proc.poll() is None:
                proc.terminate()
        for _, proc, log in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()
        for proxy in proxies:
            proxy.shutdown()
        stub.server.shutdown()
        if log_dir:
            # Whitelist only: audit logs may leave the temp
            # directory, key material and session files may not.
            # The helper audit log is root-owned and owner-only
            # when the helper ran via sudo, so its copy is
            # best-effort and skipped when unreadable.
            for name in ("executor-audit.jsonl", "helper-audit.jsonl"):
                try:
                    shutil.copyfile(
                        os.path.join(work, name),
                        os.path.join(log_dir, name),
                    )
                except OSError:
                    pass
        if os.geteuid() != 0:
            # The helper socket directory is root-owned 0750;
            # the harness cannot unlink the socket inside it.
            subprocess.run(
                ["sudo", "-n", "rm", "-rf",
                 os.path.join(work, "helper")],
                capture_output=True,
            )
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
