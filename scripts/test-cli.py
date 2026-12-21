"""Run the built CLI with real signing keys and an SSH agent."""
import argparse
import base64
from contextlib import contextmanager
from email import policy
from email.parser import BytesParser
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def http_server(handler, tls=None):
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        if tls:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            scheme = "https" if tls else "http"
            yield f"{scheme}://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for(check, process, log):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError(log.read_text())
        if check():
            return
        time.sleep(0.05)
    raise RuntimeError(log.read_text())


def ready(url):
    try:
        with urllib.request.urlopen(url, timeout=1) as response:
            return response.status == 200
    except urllib.error.URLError:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextmanager
def real_server(binary, root, authorized):
    served_keys = threading.Event()

    class Keys(Handler):
        def do_GET(self):
            self.reply(200, authorized)
            served_keys.set()

    with http_server(Keys) as keys_url:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        endpoint = f"http://127.0.0.1:{port}"
        settings = dict(
            line.split("=", 1)
            for line in (ROOT / ".example.env").read_text().splitlines()
            if line and not line.startswith("#")
        )
        settings.update(
            OTEL_EXPORTER_OTLP_ENDPOINT="",
            RUST_LOG="warn",
            SERVER__PORT=str(port),
            SERVER__DOMAIN=endpoint,
            RATE_LIMIT__BUCKET_SIZE="32",
            UPLOAD__CACHE_DIRECTORY=str(root / "cache"),
            UPLOAD__MAX_FILE_SIZE="64M",
            AUTH__AUTH_KEYS__0__URL=keys_url + "/handle.keys",
        )
        log = root / "server.log"
        with log.open("wb") as output:
            process = subprocess.Popen(
                [binary], cwd=root, env={**os.environ, **settings},
                stdout=output, stderr=subprocess.STDOUT,
            )
            try:
                wait_for(
                    lambda: served_keys.is_set() and ready(endpoint + "/api/health"),
                    process, log,
                )
                yield endpoint
            finally:
                stop(process)


@contextmanager
def protocol_fixture(root, authorized, tls=None):
    """Use the wire protocol on Windows, where the Unix server does not build."""
    allowed = root / "allowed_signers"
    allowed.write_bytes(b"send-test " + authorized)
    signature_file = root / "signature"
    challenges = set()
    payload = None
    rejected = 0

    class Protocol(Handler):
        protocol_version = "HTTP/1.1"

        def handle_expect_100(self):
            # Send verifies the signature before it accepts an upload body.
            return True

        def do_GET(self):
            if self.path == "/api/v1/nonce":
                nonce = base64.b64encode(os.urandom(32)).decode("ascii")
                challenges.add(nonce)
                self.reply(200, json.dumps(nonce).encode())
            elif self.path == "/test-upload/file" and payload is not None:
                self.reply(200, payload)
            else:
                self.reply(404)

        def do_POST(self):
            nonlocal payload, rejected
            if self.path != "/api/v1/upload":
                self.reply(404)
                return
            scheme, token = self.headers["Authorization"].split(" ", 1)
            assert scheme == "SshSig"
            message = json.loads(base64.b64decode(token, validate=True))
            nonce = message["nonce"]
            assert nonce in challenges
            challenges.remove(nonce)
            signature = message["signature"]
            begin = "-----BEGIN SSH SIGNATURE-----"
            end = "-----END SSH SIGNATURE-----"
            assert signature.startswith(begin) and signature.endswith(end)
            signature_file.write_bytes(
                (begin + "\n" + signature[len(begin):-len(end)] + "\n" + end + "\n").encode()
            )
            check = subprocess.run(
                ["ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "send-test",
                 "-n", "file", "-s", signature_file],
                input=base64.b64decode(nonce, validate=True),
                capture_output=True, timeout=10,
            )
            if check.returncode:
                rejected += 1
                self.close_connection = True
                self.reply(401)
                return
            if self.headers.get("Expect", "").lower() == "100-continue":
                self.send_response_only(100)
                self.end_headers()
            headers = f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode()
            limit = 20 * 1024 * 1024
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                body = bytearray()
                while size := int(self.rfile.readline(128).split(b";", 1)[0], 16):
                    assert len(body) + size < limit
                    body.extend(self.rfile.read(size))
                    assert self.rfile.read(2) == b"\r\n"
            else:
                size = int(self.headers["Content-Length"])
                assert 0 < size < limit
                body = self.rfile.read(size)
            mime = BytesParser(policy=policy.default).parsebytes(headers + body)
            parts = {
                part.get_param("name", header="content-disposition"): part.get_payload(decode=True)
                for part in mime.iter_parts()
            }
            payload = parts["file"]
            assert len(payload) == int(parts["file_size"])
            self.reply(200, b'"test-upload"')

    with http_server(Protocol, tls) as endpoint:
        yield endpoint
    assert rejected == 4, f"expected the wrong key to be tried first four times, got {rejected}"


@contextmanager
def ssh_agent(root):
    env = os.environ.copy()
    if os.name == "nt":
        # Native Win32 OpenSSH uses the Windows ssh-agent service's named pipe.
        env.pop("SSH_AUTH_SOCK", None)
        yield env, ""
        return
    env.pop("SSH_AUTH_SOCK", None)
    agent_socket = root / "agent.sock"
    log = root / "agent.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            ["ssh-agent", "-D", "-a", agent_socket], stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            wait_for(agent_socket.is_socket, process, log)
            env["SSH_AUTH_SOCK"] = str(agent_socket)
            yield env, "    IdentityAgent $SEND_TEST_AGENT_SOCKET\n"
        finally:
            stop(process)


def test(cli, server, root, inprocess=False):
    tls = None
    ca = None
    if inprocess:
        ca = root / "ca.pem"
        ca_key = root / "ca.key"
        tls_key = root / "tls.key"
        tls_cert = root / "tls.pem"
        csr = root / "tls.csr"
        extensions = root / "tls.ext"
        extensions.write_text(
            "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
            "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n"
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        )
        for command in (
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
             "-subj", "/CN=Send test CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash",
             "-keyout", ca_key, "-out", ca],
            ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
             "-keyout", tls_key, "-out", csr],
            ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
             "-extfile", extensions, "-days", "1", "-out", tls_cert],
        ):
            subprocess.run(["openssl", *command], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.maximum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(tls_cert, tls_key)
    verify = ssl.create_default_context(cafile=str(ca)) if ca else None

    wrong, authorized = root / "wrong key", root / "agent only key"
    for key in (wrong, authorized):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    public_file = authorized.with_suffix(".pub")
    public = public_file.read_bytes()
    endpoint_fixture = real_server(server, root, public) if server else protocol_fixture(root, public, tls)

    with ssh_agent(root) as (agent_env, agent_config), endpoint_fixture as endpoint:
        subprocess.run(["ssh-add", authorized], env=agent_env, check=True, timeout=10)
        config = root / "ssh_config"
        env = dict(agent_env, SEND_URL=endpoint, SEND_SSH_CONFIG=str(config))
        if "SSH_AUTH_SOCK" in env:
            env["SEND_TEST_AGENT_SOCKET"] = env.pop("SSH_AUTH_SOCK")

        host = "Host send\n    HostName example.test\n"
        wrong_identity = f'    IdentityFile "{wrong.as_posix()}"\n'
        authorized_identity = f'    IdentityFile "{authorized.as_posix()}"\n'
        if ca:
            env["PATH"] = ""
            config.write_text(host + authorized_identity + "    IdentityAgent none\n")
            local = root / "local.txt"
            local.write_text("local private key over TLS")
            failed = subprocess.run([cli, local], env=env, capture_output=True, text=True, timeout=15)
            assert failed.returncode != 0 and not failed.stdout, failed
            env["SEND_CA_FILE"] = str(ca)
            signed = subprocess.run([cli, local], env=env, capture_output=True, text=True, timeout=15)
            assert signed.returncode == 0, signed
            with urllib.request.urlopen(signed.stdout.strip() + "/file", context=verify, timeout=10) as body:
                assert body.read() == local.read_bytes()
        authorized.unlink()
        config.write_text(host + wrong_identity + "    IdentityAgent none\n")
        small = root / "small.txt"
        small.write_text("wrong identity")
        rejected = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
        assert rejected.returncode == 1 and "server rejected" in rejected.stderr, rejected

        home = root / "home"
        default_key = home / ".ssh" / "id_ed25519"
        default_key.parent.mkdir(parents=True)
        default_key.write_bytes(wrong.read_bytes())
        config.write_text(host + "    IdentityAgent none\n")
        rejected = subprocess.run(
            [cli, small], env=dict(env, HOME=str(home), USERPROFILE=str(home)),
            capture_output=True, text=True, timeout=15,
        )
        assert rejected.returncode == 1 and "no usable SSH identity" in rejected.stderr, rejected

        config.write_text(
            host + wrong_identity + authorized_identity + agent_config + "    IdentitiesOnly yes\n"
        )
        payload = root / ("large spaced.bin" if os.name == "nt" else 'large "quoted".bin')
        with payload.open("wb") as file:
            for _ in range(16):
                file.write(os.urandom(1024 * 1024))
        upload = subprocess.run([cli, payload], env=env, capture_output=True, text=True, timeout=45)
        assert upload.returncode == 0, upload
        with payload.open("rb") as original:
            expected = hashlib.file_digest(original, "sha256").digest()
        with urllib.request.urlopen(upload.stdout.strip() + "/file", context=verify, timeout=20) as body:
            assert int(body.headers["Content-Length"]) == payload.stat().st_size
            assert hashlib.file_digest(body, "sha256").digest() == expected

        # The authorized key now exists only in the agent and has no IdentityFile entry.
        public_file.unlink()
        config.write_text(host + wrong_identity + agent_config + "    IdentitiesOnly yes\n")
        rejected = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
        assert rejected.returncode == 1 and "server rejected" in rejected.stderr, rejected
        assert not rejected.stdout, rejected

        config.write_text(host + wrong_identity + agent_config + "    IdentitiesOnly no\n")
        discovered = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
        assert discovered.returncode == 0, discovered
        with urllib.request.urlopen(discovered.stdout.strip() + "/file", context=verify, timeout=10) as body:
            assert body.read() == small.read_bytes()
    print("Verified IdentityFile priority, IdentitiesOnly, agent-only discovery, and a 16 MiB round trip.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    fixture = parser.add_mutually_exclusive_group(required=True)
    fixture.add_argument("--server", type=Path)
    fixture.add_argument("--protocol-fixture", action="store_true")
    parser.add_argument("--inprocess-tls", action="store_true")
    args = parser.parse_args()
    if args.server and args.inprocess_tls:
        parser.error("--inprocess-tls requires --protocol-fixture")
    server = args.server.resolve() if args.server else None
    with tempfile.TemporaryDirectory(prefix="send-cli-", dir=None if os.name == "nt" else "/tmp") as root:
        test(args.cli.resolve(), server, Path(root), args.inprocess_tls)


if __name__ == "__main__":
    main()
