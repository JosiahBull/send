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
    allowed.write_bytes(b"".join(b"send-test " + key + b"\n" for key in authorized.splitlines()))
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
    assert rejected > 0, "expected the server to reject the unauthorized key"


@contextmanager
def ssh_agent(root):
    env = os.environ.copy()
    env.pop("SSH_AUTH_SOCK", None)
    if os.name == "nt":
        # Native Win32 OpenSSH uses the Windows ssh-agent service's named pipe.
        yield env
        return
    agent_socket = root / "agent.sock"
    log = root / "agent.log"
    with log.open("wb") as output:
        process = subprocess.Popen(
            ["ssh-agent", "-D", "-a", agent_socket], stdout=output, stderr=subprocess.STDOUT,
        )
        try:
            wait_for(agent_socket.is_socket, process, log)
            env["SSH_AUTH_SOCK"] = str(agent_socket)
            yield env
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
    pem = root / "direct signer.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
         "-pkeyopt", "rsa_keygen_pubexp:65537", "-out", pem],
        check=True, capture_output=True, timeout=15,
    )
    modulus = subprocess.run(
        ["openssl", "rsa", "-in", pem, "-noout", "-modulus"], check=True, capture_output=True, timeout=10,
    ).stdout
    # SSH public key blobs use length-prefixed fields and signed big-endian integers.
    modulus_bytes = bytes.fromhex(modulus.decode("ascii").partition("=")[2])
    fields = (b"ssh-rsa", b"\x01\x00\x01", b"\x00" + modulus_bytes)
    pem_public = b"ssh-rsa " + base64.b64encode(
        b"".join(len(field).to_bytes(4, "big") + field for field in fields)
    ) + b"\n"
    public = public_file.read_bytes() + pem_public
    endpoint_fixture = real_server(server, root, public) if server else protocol_fixture(root, public, tls)

    with ssh_agent(root) as agent_env, endpoint_fixture as endpoint:
        home = root / "home"
        config = home / ".ssh" / "config"
        config.parent.mkdir(parents=True)
        config.write_text(
            "Host send\n    HostName example.test\n    IdentityAgent none\n"
            f'    IdentityFile "{authorized.as_posix()}"\n'
        )
        env = dict(agent_env, PATH="", HOME=str(home), USERPROFILE=str(home))
        env.pop("SEND_CA_FILE", None)
        env.pop("SEND_URL", None)
        small = root / "small.txt"
        small.write_text("agent-only signing")

        failed = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
        assert failed.returncode == 1 and "set SEND_URL" in failed.stderr, failed
        assert not failed.stdout, failed

        env["SEND_URL"] = endpoint + "/"
        missing_socket = rf"\\.\pipe\missing-{root.name}" if os.name == "nt" else root / "missing.sock"
        failed = subprocess.run(
            [cli, small], env=dict(env, SSH_AUTH_SOCK=str(missing_socket)),
            capture_output=True, text=True, timeout=15,
        )
        assert failed.returncode == 1 and "cannot list keys from the SSH agent" in failed.stderr, failed
        assert not failed.stdout, failed

        if os.name != "nt":
            # The test starts a private, empty agent on Unix. Windows uses the shared service.
            failed = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
            assert failed.returncode == 1 and "SSH agent has no usable keys" in failed.stderr, failed
            assert "ssh-add -l" in failed.stderr and not failed.stdout, failed

        subprocess.run(["ssh-add", wrong], env=agent_env, check=True, timeout=10)
        if ca:
            failed = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
            assert failed.returncode == 1 and not failed.stdout, failed
            assert "server rejected" not in failed.stderr, failed
            env["SEND_CA_FILE"] = str(ca)
        rejected = subprocess.run([cli, small], env=env, capture_output=True, text=True, timeout=15)
        assert rejected.returncode == 1 and "server rejected" in rejected.stderr, rejected

        # Explicit keys work with an unreachable agent, for both PEM and OpenSSH formats.
        disconnected = dict(env, SSH_AUTH_SOCK=str(missing_socket))
        for key in (pem, authorized):
            signed = subprocess.run(
                [cli, "--key", key, small], env=disconnected, capture_output=True, text=True, timeout=15,
            )
            assert signed.returncode == 0, signed
            with urllib.request.urlopen(signed.stdout.strip() + "/file", context=verify, timeout=10) as body:
                assert body.read() == small.read_bytes()

        subprocess.run(["ssh-add", authorized], env=agent_env, check=True, timeout=10)
        # Explicit signing must never retry with an authorized agent key.
        rejected = subprocess.run(
            [cli, "--key", wrong, small], env=env, capture_output=True, text=True, timeout=15,
        )
        assert rejected.returncode == 1 and "rejected the key supplied with --key" in rejected.stderr, rejected
        # The authorized key now exists only in the agent, and the SSH config is ignored.
        authorized.unlink()
        public_file.unlink()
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

    print("Verified agent and explicit key signing, environment configuration, and a 16 MiB round trip.")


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
