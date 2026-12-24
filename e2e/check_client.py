# /// script
# requires-python = ">=3.11"
# # The last cryptography with wheels for Intel macOS.
# dependencies = ["asyncssh==2.21.1", "trustme==1.2.1", "cryptography==48.0.1"]
# ///
"""Runs the README's client commands with this platform's ssh and the wstunnel in <dir>: 32 MiB uploads arrive intact.

    uv run e2e/check_client.py <dir>

`wstunnel server` stands in for the bridge. Needs root or Administrator, for port 443 and the hosts file, which it
leaves edited: for a CI runner or a container, not a developer's machine.
"""

import asyncio
import hashlib
import os
import secrets
import shutil
import sys
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

import asyncssh
import trustme

from readme import client_template, forward_command

HOST, DOMAIN = "checkhost", "tunnel.example.org"
NAME = f"ssh.{HOST}.{DOMAIN}"
if sys.platform == "win32":
    SYSTEM = Path(os.environ["SystemRoot"], "System32")
    SSH, HOSTS = SYSTEM / "OpenSSH/ssh.exe", SYSTEM / "drivers/etc/hosts"
else:
    SSH, HOSTS = Path("/usr/bin/ssh"), Path("/etc/hosts")


class NoAuth(asyncssh.SSHServer):
    def begin_auth(self, username):
        return False


async def answer_with_hash(process):
    """The SSH server's only command: the SHA-256 of its stdin."""
    digest = hashlib.sha256()
    while data := await process.stdin.read(1 << 16):
        digest.update(data)
    process.stdout.write(digest.hexdigest().encode())
    process.exit(0)


async def listening(port: int, process: asyncio.subprocess.Process):
    while process.returncode is None:
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
        except OSError:
            await asyncio.sleep(0.1)
        else:
            writer.close()
            return
    raise SystemExit(f"wstunnel ended with {process.returncode} before it listened on port {port}")


async def upload(label: str, *ssh_args, env: dict):
    data = secrets.token_bytes(32 << 20)
    ssh = await asyncio.create_subprocess_exec(
        SSH, *ssh_args, "-l", "check", "-oStrictHostKeyChecking=no", f"-oUserKnownHostsFile={os.devnull}",
        "-oBatchMode=yes", HOST, "hash", env=env, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE)  # fmt: skip
    out, _ = await ssh.communicate(data)
    want = hashlib.sha256(data).hexdigest()
    if ssh.returncode != 0 or out.decode() != want:
        raise SystemExit(f"{label}: ssh ended with {ssh.returncode}, answered {out!r}, want {want}")
    print(f"{label}: {len(data)} bytes arrived intact from {SSH}", flush=True)


@asynccontextmanager
async def running(*command, port: int, env: dict | None = None):
    """Runs `command` until the block ends; enters it once `port` accepts connections."""
    process = await asyncio.create_subprocess_exec(*command, env=env)
    try:
        await listening(port, process)
        yield
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


def aimed_at(port: int, text: str, destination: str) -> str:
    """`text` with the port of its `destination` changed. Unlike the host, `wstunnel server` connects to it."""
    assert destination in text, f"the README lacks {destination!r}"
    return text.replace(destination, f"{destination.rpartition(':')[0]}:{port}")


async def main(wstunnel_dir: Path, tmp: Path):
    wstunnel = shutil.which("wstunnel", path=wstunnel_dir) or sys.exit(f"no wstunnel to run in {wstunnel_dir}")
    os.environ["PATH"] = f"{wstunnel_dir}{os.pathsep}{os.environ['PATH']}"
    with open(HOSTS, "a") as hosts:
        hosts.write(f"\n127.0.0.1 {NAME}\n")

    ca, root, cert, key = trustme.CA(), tmp / "root.pem", tmp / "cert.pem", tmp / "key.pem"
    issued = ca.issue_cert(NAME)
    ca.cert_pem.write_to_path(root)
    issued.private_key_pem.write_to_path(key)
    for pem in issued.cert_chain_pems:
        pem.write_to_path(cert, append=True)
    env = {**os.environ, "SSL_CERT_FILE": str(root)}

    host_key = asyncssh.generate_private_key("ssh-ed25519")
    sshd = await asyncssh.listen("127.0.0.1", 0, server_factory=NoAuth, server_host_keys=[host_key],
                                 process_factory=answer_with_hash, encoding=None)  # fmt: skip
    config = tmp / "ssh_config"
    config.write_text(aimed_at(sshd.get_port(), client_template(HOST, DOMAIN), "stdio://%h:22"))
    forward, local_port = forward_command(NAME)
    forward = [aimed_at(sshd.get_port(), arg, "localhost:1") if arg.startswith("tcp://") else arg for arg in forward]

    # Without --websocket-mask-frame, wstunnel's server does not unmask the client's frames.
    server = [wstunnel, "server", "--log-lvl", "WARN", "--websocket-mask-frame", "--dns-resolver", "system://0.0.0.0",
              "--tls-certificate", cert, "--tls-private-key", key, "wss://127.0.0.1:443"]  # fmt: skip
    async with running(*server, port=443):
        await upload("ssh template", "-F", config, env=env)
        async with running(wstunnel, *forward[1:], port=local_port, env=env):
            to_port = ["-oProxyCommand=none", "-oHostName=127.0.0.1", f"-oPort={local_port}"]
            await upload("port forward", "-F", config, *to_port, env=env)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(main(Path(sys.argv[1]).resolve(), Path(tmp)))
