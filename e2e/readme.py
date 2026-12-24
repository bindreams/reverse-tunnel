"""The README's client commands."""

import re
import shlex
from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"


def _block(pattern: str, marker: str) -> str:
    """What `pattern` captures in the README, where it must match exactly once and hold `marker`."""
    blocks = re.findall(pattern, README.read_text(encoding="utf-8"), re.DOTALL | re.MULTILINE)
    assert len(blocks) == 1, f"README.md must have exactly one block matching {pattern!r}, has {len(blocks)}"
    assert marker in blocks[0], f"README's block lacks {marker!r}: it changed shape"
    return blocks[0]


def client_template(host: str, domain: str) -> str:
    """The README's only `ssh-config` fenced block."""
    block = _block(r"^```ssh-config\n(.*?)^```$", "myhost")
    return block.replace("myhost", host).replace("tunnel.example.com", domain)


def forward_command(service: str) -> tuple[list[str], int]:
    """The README's port-forwarding `wstunnel client` command, aimed at the public name `service`, and its local port."""
    name, local = "postgres.myhost.tunnel.example.com", "tcp://127.0.0.1:5432:"
    block = _block(r"^```sh\n(wstunnel client [^\n]*)\n```$", name)
    assert local in block, f"README's wstunnel command lacks {local!r}: it changed shape"
    return shlex.split(block.replace(name, service)), 5432
