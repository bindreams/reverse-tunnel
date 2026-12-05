import base64
import hashlib
import json
import re

_TOKEN_HASH = re.compile(r"sha256:[0-9a-f]{64}")


def token_hash(token_hex: str) -> str:
    """The registry form of a per-host token: `sha256:` and the hex digest of the token text."""
    return "sha256:" + hashlib.sha256(token_hex.encode("utf-8", "surrogatepass")).hexdigest()


def is_token_hash(s: str) -> bool:
    """Whether `s` is in the form `token_hash` returns."""
    return _TOKEN_HASH.fullmatch(s) is not None


def encode_join(domain: str, token: str, cert_pem: str) -> str:
    """The join code: `rt1:` and the unpadded base64url of the JSON object a host needs to connect."""
    payload = json.dumps({"domain": domain, "token": token, "cert": cert_pem})
    return "rt1:" + base64.urlsafe_b64encode(payload.encode()).rstrip(b"=").decode()


def wrap_join(code: str, width: int = 76) -> str:
    """`code` in lines of at most `width` characters, for a terminal; a host drops the line breaks when it reads it."""
    return "\n".join(code[i : i + width] for i in range(0, len(code), width))
