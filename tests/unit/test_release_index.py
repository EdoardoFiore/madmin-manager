"""Upload checks of the signed release index (releases/index.check_upload):
a key of the settings, a valid index, not expired, a higher serial. The
manager never signs one; the instances verify it again."""
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from manager.agents import protocol
from manager.releases import index as release_index


def iso(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")


def make_index(serial=2, expires=120, **entry) -> bytes:
    e = {"release_id": "2.47.0+abc", "version": "2.47.0", "file_sha256": hashlib.sha256(b"r").hexdigest(),
         "file_size": 1, "channel": "stable", "security": "none", "fixes": [], "published_at": iso(-1),
         "supported_until": iso(180)[:10], "withdrawn": False}
    e.update(entry)
    return json.dumps({"format": 1, "serial": serial, "issued_at": iso(-0.1), "expires": iso(expires),
                       "releases": [e]}).encode()


@pytest.fixture
def key():
    return ed25519.Ed25519PrivateKey.generate()


def pem(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_accepted(key):
    raw = make_index()
    index, signer = release_index.check_upload(raw, key.sign(raw), pem(key), 1)
    assert index["serial"] == 2 and len(signer) == 16


def test_refused(key):
    raw = make_index()
    other = ed25519.Ed25519PrivateKey.generate()
    cases = [
        (raw, key.sign(raw), "", 1, "nessuna chiave"),
        (raw, other.sign(raw), pem(key), 1, "firma non valida"),
        (raw + b" ", key.sign(raw), pem(key), 1, "firma non valida"),
        (raw, key.sign(raw), pem(key), 2, "non superiore"),
        (make_index(expires=-1), None, pem(key), 1, "scadenza precedente"),
        (make_index(channel="beta"), None, pem(key), 1, "channel"),
        (b"\xff" + raw, None, pem(key), 1, "UTF-8"),
        (raw, b"x" * (release_index.SIG_MAX + 1), pem(key), 1, "troppo grande"),
    ]
    for data, sig, keys, serial, why in cases:
        with pytest.raises(release_index.IndexRefused, match=why):
            release_index.check_upload(data, sig if sig is not None else key.sign(data), keys, serial)


def test_expired_after_issue_is_refused(key):
    raw = json.dumps({"format": 1, "serial": 5, "issued_at": iso(-200), "expires": iso(-1),
                      "releases": []}).encode()
    with pytest.raises(release_index.IndexRefused, match="scaduto"):
        release_index.check_upload(raw, key.sign(raw), pem(key), 1)


def test_protocol_limits_shared():
    assert protocol.INDEX_VALIDITY_DAYS == 120 and protocol.RELEASE_CHANNELS == ("stable", "candidate")


def test_upload_takes_a_hybrid_signature():
    """An Ed25519 + ML-DSA signature file is over 4000 characters in base64:
    the request accepts any signature file the check does (SIG_MAX)."""
    import base64

    from manager.agents import protocol
    from manager.releases.router import IndexUpload
    sig = base64.b64encode(b"x" * protocol.SIG_MAX).decode()
    assert IndexUpload(index_b64="e30=", sig_b64=sig).sig_b64 == sig
