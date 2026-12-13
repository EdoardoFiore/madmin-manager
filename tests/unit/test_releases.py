"""Release upload checks (releases/service.inspect): exactly the three
members, the payload hash of the manifest, the signature of a configured
key. The manager never unpacks the payload; the instances verify again."""
import hashlib
import io
import json
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from manager.releases import service as releases


def _pub_pem(key) -> str:
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _manifest(payload: bytes, **over) -> dict:
    m = {"format": 1, "release_id": "2.43.0+abc1234", "version": "2.43.0", "build": "abc1234",
         "payload_sha256": hashlib.sha256(payload).hexdigest(), "os": "ubuntu-26.04", "layout": 1}
    m.update(over)
    return m


def _release(tmp_path, key, payload=b"payload bytes", manifest=None, sig=None, extra=None, drop=None,
             name="r.release"):
    raw = json.dumps(manifest if manifest is not None else _manifest(payload)).encode()
    members = {"manifest.json": raw,
               "manifest.json.sig": sig if sig is not None else key.sign(raw),
               "payload.tar.gz": payload}
    members.update(extra or {})
    for d in drop or ():
        members.pop(d)
    path = tmp_path / name
    with tarfile.open(path, "w:") as tar:
        for member, data in members.items():
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return str(path)


@pytest.fixture
def key():
    return ed25519.Ed25519PrivateKey.generate()


def test_signed_release_passes(tmp_path, key):
    manifest, signed_by = releases.inspect(_release(tmp_path, key), _pub_pem(key))
    assert manifest["release_id"] == "2.43.0+abc1234"
    assert signed_by == releases.load_keys(_pub_pem(key))[0][0]


def test_second_configured_key_verifies(tmp_path, key):
    other = ed25519.Ed25519PrivateKey.generate()
    _, signed_by = releases.inspect(_release(tmp_path, key), _pub_pem(other) + _pub_pem(key))
    assert signed_by == releases.load_keys(_pub_pem(key))[0][0]


def test_without_configured_keys_the_shape_is_still_checked(tmp_path, key):
    _, signed_by = releases.inspect(_release(tmp_path, key), "")
    assert signed_by == ""


def test_wrong_key_is_refused(tmp_path, key):
    other = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(releases.ReleaseError):
        releases.inspect(_release(tmp_path, key), _pub_pem(other))


def test_tampered_payload_is_refused(tmp_path, key):
    good = b"payload bytes"
    path = _release(tmp_path, key, payload=b"evil bytes", manifest=_manifest(good))
    with pytest.raises(releases.ReleaseError):
        releases.inspect(path, _pub_pem(key))


def test_tampered_manifest_is_refused(tmp_path, key):
    payload = b"payload bytes"
    signed = json.dumps(_manifest(payload)).encode()
    path = _release(tmp_path, key, payload=payload, manifest=_manifest(payload, min_from="0.0.0"),
                    sig=key.sign(signed))
    with pytest.raises(releases.ReleaseError):
        releases.inspect(path, _pub_pem(key))


@pytest.mark.parametrize("change", [
    {"extra": {"install.sh": b"#!/bin/sh\n"}},
    {"extra": {"../manifest.json": b"{}"}},
    {"drop": ["manifest.json.sig"]},
    {"drop": ["payload.tar.gz"]},
])
def test_members_must_be_exactly_the_three(tmp_path, key, change):
    with pytest.raises(releases.ReleaseError):
        releases.inspect(_release(tmp_path, key, **change), _pub_pem(key))


def test_symlink_member_is_refused(tmp_path, key):
    path = tmp_path / "link.release"
    with tarfile.open(path, "w:") as tar:
        info = tarfile.TarInfo("payload.tar.gz")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tar.addfile(info)
    with pytest.raises(releases.ReleaseError):
        releases.inspect(str(path), _pub_pem(key))


@pytest.mark.parametrize("manifest", [
    {"format": 2},
    [],
    _manifest(b"payload bytes", release_id="../../x"),
    {k: v for k, v in _manifest(b"payload bytes").items() if k != "payload_sha256"},
])
def test_bad_manifests_are_refused(tmp_path, key, manifest):
    with pytest.raises(releases.ReleaseError):
        releases.inspect(_release(tmp_path, key, manifest=manifest), _pub_pem(key))


def test_oversized_signature_is_refused(tmp_path, key):
    with pytest.raises(releases.ReleaseError):
        releases.inspect(_release(tmp_path, key, sig=b"x" * 2000), _pub_pem(key))


def test_not_a_tar(tmp_path, key):
    path = tmp_path / "x.release"
    path.write_bytes(b"\x1f\x8bnot a tar at all")
    with pytest.raises(releases.ReleaseError):
        releases.inspect(str(path), _pub_pem(key))


def test_load_keys():
    a, b = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    keys = releases.load_keys(_pub_pem(a) + "\n# comment\n" + _pub_pem(b))
    assert len(keys) == 2 and all(len(k) == 16 for k, _ in keys)
    assert releases.load_keys("") == []
    with pytest.raises(ValueError):
        releases.load_keys("not a key")
    with pytest.raises(ValueError):
        releases.load_keys(_pub_pem(ec.generate_private_key(ec.SECP256R1())))


def test_hybrid_signature_needs_both_algorithms(tmp_path, key):
    """Ed25519 + ML-DSA keys configured: the MADMIN-SIG container with both
    signatures passes, a single Ed25519 signature does not."""
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from manager.agents import protocol
    pq = mldsa.MLDSA65PrivateKey.generate()
    raw = json.dumps(_manifest(b"payload bytes")).encode()
    der = lambda k: k.public_key().public_bytes(serialization.Encoding.DER,  # noqa: E731
                                                serialization.PublicFormat.SubjectPublicKeyInfo)
    both = protocol.build_signatures([("ed25519", protocol.key_id(der(key)), key.sign(raw)),
                                      ("ml-dsa-65", protocol.key_id(der(pq)), pq.sign(raw))])
    keys = _pub_pem(key) + _pub_pem(pq)
    _, signed_by = releases.inspect(_release(tmp_path, key, sig=both), keys)
    assert signed_by == f"{protocol.key_id(der(key))}+{protocol.key_id(der(pq))}"
    with pytest.raises(releases.ReleaseError, match="ml-dsa-65"):
        releases.inspect(_release(tmp_path, key, name="ed.release"), keys)
    # an instance-style Ed25519-only configuration takes the container by its Ed25519 line
    _, signed_by = releases.inspect(_release(tmp_path, key, sig=both, name="c.release"), _pub_pem(key))
    assert signed_by == protocol.key_id(der(key))
    assert len(releases.load_keys(keys)) == 2
