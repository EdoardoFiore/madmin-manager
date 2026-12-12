"""Manager key material (manager/pki.py) in a temporary DATA_DIR: what the
instances pin and trust. Identity = client certificate with CN = instance
id, whatever the CSR asked for; private keys other than nginx's encrypted
at rest; licenses and SSH certificates verifiable with the public halves."""
import base64
import hashlib
import json
import os
import stat
import tempfile

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from config import get_settings
from manager import pki

INSTANCE_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"


@pytest.fixture(scope="module", autouse=True)
def fresh_pki():
    settings = get_settings()
    old = settings.data_dir
    settings.data_dir = tempfile.mkdtemp(prefix="mm-pki-")
    pki._clear_cache()
    pki.init(["manager.test"], ["192.0.2.10"])
    yield
    settings.data_dir = old
    pki._clear_cache()


def _csr(key, cn="anything-the-instance-likes"):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())


def test_initialized_and_refuses_a_second_init():
    assert pki.is_initialized()
    with pytest.raises(pki.PKIError):
        pki.init(["manager.test"], [])


def test_file_modes():
    d = pki.pki_dir()
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    for name in os.listdir(d):
        assert stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode) == 0o600, name


def test_private_keys_are_encrypted_except_nginx():
    d = pki.pki_dir()
    for name in ("ca.key.enc", "ssh_ca.key.enc", "license.key.enc"):
        raw = open(os.path.join(d, name), "rb").read()
        assert b"PRIVATE KEY" not in raw and raw.startswith(b"gAAAAA"), name
    # nginx reads the endpoint key: in clear
    assert b"PRIVATE KEY" in open(os.path.join(d, "server.key"), "rb").read()


def test_ca_fingerprint_is_the_sha256_of_the_der():
    cert = x509.load_pem_x509_certificate(pki.ca_pem())
    assert pki.ca_fingerprint() == hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca


def test_server_certificate_names():
    cert = pki.server_cert()
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "manager.test" in san.get_values_for_type(x509.DNSName)
    assert [str(a) for a in san.get_values_for_type(x509.IPAddress)] == ["192.0.2.10"]
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in eku


def test_trust_bundle_holds_the_ca():
    bundle = open(os.path.join(pki.pki_dir(), "ca_trust.pem"), "rb").read()
    assert pki.ca_pem().strip() in bundle


def test_agent_certificate_cn_is_the_instance_id():
    key = ec.generate_private_key(ec.SECP256R1())
    cert_pem, fp, serial, nb, na = pki.sign_agent_csr(_csr(key, cn="someone-else"), INSTANCE_ID)
    cert = x509.load_pem_x509_certificate(cert_pem)
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == INSTANCE_ID
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert fp == pki.fingerprint_of(cert_pem.decode())
    assert int(serial, 16) == cert.serial_number
    assert (na - nb).days >= pki.AGENT_CERT_DAYS
    # a client certificate, not a CA
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    # signed by the CA
    ca = x509.load_pem_x509_certificate(pki.ca_pem())
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def test_p384_is_accepted():
    pki.sign_agent_csr(_csr(ec.generate_private_key(ec.SECP384R1())), INSTANCE_ID)


@pytest.mark.parametrize("key", [
    rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ec.generate_private_key(ec.SECP521R1()),
])
def test_other_keys_are_refused(key):
    with pytest.raises(pki.PKIError):
        pki.sign_agent_csr(_csr(key), INSTANCE_ID)


def test_ed25519_csr_is_refused():
    key = ed25519.Ed25519PrivateKey.generate()
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "x")]))
           .sign(key, None).public_bytes(serialization.Encoding.PEM).decode())
    with pytest.raises(pki.PKIError):
        pki.sign_agent_csr(csr, INSTANCE_ID)


@pytest.mark.parametrize("csr", ["", "garbage", "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"])
def test_garbage_csr_is_refused(csr):
    with pytest.raises(pki.PKIError):
        pki.sign_agent_csr(csr, INSTANCE_ID)


def test_fingerprint_of_garbage():
    assert pki.fingerprint_of("not a certificate") is None


def test_license_signature_verifies_with_the_public_key():
    token = pki.sign_license({"lid": "l", "iid": INSTANCE_ID, "feature": "wireguard", "exp": 1})
    body, sig = token.split(".")
    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pki.license_public()))
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    pub.verify(base64.urlsafe_b64decode(pad(sig)), body.encode())
    assert json.loads(base64.urlsafe_b64decode(pad(body)))["iid"] == INSTANCE_ID


def _ssh_line(key):
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                         serialization.PublicFormat.OpenSSH).decode() + " op@laptop"


def test_ssh_certificate_is_bound_to_the_tunnel_end():
    from datetime import datetime, timedelta, timezone
    key = ed25519.Ed25519PrivateKey.generate()
    until = datetime.now(timezone.utc) + timedelta(hours=1)
    line = pki.sign_ssh_user_cert(_ssh_line(key), "madmin-support", "op:session", until)
    cert = serialization.load_ssh_public_identity(line.encode())
    assert cert.valid_principals == [b"madmin-support"]
    assert cert.critical_options == {b"source-address": b"127.0.0.1"}
    assert cert.valid_before == int(until.timestamp())
    assert cert.type == serialization.SSHCertificateType.USER
    ca = serialization.load_ssh_public_key(pki.ssh_ca_public().encode())
    cert.verify_cert_signature()
    assert cert.signature_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == \
        ca.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@pytest.mark.parametrize("line", [
    "",
    "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
    "ssh-ed25519 AAAA\nssh-ed25519 BBBB",
    "ssh-ed25519 not-base64!",
])
def test_bad_ssh_keys_are_refused(line):
    with pytest.raises(pki.PKIError):
        pki.load_ssh_public_key(line)


def test_short_rsa_ssh_key_is_refused():
    with pytest.raises(pki.PKIError):
        pki.load_ssh_public_key(_ssh_line(rsa.generate_private_key(public_exponent=65537, key_size=2048)))


def test_ssh_fingerprint_matches_ssh_keygen_format():
    key = ed25519.Ed25519PrivateKey.generate()
    line = _ssh_line(key)
    blob = base64.b64decode(line.split()[1])
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert pki.ssh_fingerprint(line) == expected


def test_enrollment_token_pins_the_ca():
    from manager.enrollment.service import TOKEN_PREFIX, encode_token
    token = encode_token("https://manager.test:8443", "abcd1234", "s3cret")
    assert token.startswith(TOKEN_PREFIX)
    raw = token[len(TOKEN_PREFIX):]
    body = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    assert body == {"u": "https://manager.test:8443", "f": pki.ca_fingerprint(), "i": "abcd1234", "s": "s3cret"}
