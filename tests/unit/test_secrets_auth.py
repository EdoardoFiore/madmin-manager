"""Secrets at rest (core/secrets.py), UI tokens (JWT), TOTP and backup codes."""
import base64
import hashlib
import time
from datetime import datetime, timedelta

import jwt
import pyotp
import pytest
from cryptography.fernet import Fernet

from config import get_settings
from core import secrets
from core.auth import service, totp
from core.auth.dependencies import PENDING_FLAGS
from core.auth.models import User


# --- data encryption ---

def test_round_trip_and_fresh_ciphertext():
    a, b = secrets.encrypt("passphrase"), secrets.encrypt("passphrase")
    assert a != b and a.startswith("gAAAAA")
    assert secrets.decrypt(a) == secrets.decrypt(b) == "passphrase"


def test_garbage_does_not_decrypt():
    with pytest.raises(ValueError):
        secrets.decrypt("gAAAAAnot-a-token")
    other = Fernet(Fernet.generate_key()).encrypt(b"x").decode()
    with pytest.raises(ValueError):
        secrets.decrypt(other)


def test_values_of_the_legacy_key_still_decrypt():
    legacy = Fernet(base64.urlsafe_b64encode(hashlib.sha256(get_settings().secret_key.encode()).digest()))
    assert secrets.decrypt(legacy.encrypt(b"old value").decode()) == "old value"


def test_new_values_do_not_use_the_jwt_secret_directly():
    legacy = Fernet(base64.urlsafe_b64encode(hashlib.sha256(get_settings().secret_key.encode()).digest()))
    from cryptography.fernet import InvalidToken
    with pytest.raises(InvalidToken):
        legacy.decrypt(secrets.encrypt("new").encode())


def test_settings_secrets():
    assert secrets.encrypt_setting("") == "" and secrets.encrypt_setting(None) is None
    enc = secrets.encrypt_setting("smtp-pass")
    assert enc != "smtp-pass" and secrets.encrypt_setting(enc) == enc      # not encrypted twice
    assert secrets.decrypt_setting(enc) == "smtp-pass"
    assert secrets.decrypt_setting("written in clear") == "written in clear"
    stale = Fernet(Fernet.generate_key()).encrypt(b"x").decode()
    assert secrets.decrypt_setting(stale) == ""                             # never sent as a password


def test_weak_secret_keys_are_refused():
    from config import Settings
    for weak in ("short", "CHANGE_THIS_IN_PRODUCTION", "please-change-me-0123456789abcdef0123456789"):
        with pytest.raises(ValueError):
            Settings(secret_key=weak)


# --- UI tokens ---

def _user(**kw):
    return User(username="u", hashed_password="x", **kw)


def test_token_round_trip():
    token = service.create_access_token({"sub": "u", "user_id": "1"})
    payload = service.decode_access_token(token)
    assert payload["sub"] == "u" and payload["iat"] <= time.time()


def test_expired_tampered_and_unsigned_tokens():
    expired = service.create_access_token({"sub": "u"}, timedelta(seconds=-1))
    assert service.decode_access_token(expired) is None
    token = service.create_access_token({"sub": "u"})
    head, body, sig = token.split(".")
    assert service.decode_access_token(f"{head}.{body}.{sig[::-1]}") is None
    other = jwt.encode({"sub": "u", "exp": time.time() + 60}, "another-secret-key-of-enough-length-0123", "HS256")
    assert service.decode_access_token(other) is None
    unsigned = jwt.encode({"sub": "u"}, None, algorithm="none")
    assert service.decode_access_token(unsigned) is None


def test_revocation_cuts_older_tokens():
    user = _user()
    old = service.decode_access_token(service.create_access_token({"sub": "u"}))
    assert service.token_is_current(old, user)
    user.tokens_valid_after = datetime.utcnow() + timedelta(seconds=1)
    assert not service.token_is_current(old, user)
    assert not service.token_is_current({"sub": "u"}, user)        # no iat at all
    time.sleep(1.1)
    new = service.decode_access_token(service.create_access_token({"sub": "u"}))
    assert service.token_is_current(new, user)


def test_pending_flags_cover_every_incomplete_login():
    assert set(PENDING_FLAGS) == {"2fa_pending", "2fa_setup_required", "pwd_change_pending"}


def test_password_hash():
    h = service.get_password_hash("Good-Pass1")
    assert h != "Good-Pass1"
    assert service.verify_password("Good-Pass1", h)
    assert not service.verify_password("good-pass1", h)


# --- TOTP and backup codes ---

def test_totp_current_step_only():
    secret = totp.generate_totp_secret()
    t = pyotp.TOTP(secret)
    assert totp.verify_totp(secret, t.now())
    assert not totp.verify_totp(secret, t.at(time.time() - 60))
    assert not totp.verify_totp(secret, "000000" if t.now() != "000000" else "111111")


def test_backup_codes_are_single_use():
    codes = totp.generate_backup_codes(2)
    assert all(len(c) == 12 for c in codes)
    import json
    stored = json.dumps(totp.hash_backup_codes(codes))
    assert codes[0] not in stored
    ok, stored = totp.verify_backup_code(stored, codes[0].lower())      # case ignored
    assert ok
    ok, _ = totp.verify_backup_code(stored, codes[0])
    assert not ok
    formatted = f"{codes[1][:6]}-{codes[1][6:]}"                        # dashes ignored
    assert totp.verify_backup_code(stored, formatted)[0]
