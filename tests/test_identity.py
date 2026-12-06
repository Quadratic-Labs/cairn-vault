import json

import pytest
from nacl import pwhash

from cairnvault import BadPassphrase, Identity, VaultError, crypto
from cairnvault.identity import keyfile_public_key

FAST = {"ops": pwhash.argon2id.OPSLIMIT_MIN, "mem": pwhash.argon2id.MEMLIMIT_MIN}


def test_keyfile_round_trip(tmp_path):
    path = tmp_path / "identity.json"
    identity = Identity.generate()
    identity.save(path, "correct horse", **FAST)
    assert Identity.load(path, "correct horse") == identity
    assert keyfile_public_key(path) == identity.public_key
    assert identity.seed.hex() not in path.read_text()
    assert identity.seed.hex() not in repr(identity)


def test_wrong_passphrase_and_tampering(tmp_path):
    path = tmp_path / "identity.json"
    Identity.generate().save(path, "right", **FAST)
    with pytest.raises(BadPassphrase):
        Identity.load(path, "wrong")
    doc = json.loads(path.read_text())
    doc["ct"] = doc["ct"][:-4] + "AAA="
    path.write_text(json.dumps(doc))
    with pytest.raises(BadPassphrase):
        Identity.load(path, "right")


def test_keyfile_is_never_overwritten(tmp_path):
    path = tmp_path / "identity.json"
    Identity.generate().save(path, "a", **FAST)
    before = path.read_bytes()
    with pytest.raises(VaultError, match="already exists"):
        Identity.generate().save(path, "b", **FAST)
    assert path.read_bytes() == before


def test_overwrite_replaces_the_keyfile_in_one_step(tmp_path):
    path = tmp_path / "identity.json"
    identity = Identity.generate()
    identity.save(path, "old", **FAST)
    (tmp_path / "identity.json.new").write_text("left by an interrupted change")
    identity.save(path, "new", overwrite=True, **FAST)
    assert Identity.load(path, "new") == identity
    assert [p.name for p in tmp_path.iterdir()] == ["identity.json"]
    assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_recovery_key_round_trip():
    seed = Identity.generate().seed
    text = crypto.encode_recovery_key(seed)
    assert crypto.decode_recovery_key(text) == seed
    assert crypto.decode_recovery_key(text.lower().replace("-", "\n ")) == seed
    assert not set("0189") & set(text.removeprefix("cvsk-"))


def test_public_key_text_detects_typos():
    pk = Identity.generate().public_key
    text = crypto.encode_public_key(pk)
    assert crypto.decode_public_key(f"  {text}\n") == pk
    swapped = text[:20] + ("a" if text[20] != "a" else "b") + text[21:]
    for bad in (swapped, text[:-3], "ssh-ed25519 AAAA", text.replace("cvpk-", "cvpk-a")):
        with pytest.raises(ValueError):
            crypto.decode_public_key(bad)


def test_sealed_and_symmetric_encryption_bind_their_context():
    alice, bob = Identity.generate(), Identity.generate()
    sealed = crypto.seal(alice.public_key, b"key material")
    assert alice.unseal(sealed) == b"key material"
    with pytest.raises(crypto.DecryptionError):
        bob.unseal(sealed)

    key = crypto.random_bytes(32)
    nonce, ct = crypto.encrypt(key, b"secret", b"here")
    assert crypto.decrypt(key, nonce, ct, b"here") == b"secret"
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, ct, b"elsewhere")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(crypto.random_bytes(32), nonce, ct, b"here")
