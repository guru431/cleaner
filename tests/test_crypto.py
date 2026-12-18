import pytest

from cleaner.storage import crypto


def test_sealed_data_opens_only_with_the_same_key_and_context():
    key = crypto.new_key()
    blob = crypto.seal(key, "секрет".encode(), "items.original:1")
    assert crypto.unseal(key, blob, "items.original:1") == "секрет".encode()
    with pytest.raises(crypto.CryptoError):
        crypto.unseal(key, blob, "items.original:2")
    with pytest.raises(crypto.CryptoError):
        crypto.unseal(crypto.new_key(), blob, "items.original:1")


def test_the_same_text_seals_differently_each_time():
    key = crypto.new_key()
    assert crypto.seal(key, b"x", "a") != crypto.seal(key, b"x", "a")


def test_master_key_comes_from_the_environment():
    key = crypto.new_key()
    assert crypto.master_key_from_env({crypto.MASTER_KEY_ENV: crypto.encode_key(key)}) == key
    assert crypto.key_line(key) == f"{crypto.MASTER_KEY_ENV}={crypto.encode_key(key)}"
    for environ in ({}, {crypto.MASTER_KEY_ENV: "не base64"}, {crypto.MASTER_KEY_ENV: crypto.encode_key(b"short")}):
        with pytest.raises(crypto.CryptoError):
            crypto.master_key_from_env(environ)


@pytest.mark.integration
def test_exported_key_needs_the_passphrase():
    key = crypto.new_key()
    blob = crypto.export_key(key, "длинная фраза")
    assert crypto.import_key(blob, "длинная фраза") == key
    with pytest.raises(crypto.CryptoError):
        crypto.import_key(blob, "другая фраза")
    with pytest.raises(crypto.CryptoError):
        crypto.import_key(b"not a key file", "длинная фраза")


def test_tokens_use_separate_keys_and_read_existing_receipts():
    secret = bytes(range(32))
    old = crypto.seal(secret, b"example", "manual:x")
    new = crypto.seal_token(secret, b"example", "manual:x")
    for blob in (old, new):
        assert crypto.unseal_token(secret, blob, "manual:x") == b"example"
    with pytest.raises(crypto.CryptoError):
        crypto.unseal(secret, new[len(crypto._TOKEN_MAGIC):], "manual:x")


@pytest.mark.integration
def test_old_export_can_still_be_imported():
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    key, salt = bytes(range(32)), bytes(16)
    legacy = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(b"example")
    blob = b"CLEANERKEY1" + salt + crypto.seal(legacy, key, "key-export")
    assert crypto.import_key(blob, "example") == key
    assert crypto.export_key(key, "example").startswith(b"CLEANERKEY2")
