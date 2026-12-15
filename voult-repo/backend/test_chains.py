"""Offline tests: no network calls. Address vectors are public examples."""

import base58
from eth_account import Account
from eth_account.messages import encode_defunct
from nacl.signing import SigningKey

import chains


# ---------------------------------------------------------------- addresses

def test_evm_lowercase_and_checksum_addresses_are_valid():
    assert chains.validate_address("ethereum", "0xd8da6bf26964af9d7eed9e03e53415d37aa96045")
    assert chains.validate_address("ethereum", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")


def test_evm_bad_checksum_and_bad_shape_are_rejected():
    assert not chains.validate_address("ethereum", "0xD8da6BF26964aF9D7eEd9e03E53415D37aA96045")
    assert not chains.validate_address("ethereum", "0x123")
    assert not chains.validate_address("ethereum", "d8da6bf26964af9d7eed9e03e53415d37aa96045")


def test_evm_networks_share_the_same_address_format():
    addr = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045"
    for chain in ("polygon", "bnb", "arbitrum", "base"):
        assert chains.validate_address(chain, addr)


def test_solana_addresses():
    assert chains.validate_address("solana", "11111111111111111111111111111111")  # system program, 32 bytes
    assert not chains.validate_address("solana", "abc")
    assert not chains.validate_address("solana", "0OIl" * 8)  # characters outside base58


def test_bitcoin_legacy_and_segwit_addresses():
    assert chains.validate_address("bitcoin", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT")
    assert chains.validate_address("bitcoin", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
    assert chains.validate_address("bitcoin", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    assert not chains.validate_address("bitcoin", "1BoatSLRHtKNngkdXEeobR76b53LETtpyU")   # checksum broken
    assert not chains.validate_address("bitcoin", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")


def test_unknown_chain_is_never_valid():
    assert not chains.validate_address("dogecoin", "anything")


def test_normalize_lowercases_evm_only():
    assert chains.normalize_address("ethereum", "0xAbC" + "0" * 37) == "0xabc" + "0" * 37
    assert chains.normalize_address("solana", "AbC") == "AbC"


def test_public_info_marks_bitcoin_as_not_linkable_yet():
    info = {c["key"]: c for c in chains.public_info()}
    assert info["bitcoin"]["linkable"] is False
    assert info["solana"]["linkable"] is True and info["ethereum"]["linkable"] is True


# ---------------------------------------------------------------- ownership proof

def test_evm_signature_from_the_right_wallet_verifies():
    acct = Account.create()
    message = "Sign in to Voult to link this wallet.\nNonce: abc123"
    signed = Account.sign_message(encode_defunct(text=message), private_key=acct.key)
    assert chains.verify_ownership("ethereum", acct.address.lower(), message, signed.signature.hex())


def test_evm_signature_fails_for_another_wallet_or_tampered_message():
    owner = Account.create()
    other = Account.create()
    message = "Sign in to Voult to link this wallet.\nNonce: abc123"
    signed = Account.sign_message(encode_defunct(text=message), private_key=owner.key)
    assert not chains.verify_ownership("ethereum", other.address.lower(), message, signed.signature.hex())
    assert not chains.verify_ownership("ethereum", owner.address.lower(), message + "x", signed.signature.hex())


def test_evm_garbage_signature_is_rejected_without_crashing():
    acct = Account.create()
    assert not chains.verify_ownership("ethereum", acct.address.lower(), "msg", "0x1234")
    assert not chains.verify_ownership("ethereum", acct.address.lower(), "msg", "not-a-signature")


def test_solana_signature_from_the_right_wallet_verifies():
    key = SigningKey.generate()
    address = base58.b58encode(bytes(key.verify_key)).decode()
    message = "Sign in to Voult to link this wallet.\nNonce: xyz789"
    sig = base58.b58encode(key.sign(message.encode()).signature).decode()
    assert chains.verify_ownership("solana", address, message, sig)


def test_solana_signature_fails_for_another_wallet_or_tampered_message():
    key = SigningKey.generate()
    other = SigningKey.generate()
    address = base58.b58encode(bytes(key.verify_key)).decode()
    other_address = base58.b58encode(bytes(other.verify_key)).decode()
    message = "Sign in to Voult to link this wallet.\nNonce: xyz789"
    sig = base58.b58encode(key.sign(message.encode()).signature).decode()
    assert not chains.verify_ownership("solana", other_address, message, sig)
    assert not chains.verify_ownership("solana", address, message + "!", sig)
    assert not chains.verify_ownership("solana", address, message, "1111")


def test_bitcoin_ownership_is_not_supported_yet():
    assert chains.verify_ownership("bitcoin", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "m", "s") is False


def test_solana_signature_accepted_as_hex_from_wallet_adapters():
    key = SigningKey.generate()
    address = base58.b58encode(bytes(key.verify_key)).decode()
    message = "Sign in to Voult to link this wallet.\nNonce: hexcase1"
    sig_hex = key.sign(message.encode()).signature.hex()
    assert chains.verify_ownership("solana", address, message, sig_hex)
