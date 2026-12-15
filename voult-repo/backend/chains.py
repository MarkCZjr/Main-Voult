"""
Blockchain support for Voult.

- validate_address(): checks address format per network (checksums included).
- read_balance(): read-only balance lookup through public RPC/API endpoints.
- verify_ownership(): proves a user controls an address by checking a signature
  over a server-issued challenge. Voult never sees or stores private keys.

RPC endpoints can be overridden with environment variables, e.g. RPC_ETHEREUM.
Public endpoints are rate-limited; use a dedicated provider key in production.
"""

import base64
import json
import os
import re
import urllib.request
from decimal import Decimal
from typing import Dict

import base58
from bech32 import bech32_decode, convertbits
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import is_checksum_address
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


class ChainError(Exception):
    """Raised when a network lookup fails. Message is safe to show users."""


CHAINS: Dict[str, dict] = {
    "ethereum": {"kind": "evm", "name": "Ethereum", "symbol": "ETH", "decimals": 18, "chain_id": 1,
                 "rpc_env": "RPC_ETHEREUM", "rpc_default": "https://eth.llamarpc.com"},
    "polygon": {"kind": "evm", "name": "Polygon", "symbol": "POL", "decimals": 18, "chain_id": 137,
                "rpc_env": "RPC_POLYGON", "rpc_default": "https://polygon-rpc.com"},
    "bnb": {"kind": "evm", "name": "BNB Chain", "symbol": "BNB", "decimals": 18, "chain_id": 56,
            "rpc_env": "RPC_BNB", "rpc_default": "https://bsc-dataseed.bnbchain.org"},
    "arbitrum": {"kind": "evm", "name": "Arbitrum One", "symbol": "ETH", "decimals": 18, "chain_id": 42161,
                 "rpc_env": "RPC_ARBITRUM", "rpc_default": "https://arb1.arbitrum.io/rpc"},
    "base": {"kind": "evm", "name": "Base", "symbol": "ETH", "decimals": 18, "chain_id": 8453,
             "rpc_env": "RPC_BASE", "rpc_default": "https://mainnet.base.org"},
    "solana": {"kind": "solana", "name": "Solana", "symbol": "SOL", "decimals": 9,
               "rpc_env": "RPC_SOLANA", "rpc_default": "https://api.mainnet-beta.solana.com"},
    "bitcoin": {"kind": "bitcoin", "name": "Bitcoin", "symbol": "BTC", "decimals": 8,
                "api_env": "API_BITCOIN", "api_default": "https://mempool.space/api"},
}

LINKABLE = {"ethereum", "polygon", "bnb", "arbitrum", "base", "solana"}  # bitcoin: coming soon

_EVM_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def public_info() -> list:
    return [
        {"key": k, "name": v["name"], "symbol": v["symbol"], "kind": v["kind"], "linkable": k in LINKABLE}
        for k, v in CHAINS.items()
    ]


# ----------------------------------------------------------------- addresses

def _valid_evm(addr: str) -> bool:
    if not _EVM_RE.fullmatch(addr):
        return False
    body = addr[2:]
    if body == body.lower() or body == body.upper():
        return True  # no checksum present, so nothing more to verify
    return is_checksum_address(addr)


def _valid_solana(addr: str) -> bool:
    try:
        return len(base58.b58decode(addr)) == 32
    except ValueError:
        return False


def _valid_bitcoin(addr: str) -> bool:
    if addr.lower().startswith("bc1"):
        hrp, data = bech32_decode(addr.lower())
        if hrp != "bc" or not data:
            return False
        witver = data[0]
        prog = convertbits(data[1:], 5, 8, False)
        if prog is None or witver > 16:
            return False
        if witver == 0 and len(prog) not in (20, 32):
            return False
        return 2 <= len(prog) <= 40
    try:
        payload = base58.b58decode_check(addr)
    except ValueError:
        return False
    return len(payload) == 21 and payload[0] in (0x00, 0x05)


def validate_address(chain: str, address: str) -> bool:
    if chain not in CHAINS:
        return False
    kind = CHAINS[chain]["kind"]
    if kind == "evm":
        return _valid_evm(address)
    if kind == "solana":
        return _valid_solana(address)
    return _valid_bitcoin(address)


def normalize_address(chain: str, address: str) -> str:
    """EVM addresses are stored lowercase so the same wallet can't be linked twice in different case."""
    return address.lower() if CHAINS[chain]["kind"] == "evm" else address


# ----------------------------------------------------------------- balances

def _http_json(url: str, body=None, timeout: int = 8):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "VoultFinance/1.0"},
        method="POST" if body is not None else "GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - we translate every failure into one safe message
        raise ChainError(f"Could not reach the network right now ({exc.__class__.__name__}).") from exc


def _rpc(chain: str, method: str, params: list):
    meta = CHAINS[chain]
    url = os.getenv(meta["rpc_env"], meta["rpc_default"])
    resp = _http_json(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in resp:
        raise ChainError(resp["error"].get("message", "Network returned an error."))
    return resp["result"]


def read_balance(chain: str, address: str) -> Decimal:
    """Native-token balance in whole units (e.g. ETH, SOL, BTC)."""
    meta = CHAINS[chain]
    if meta["kind"] == "evm":
        raw = int(_rpc(chain, "eth_getBalance", [address, "latest"]), 16)
    elif meta["kind"] == "solana":
        raw = int(_rpc(chain, "getBalance", [address])["value"])
    else:
        base = os.getenv(meta["api_env"], meta["api_default"])
        info = _http_json(f"{base}/address/{address}")
        chain_stats, mempool = info["chain_stats"], info["mempool_stats"]
        raw = (chain_stats["funded_txo_sum"] - chain_stats["spent_txo_sum"]
               + mempool["funded_txo_sum"] - mempool["spent_txo_sum"])
    return (Decimal(raw) / (Decimal(10) ** meta["decimals"])).quantize(Decimal("0.000001"))


# ----------------------------------------------------------------- ownership proof

def _solana_signature_bytes(sig: str) -> bytes:
    """Accepts a 64-byte Ed25519 signature as hex (wallet adapters), base58 or base64."""
    text = sig.strip()
    if len(text) == 128 and re.fullmatch(r"[0-9a-fA-F]+", text):
        return bytes.fromhex(text)
    try:
        raw = base58.b58decode(text)
        if len(raw) == 64:
            return raw
    except ValueError:
        pass
    return base64.b64decode(text, validate=True)


def verify_ownership(chain: str, address: str, message: str, signature: str) -> bool:
    """True only if `signature` was produced by the private key of `address` over `message`."""
    kind = CHAINS[chain]["kind"]
    try:
        if kind == "evm":
            sig = signature if signature.startswith("0x") else "0x" + signature
            recovered = Account.recover_message(encode_defunct(text=message), signature=sig)
            return recovered.lower() == address.lower()
        if kind == "solana":
            verify_key = VerifyKey(base58.b58decode(address))
            verify_key.verify(message.encode("utf-8"), _solana_signature_bytes(signature))
            return True
    except (BadSignatureError, ValueError, TypeError, Exception):  # noqa: BLE001
        return False
    return False
