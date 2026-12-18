#!/usr/bin/env python3
"""Offline crypto payout-address format/checksum validator. Zero dependencies.

Purpose: before giving a payout address to a bounty platform (or before
trusting one), verify offline that the string is a well-formed address for
the intended chain, with its embedded checksum intact. Catches typos,
truncation, and wrong-chain pastes (e.g. a TRON address where ERC-20 USDC
was expected). It cannot verify that an address exists, is funded, or is
controlled by anyone -- format only. Never enter a seed phrase or private
key anywhere; this tool only reads a public address string.

Supported: EVM (EIP-55, incl. EIP-681 chainId network check), Bitcoin
(legacy/P2SH/SegWit/Taproot/testnet), Lightning address + BOLT11 invoice
+ LNURL, Solana, TRON, XRP (classic + X-address), Monero (standard/
integrated/subaddress), Zcash (transparent/Sapling/Unified Address),
Stellar (G.../muxed M...), Litecoin, Dogecoin, Cardano, Cosmos-family
bech32 (cosmos/osmo/noble/...), Tezos, TON, Algorand, NEAR, ICP
principal, Substrate SS58 (1-byte prefix), and Sui/Aptos/NEAR-implicit
64-hex when the chain is declared (--chain / config entry), since that
shape is otherwise indistinguishable from a private key.

Also unwraps payment URIs (BIP-21 bitcoin:, EIP-681 ethereum: incl.
ERC-20 /transfer recipients, solana:, lightning:, ...), explicitly flags
secret material pasted by mistake (EVM private key, Bitcoin WIF, xprv,
Stellar S...), rejects invisible/non-ASCII lookalike characters, and can
lint a whole payout config at once (multiple addresses, --file txt/JSON,
stdin via --file -).

Exit codes: 0 = valid (and matches --chain if given),
2 = invalid format/checksum (batch: any entry invalid),
3 = valid but not the expected chain (batch: no invalid, some mismatch).
AI-assisted code, disclosed; verify against your wallet before use.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
import zlib
from urllib.parse import parse_qs, unquote

__version__ = "0.3.0"

# ---------------- Keccak-256 (pure python; hashlib.sha3_256 is NOT keccak) --
_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
       0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
       0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
       0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
       0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
       0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
_RHO = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
_MASK = (1 << 64) - 1

def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x

def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    s = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for rc in _RC:
            c = [s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20] for x in range(5)]
            d = [c[(x-1) % 5] ^ _rol(c[(x+1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x+5*y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5*((2*x + 3*y) % 5)] = _rol(s[x+5*y], _RHO[x][y])
            for x in range(5):
                for y in range(5):
                    s[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y]) & _MASK
            s[0] ^= rc
    return b"".join(s[i].to_bytes(8, "little") for i in range(4))

# ---------------- base58 / bech32 -------------------------------------------
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_RIPPLE = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

def b58decode(text, alphabet=_B58):
    n = 0
    for ch in text:
        i = alphabet.find(ch)
        if i < 0:
            raise ValueError("bad base58 char")
        n = n * 58 + i
    pad = len(text) - len(text.lstrip(alphabet[0]))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body

def b58check_decode(text, alphabet=_B58):
    raw = b58decode(text, alphabet)
    if len(raw) < 5:
        raise ValueError("too short")
    payload, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != check:
        raise ValueError("base58check checksum mismatch")
    return payload

_BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def bech32_polymod(values):
    chk, gen = 1, [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk

def bech32_decode(text):
    """Return (hrp, data-values-without-checksum, encoding) or raise."""
    if text.lower() != text and text.upper() != text:
        raise ValueError("mixed case bech32")
    t = text.lower()
    pos = t.rfind("1")
    if pos < 1 or pos + 7 > len(t):
        raise ValueError("bad bech32 separator")
    hrp, rest = t[:pos], t[pos+1:]
    if any(ord(c) < 33 or ord(c) > 126 for c in hrp):
        raise ValueError("bad hrp")
    vals = []
    for ch in rest:
        i = _BECH.find(ch)
        if i < 0:
            raise ValueError("bad bech32 char")
        vals.append(i)
    const = bech32_polymod([ord(c) >> 5 for c in hrp] + [0] +
                           [ord(c) & 31 for c in hrp] + vals)
    if const == 1:
        enc = "bech32"
    elif const == 0x2bc830a3:
        enc = "bech32m"
    else:
        raise ValueError("bech32 checksum mismatch")
    return hrp, vals[:-6], enc

def convertbits(data, frm, to, pad=True):
    acc = bits = 0
    out, maxv = [], (1 << to) - 1
    for v in data:
        acc = (acc << frm) | v
        bits += frm
        while bits >= to:
            bits -= to
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to - bits)) & maxv)
    elif bits >= frm or ((acc << (to - bits)) & maxv):
        raise ValueError("bad padding")
    return bytes(out)

# ---------------- result type ------------------------------------------------
class Result:
    def __init__(self, chain, kind, valid, notes=None, canonical=None):
        self.chain, self.kind, self.valid = chain, kind, valid
        self.notes = notes or []
        # underlying address when input was a URI wrapper (duplicate checks)
        self.canonical = canonical
    def as_dict(self):
        return {"chain": self.chain, "kind": self.kind,
                "valid": self.valid, "notes": self.notes}

# ---------------- per-chain validators (return Result or None) ---------------
def check_evm(a):
    if not re.fullmatch(r"0[xX][0-9a-fA-F]{40}", a):
        return None
    body = a[2:]
    if int(body, 16) == 0:
        return Result("evm", "zero address (burn)", False,
                      ["the zero address: funds sent here are unrecoverable"])
    if body.lower() == body or body.upper() == body:
        return Result("evm", "address (no checksum case)", True,
                      ["all same case: no EIP-55 checksum protection; "
                       "valid on every EVM chain -- confirm the network"])
    digest = keccak256(body.lower().encode()).hex()
    ok = all((c.isdigit()) or (c.isupper() == (int(digest[i], 16) >= 8))
             for i, c in enumerate(body))
    return Result("evm", "address (EIP-55)", ok,
                  [] if ok else ["EIP-55 checksum mismatch: typo or wrong paste"])

_SEGWIT = {"bc": ("bitcoin", False), "tb": ("bitcoin-testnet", True),
           "ltc": ("litecoin", False), "tltc": ("litecoin-testnet", True)}

def check_segwit(a):
    low = a.lower()
    for hrp, (chain, testnet) in _SEGWIT.items():
        if low.startswith(hrp + "1"):
            try:
                h, data, enc = bech32_decode(a)
            except ValueError as e:
                return Result(chain, "segwit", False, [str(e)])
            if not data:
                return Result(chain, "segwit", False, ["empty witness version"])
            ver = data[0]
            try:
                prog = convertbits(data[1:], 5, 8, pad=False)
            except ValueError as e:
                return Result(chain, "segwit", False, [str(e)])
            want_enc = "bech32" if ver == 0 else "bech32m"
            if enc != want_enc:
                return Result(chain, "segwit", False,
                              [f"witness v{ver} must use {want_enc}, got {enc}"])
            if not (2 <= len(prog) <= 40) or (ver == 0 and len(prog) not in (20, 32)):
                return Result(chain, "segwit", False, ["bad witness program length"])
            kind = {0: "segwit v0", 1: "taproot (v1)"}.get(ver, f"segwit v{ver}")
            notes = ["testnet address: do not send mainnet funds"] if testnet else []
            return Result(chain, kind, True, notes)
    return None

_LEGACY = {0x00: ("bitcoin", "P2PKH"), 0x05: ("bitcoin", "P2SH"),
           0x6f: ("bitcoin-testnet", "P2PKH"), 0xc4: ("bitcoin-testnet", "P2SH"),
           0x30: ("litecoin", "P2PKH"), 0x32: ("litecoin", "P2SH"),
           0x1e: ("dogecoin", "P2PKH"), 0x16: ("dogecoin", "P2SH")}

def check_legacy(a):
    if not (26 <= len(a) <= 35) or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", a):
        return None
    try:
        payload = b58check_decode(a)
    except ValueError:
        return None  # may be solana etc; checksum failure handled by caller note
    if len(payload) == 21 and payload[0] in _LEGACY:
        chain, kind = _LEGACY[payload[0]]
        notes = ["testnet address"] if "testnet" in chain else []
        return Result(chain, kind, True, notes)
    if len(payload) == 21 and payload[0] == 0x41:
        return Result("tron", "address", True,
                      ["TRON (TRC-20), not EVM: ERC-20 USDC sent here is lost"])
    return None

def check_tron(a):
    if len(a) == 34 and a.startswith("T"):
        try:
            payload = b58check_decode(a)
        except ValueError as e:
            return Result("tron", "address", False, [str(e)])
        if len(payload) == 21 and payload[0] == 0x41:
            return Result("tron", "address", True,
                          ["TRON (TRC-20), not EVM: ERC-20 USDC sent here is lost"])
        return Result("tron", "address", False, ["bad TRON payload"])
    return None

def check_xrp(a):
    # X-address: embeds the destination tag (prefix 0x0544 mainnet /
    # 0x0493 testnet, 20-byte account, tag flag, uint32 LE tag, reserved)
    if a[:1] in ("X", "T") and 46 <= len(a) <= 48 and re.fullmatch(
            r"[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]+", a):
        try:
            payload = b58check_decode(a, _B58_RIPPLE)
        except ValueError as e:
            return Result("xrp", "X-address", False, [str(e)])
        if len(payload) == 31 and payload[:2] in (b"\x05\x44", b"\x04\x93") \
                and payload[22] in (0, 1) and payload[27:] == b"\x00" * 4:
            testnet = payload[:2] == b"\x04\x93"
            tag = int.from_bytes(payload[23:27], "little") if payload[22] else None
            notes = [f"destination tag {tag} is embedded in the X-address"
                     if tag is not None else
                     "X-address with no destination tag embedded"]
            if testnet:
                notes.append("testnet X-address: do not send mainnet funds")
            return Result("xrp-testnet" if testnet else "xrp",
                          "X-address", True, notes)
        return Result("xrp", "X-address", False, ["bad X-address payload"])
    if len(a) >= 25 and a.startswith("r") and re.fullmatch(
            r"[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]+", a):
        try:
            payload = b58check_decode(a, _B58_RIPPLE)
        except ValueError:
            return None
        if len(payload) == 21 and payload[0] == 0x00:
            return Result("xrp", "classic address", True,
                          ["check whether a destination tag is also required"])
    return None

def check_solana(a):
    if 32 <= len(a) <= 44 and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", a):
        try:
            raw = b58decode(a)
        except ValueError:
            return None
        if len(raw) == 32:
            if raw == b"\x00" * 32:
                return Result("solana", "system program address", False,
                              ["all-zero/system-program address: payout "
                               "funds sent here are unrecoverable"])
            return Result("solana", "address (no checksum)", True,
                          ["Solana addresses have no checksum: a typo still "
                           "looks valid -- compare the full string"])
    return None

_MONERO_SIZES = {0: 0, 1: 2, 2: 3, 3: 5, 4: 6, 5: 7, 6: 9, 7: 10, 8: 11}
def _monero_decode(a):
    inv = {v: k for k, v in _MONERO_SIZES.items()}
    out = b""
    for i in range(0, len(a), 11):
        chunk = a[i:i+11]
        if len(chunk) not in inv:
            raise ValueError("bad monero block length")
        n = 0
        for ch in chunk:
            j = _B58.find(ch)
            if j < 0:
                raise ValueError("bad base58 char")
            n = n * 58 + j
        size = inv[len(chunk)]
        if n >= 1 << (8 * size):
            raise ValueError("monero block overflow")
        out += n.to_bytes(size, "big")
    return out

def check_monero(a):
    if len(a) in (95, 106) and a[0] in "48AB":
        try:
            raw = _monero_decode(a)
        except ValueError as e:
            return Result("monero", "address", False, [str(e)])
        if keccak256(raw[:-4])[:4] != raw[-4:]:
            return Result("monero", "address", False, ["keccak checksum mismatch"])
        kind = {18: "standard", 19: "integrated", 42: "subaddress"}.get(raw[0])
        if kind is None or len(raw) not in (69, 77):
            return Result("monero", "address", False,
                          [f"unknown prefix/length ({raw[0]}, {len(raw)})"])
        return Result("monero", kind, True, [])
    return None

def check_zcash(a):
    low = a.lower()
    if low.startswith(("u1", "utest1")):
        try:
            hrp, data, enc = bech32_decode(a)
        except ValueError as e:
            return Result("zcash", "unified address", False, [str(e)])
        if enc != "bech32m":
            return Result("zcash", "unified address", False, ["UA must be bech32m"])
        try:
            raw = convertbits(data, 5, 8, pad=False)
        except ValueError as e:
            return Result("zcash", "unified address", False, [str(e)])
        if len(raw) < 32:  # smallest real UA (transparent receiver+padding) is ~38
            return Result("zcash", "unified address", False,
                          ["payload too short to be a unified address"])
        return Result("zcash", "unified address", True,
                      ["confirm it contains a shielded receiver if the "
                       "payer requires shielded-only"])
    if low.startswith("zs1"):
        try:
            hrp, data, enc = bech32_decode(a)
        except ValueError as e:
            return Result("zcash", "sapling shielded", False, [str(e)])
        try:
            ok = enc == "bech32" and len(convertbits(data, 5, 8, pad=False)) == 43
        except ValueError:
            ok = False
        return Result("zcash", "sapling shielded", ok,
                      [] if ok else ["bad sapling payload"])
    if re.fullmatch(r"t[13][1-9A-HJ-NP-Za-km-z]{33}", a):
        try:
            payload = b58check_decode(a)
        except ValueError as e:
            return Result("zcash", "transparent", False, [str(e)])
        if len(payload) == 22 and payload[:2] in (b"\x1c\xb8", b"\x1c\xbd"):
            return Result("zcash", "transparent", True,
                          ["transparent: not shielded; some payers reject it"])
        return Result("zcash", "transparent", False, ["bad zcash prefix"])
    return None

def _crc16_xmodem(data):
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

def _strkey_encode(payload):
    raw = payload + _crc16_xmodem(payload).to_bytes(2, "little")
    return base64.b32encode(raw).decode().rstrip("=")

def check_stellar(a):
    # StrKey version bytes: G account 0x30, M muxed 0x60 (69 chars: version
    # + uint64 id + account key), S seed 0x90, T pre-auth 0x98, X hash
    # signer 0xB8, P signed payload 0x78. Only G and M can receive payouts.
    if a[:1] in "GSMTXP" and len(a) >= 56 and re.fullmatch(r"[A-Z2-7]+", a):
        try:
            raw = base64.b32decode(a + "=" * (-len(a) % 8))
        except Exception:
            return Result("stellar", "strkey", False, ["bad base32"])
        if len(raw) < 3 or _crc16_xmodem(raw[:-2]) != int.from_bytes(raw[-2:], "little"):
            return Result("stellar", "strkey", False, ["CRC16 checksum mismatch"])
        ver, body = raw[0], raw[1:-2]
        if ver == 0x30 and len(body) == 32 and len(a) == 56:
            return Result("stellar", "account (G)", True,
                          ["USDC on Stellar also needs a trustline + XLM reserve"])
        if ver == 0x60 and len(body) == 40 and len(a) == 69:
            mux_id = int.from_bytes(body[:8], "big")
            underlying = _strkey_encode(b"\x30" + body[8:])
            return Result("stellar", "muxed account (M)", True,
                          [f"muxed id {mux_id} embedded (acts as the memo); "
                           f"underlying account {underlying}; USDC also "
                           "needs a trustline + XLM reserve"])
        if ver == 0x90:
            return Result("stellar", "secret seed (S) -- NEVER share this",
                          False, ["this is a SECRET key, not an address"])
        kinds = {0x98: "pre-auth tx signer (T)", 0xB8: "hash signer (X)",
                 0x78: "signed payload (P)"}
        if ver in kinds:
            return Result("stellar", kinds[ver], False,
                          ["a signer key, not a payout destination"])
        return Result("stellar", "strkey", False,
                      [f"unknown/mismatched version {ver:#x} for length {len(a)}"])
    return None

def check_lightning(a):
    low = a.lower()
    if re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", a):
        return Result("lightning", "lightning address", True,
                      ["format only: cannot verify the domain serves LNURL-pay offline"])
    if low.startswith(("lnbc", "lntb", "lnbcrt")):
        try:
            hrp, data, enc = bech32_decode(a)
        except ValueError as e:
            return Result("lightning", "BOLT11 invoice", False, [str(e)])
        # hrp = ln + currency + optional amount (digits + m/u/n/p multiplier);
        # data must hold at least timestamp (7) + signature (104) values
        if enc != "bech32" or not re.fullmatch(
                r"ln(bc|tb|bcrt)(\d+[munp]?)?", hrp) or len(data) < 111:
            return Result("lightning", "BOLT11 invoice", False,
                          ["malformed BOLT11: bad amount prefix or too short "
                           "to contain timestamp+signature"])
        return Result("lightning", "BOLT11 invoice", True,
                      ["invoices expire and are single-use; check amount/expiry "
                       "in your wallet before paying"])
    if low.startswith("lnurl1"):
        try:
            hrp, data, enc = bech32_decode(a)
            url = convertbits(data, 5, 8, pad=False).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as e:
            return Result("lightning", "LNURL", False, [str(e)])
        if enc != "bech32" or not (url.startswith("https://") or
                                   re.match(r"http://[^/]+\.onion(/|$)", url)):
            return Result("lightning", "LNURL", False,
                          ["LNURL payload does not decode to an https URL"])
        return Result("lightning", "LNURL", True,
                      ["format only: the URL was not fetched"])
    return None

_COSMOS_HRPS = {"cosmos": "cosmos", "osmo": "osmosis", "akash": "akash",
                "inj": "injective", "terra": "terra", "kava": "kava",
                "secret": "secret", "juno": "juno", "stars": "stargaze",
                "stride": "stride", "noble": "noble", "celestia": "celestia",
                "dydx": "dydx", "sei": "sei", "axelar": "axelar"}

def check_cardano_cosmos(a):
    low = a.lower()
    hrp_guess = low.rsplit("1", 1)[0] if "1" in low else ""
    is_cardano = hrp_guess in ("addr", "addr_test", "stake", "stake_test")
    is_cosmos = hrp_guess in _COSMOS_HRPS or any(
        hrp_guess == h + suffix for h in _COSMOS_HRPS
        for suffix in ("valoper", "valcons"))
    if not (is_cardano or is_cosmos):
        return None
    chain = "cardano" if is_cardano else _COSMOS_HRPS.get(
        re.sub(r"val(oper|cons)$", "", hrp_guess), "cosmos")
    try:
        hrp, data, enc = bech32_decode(a)
        raw = convertbits(data, 5, 8, pad=False)
    except ValueError as e:
        return Result(chain, "bech32 address", False, [str(e)])
    if enc != "bech32":
        return Result(chain, "bech32 address", False, ["must be bech32, not bech32m"])
    if is_cosmos:
        if hrp_guess.endswith(("valoper", "valcons")):
            return Result(chain, "validator address", False,
                          ["validator operator/consensus address, not a "
                           "payout account"])
        if len(raw) not in (20, 32):
            return Result(chain, "account", False, ["bad account length"])
        return Result(chain, "account", True,
                      ["confirm the hrp matches the chain the payer sends on; "
                       "same key has a different address per Cosmos chain"])
    # Cardano CIP-19: header byte = type<<4 | network (1 mainnet, 0 testnet)
    if not raw:
        return Result("cardano", "address", False, ["empty payload"])
    typ, network = raw[0] >> 4, raw[0] & 0x0F
    testnet_hrp = hrp_guess.endswith("_test")
    if network not in (0, 1) or (network == 0) != testnet_hrp:
        return Result("cardano", "address", False,
                      ["hrp testnet/mainnet disagrees with header network id"])
    if hrp_guess.startswith("stake"):
        if typ not in (14, 15) or len(raw) != 29:
            return Result("cardano", "stake address", False, ["bad stake payload"])
        return Result("cardano-testnet" if testnet_hrp else "cardano",
                      "stake (reward) address", True,
                      ["reward address: payouts normally go to a payment "
                       "(addr1...) address -- confirm with the payer"])
    if typ > 7 or len(raw) < 29:
        return Result("cardano", "address", False, ["bad address type/length"])
    kind = {0: "base", 1: "base", 2: "base", 3: "base", 4: "pointer",
            5: "pointer", 6: "enterprise", 7: "enterprise"}[typ]
    notes = ["testnet address: do not send mainnet funds"] if testnet_hrp else []
    if kind == "enterprise":
        notes.append("enterprise address: no staking credential attached")
    return Result("cardano-testnet" if testnet_hrp else "cardano",
                  f"{kind} address", True, notes)

_TEZOS_PREFIXES = {b"\x06\xa1\x9f": "tz1 (Ed25519)", b"\x06\xa1\xa1": "tz2 (secp256k1)",
                   b"\x06\xa1\xa4": "tz3 (P-256)", b"\x06\xa1\xa6": "tz4 (BLS)"}

def check_tezos(a):
    if re.fullmatch(r"(tz[1-4]|KT1)[1-9A-HJ-NP-Za-km-z]{33}", a):
        try:
            payload = b58check_decode(a)
        except ValueError as e:
            return Result("tezos", "address", False, [str(e)])
        if payload[:3] in _TEZOS_PREFIXES and len(payload) == 23:
            return Result("tezos", _TEZOS_PREFIXES[payload[:3]], True, [])
        if payload[:3] == b"\x02\x5a\x79" and len(payload) == 23:
            return Result("tezos", "KT1 originated (contract)", True,
                          ["contract address: confirm it can receive the "
                           "asset being paid"])
        return Result("tezos", "address", False, ["bad tezos prefix"])
    return None

def check_ton(a):
    if re.fullmatch(r"(-1|0):[0-9a-fA-F]{64}", a):
        return Result("ton", "raw address", True,
                      ["raw form carries no checksum/bounce flag: a typo "
                       "still looks valid -- prefer the friendly form"])
    if len(a) == 48 and re.fullmatch(r"[A-Za-z0-9_-]+", a):
        try:
            raw = base64.urlsafe_b64decode(a)
        except Exception:
            return None
        if len(raw) == 36 and raw[0] in (0x11, 0x51, 0x91, 0xD1) \
                and raw[1] in (0x00, 0xFF):
            if _crc16_xmodem(raw[:-2]) != int.from_bytes(raw[-2:], "big"):
                return Result("ton", "friendly address", False,
                              ["CRC16 checksum mismatch"])
            notes = ["bounceable form" if raw[0] & 0x7F == 0x11
                     else "non-bounceable form (usual for wallets)"]
            if raw[0] & 0x80:
                notes.append("testnet address: do not send mainnet funds")
            return Result("ton-testnet" if raw[0] & 0x80 else "ton",
                          "friendly address", True, notes)
    return None

def check_algorand(a):
    if len(a) == 58 and re.fullmatch(r"[A-Z2-7]+", a):
        try:
            raw = base64.b32decode(a + "=" * (-len(a) % 8))
        except Exception:
            return Result("algorand", "account", False, ["bad base32"])
        if len(raw) != 36:
            return Result("algorand", "account", False, ["bad length"])
        key, check_bytes = raw[:32], raw[32:]
        if hashlib.new("sha512_256", key).digest()[-4:] != check_bytes:
            return Result("algorand", "account", False, ["checksum mismatch"])
        notes = ["USDC on Algorand needs an asset opt-in + ALGO min balance"]
        if key == b"\x00" * 32:
            return Result("algorand", "zero account", False,
                          ["all-zero account: funds are unrecoverable"])
        return Result("algorand", "account", True, notes)
    return None

def check_near(a):
    if len(a) <= 64 and re.fullmatch(
            r"([a-z0-9]+[-_])*[a-z0-9]+\.(near|testnet)", a):
        notes = ["named account has no checksum: compare the full string; "
                 "the account must already exist (or be created by the "
                 "transfer)"]
        if a.endswith(".testnet"):
            notes.append("testnet account: do not send mainnet funds")
        return Result("near-testnet" if a.endswith(".testnet") else "near",
                      "named account", True, notes)
    return None

def check_icp(a):
    if re.fullmatch(r"[a-z2-7]{5}(-[a-z2-7]{1,5})+", a):
        compact = a.replace("-", "").upper()
        try:
            raw = base64.b32decode(compact + "=" * (-len(compact) % 8))
        except Exception:
            return Result("icp", "principal", False, ["bad base32"])
        if len(raw) < 4 or zlib.crc32(raw[4:]) & 0xFFFFFFFF != \
                int.from_bytes(raw[:4], "big"):
            return Result("icp", "principal", False, ["CRC32 checksum mismatch"])
        if len(raw) == 4:
            return Result("icp", "management canister principal", False,
                          ["aaaaa-aa is the management canister, not a "
                           "payout destination"])
        if len(raw) - 4 > 29:
            return Result("icp", "principal", False, ["principal too long"])
        return Result("icp", "principal", True,
                      ["a principal is not an ICP account identifier (the "
                       "64-hex form); confirm which the payer expects"])
    return None

_SS58_NAMES = {0: "polkadot", 2: "kusama", 42: "substrate"}

def check_ss58(a):
    # 1-byte-prefix SS58 only (polkadot/kusama/generic cover most payouts);
    # checksum = first 2 bytes of blake2b-512("SS58PRE" + prefix + account)
    if 47 <= len(a) <= 48 and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", a):
        try:
            raw = b58decode(a)
        except ValueError:
            return None
        if len(raw) == 35 and raw[0] < 64:
            digest = hashlib.blake2b(b"SS58PRE" + raw[:-2],
                                     digest_size=64).digest()
            if digest[:2] == raw[-2:]:
                chain = _SS58_NAMES.get(raw[0], "substrate")
                return Result(chain, f"SS58 address (prefix {raw[0]})", True,
                              ["confirm the SS58 prefix matches the chain "
                               "the payer sends on"])
    return None

_CHECKS = [check_evm, check_lightning, check_zcash, check_segwit,
           check_cardano_cosmos, check_monero, check_stellar, check_tron,
           check_xrp, check_tezos, check_ton, check_algorand, check_near,
           check_icp, check_legacy, check_ss58, check_solana]

_SECRET_NOTE = ("this looks like SECRET key material, not a payout address -- "
                "never share it; if it was sent anywhere, move the funds")

def check_secret(a):
    """Explicitly flag secret material pasted where an address was expected."""
    if re.fullmatch(r"(0[xX])?[0-9a-fA-F]{64}", a):
        return Result("unknown", "possible EVM private key (64 hex)", False,
                      [_SECRET_NOTE + " (or a tx hash -- either way, not an address)"])
    if re.fullmatch(r"[xt]prv[1-9A-HJ-NP-Za-km-z]{107}", a):
        try:
            payload = b58check_decode(a)
        except ValueError:
            return None
        if len(payload) == 78:
            return Result("bitcoin", "extended PRIVATE key (xprv/tprv)", False,
                          [_SECRET_NOTE])
    if re.fullmatch(r"[xt]pub[1-9A-HJ-NP-Za-km-z]{107}", a):
        try:
            payload = b58check_decode(a)
        except ValueError:
            return None
        if len(payload) == 78:
            return Result("bitcoin", "extended public key (xpub/tpub)", False,
                          ["an xpub is not a payout address (and leaks your "
                           "whole address history) -- derive a single address"])
    if len(a) in (51, 52) and a[0] in "5KLc" and \
            re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", a):
        try:
            payload = b58check_decode(a)
        except ValueError:
            return None
        if payload[:1] in (b"\x80", b"\xef") and len(payload) in (33, 34) and \
                (len(payload) == 33 or payload[-1] == 0x01):
            return Result("bitcoin", "WIF private key", False, [_SECRET_NOTE])
    return None

_URI_SCHEMES = {"bitcoin": "bitcoin", "litecoin": "litecoin",
                "dogecoin": "dogecoin", "ethereum": "evm", "solana": "solana",
                "tron": "tron", "monero": "monero", "zcash": "zcash",
                "stellar": "stellar", "ripple": "xrp", "lightning": "lightning",
                "cardano": "cardano", "cosmos": "cosmos", "tezos": "tezos",
                "algorand": "algorand", "near": "near", "sui": "sui",
                "aptos": "aptos"}

_EVM_CHAIN_IDS = {1: "ethereum", 8453: "base", 42161: "arbitrum",
                  137: "polygon", 56: "bsc", 10: "optimism",
                  43114: "avalanche", 324: "zksync", 59144: "linea",
                  534352: "scroll", 11155111: "sepolia"}
_EVM_FAMILY = {"evm"} | set(_EVM_CHAIN_IDS.values())

def check_uri(a):
    """Unwrap payment URIs (BIP-21 / EIP-681 / wallet deep links)."""
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):(.+)$", a)
    if not m or m.group(1).lower() not in _URI_SCHEMES:
        return None
    scheme, rest = m.group(1).lower(), m.group(2)
    expected = _URI_SCHEMES[scheme]
    path, _, query = rest.partition("?")
    params = parse_qs(query)
    notes = [f"payment URI ({scheme}:) unwrapped; URI parameters "
             "(amount/label/...) are not validated"]
    if scheme == "ethereum":
        # EIP-681: ethereum:[pay-]<target>[@chainId][/function][?params]
        target, _, fn = path.partition("/")
        target, at, chain_id = target.partition("@")
        if target.lower().startswith("pay-"):
            target = target[4:]
        network = None
        if at:
            if not chain_id.isdigit():
                return Result("evm", "EIP-681 URI", False,
                              notes + [f"bad chainId {chain_id!r}"])
            network = _EVM_CHAIN_IDS.get(int(chain_id), f"evm-{chain_id}")
            notes.append(f"EIP-681 chainId {chain_id} = {network}: the "
                         "payer's wallet will send on that network")
        if fn == "transfer":
            recip = (params.get("address") or [""])[0]
            r = check(recip) if recip else None
            if r is not None and r.valid and r.chain == "evm":
                return Result(network or "evm",
                              "ERC-20 transfer URI recipient", True,
                              notes + [f"token contract is {target}; the payout "
                                       "recipient is the address= parameter"],
                              canonical=recip)
            return Result("evm", "ERC-20 transfer URI", False,
                          notes + ["missing/invalid address= recipient parameter"])
        path = target
        inner = unquote(path)
        r = check(inner)
        if not r.valid:
            return Result(r.chain, r.kind + " (in URI)", False, notes + r.notes)
        if r.chain != "evm":
            return Result(r.chain, r.kind + " (in URI)", False,
                          notes + [f"URI scheme says evm but the address "
                                   f"inside is {r.chain} -- do not use"])
        return Result(network or "evm", r.kind + " (in URI)", True,
                      notes + r.notes, canonical=inner)
    inner = unquote(path)
    r = check(inner, expected)
    if not r.valid:
        return Result(r.chain, r.kind + " (in URI)", False, notes + r.notes)
    if not _chain_matches(expected, r.chain) and not (
            expected == "bitcoin" and r.chain == "bitcoin-testnet"):
        return Result(r.chain, r.kind + " (in URI)", False,
                      notes + [f"URI scheme says {expected} but the address "
                               f"inside is {r.chain} -- do not use"])
    return Result(r.chain, r.kind + " (in URI)", True, notes + r.notes,
                  canonical=inner)

def check(address, expected=None):
    """Validate one address. `expected` (normalized chain) only disambiguates
    64-hex shapes: declared sui/aptos (0x...) or near implicit accounts are
    accepted; undeclared, the same shape is flagged as a possible key."""
    a = address.strip()
    if not a:
        return Result("unknown", "empty", False, ["empty input"])
    bad = sorted({c for c in a if ord(c) > 126 or (ord(c) < 32 and not c.isspace())})
    if bad:
        return Result("unknown", "invisible/non-ASCII characters", False,
                      ["contains invisible or non-ASCII character(s) "
                       + ", ".join(f"U+{ord(c):04X}" for c in bad)
                       + ": possible lookalike/clipboard-swap paste -- "
                         "re-copy the address from your wallet"])
    if re.search(r"\s", a):
        return Result("unknown", "contains whitespace", False,
                      ["whitespace inside: possible seed phrase -- never paste "
                       "a seed phrase or private key anywhere"])
    if expected in ("sui", "aptos") and re.fullmatch(r"0[xX][0-9a-fA-F]{64}", a):
        if int(a, 16) == 0:
            return Result(expected, "zero address (burn)", False,
                          ["the zero address: funds sent here are unrecoverable"])
        return Result(expected, "address (no checksum)", True,
                      [f"declared {expected}: 64-hex has no checksum and is "
                       "indistinguishable from a private key by shape -- "
                       "compare the full string against your wallet"])
    if expected == "near" and re.fullmatch(r"[0-9a-f]{64}", a):
        return Result("near", "implicit account", True,
                      ["implicit account (hex public key), no checksum; "
                       "it must be funded to exist"])
    r = check_secret(a)
    if r is not None:
        return r
    r = check_uri(a)
    if r is not None:
        return r
    for fn in _CHECKS:
        r = fn(a)
        if r is not None:
            return r
    return Result("unknown", "unrecognized", False,
                  ["no supported chain format matched (checksum may be broken)"])

_ALIASES = {"eth": "ethereum", "mainnet": "ethereum", "arb": "arbitrum",
            "matic": "polygon", "bnb": "bsc", "op": "optimism",
            "avax": "avalanche", "btc": "bitcoin", "ln": "lightning",
            "sol": "solana", "trx": "tron", "xmr": "monero", "zec": "zcash",
            "xlm": "stellar", "ltc": "litecoin", "doge": "dogecoin",
            "ada": "cardano", "atom": "cosmos", "osmo": "osmosis",
            "xtz": "tezos", "algo": "algorand", "dot": "polkadot",
            "ksm": "kusama", "xrp": "xrp"}

_KNOWN_CHAINS = (
    {"bitcoin", "bitcoin-testnet", "lightning", "solana", "tron", "xrp",
     "xrp-testnet", "monero", "zcash", "stellar", "litecoin",
     "litecoin-testnet", "dogecoin", "cardano", "cardano-testnet",
     "tezos", "ton", "ton-testnet", "algorand", "near", "near-testnet",
     "icp", "polkadot", "kusama", "substrate", "sui", "aptos"}
    | _EVM_FAMILY | set(_COSMOS_HRPS.values()))

def _norm_chain(chain):
    """Normalized chain name, or None if the name is not recognized."""
    if not chain or not isinstance(chain, str):
        return None
    name = _ALIASES.get(chain.strip().lower(), chain.strip().lower())
    return name if name in _KNOWN_CHAINS else None

def _chain_matches(expected, actual):
    if expected == actual:
        return True
    # a bare EVM address names no network, and "evm" names no specific one:
    # either side unspecified matches; two different named networks do not
    if expected in _EVM_FAMILY and actual in _EVM_FAMILY:
        return expected == "evm" or actual == "evm"
    if expected == "evm" and actual.startswith("evm-"):
        return True
    return False

def parse_entries(text):
    """Parse a payout list: JSON (list of strings or {address,chain,label})
    or plain text, one per line: `address` or `chain address`, # = comment."""
    stripped = text.strip()
    if stripped.startswith(("[", "{")):
        data = json.loads(stripped)
        if isinstance(data, dict):
            data = data.get("payouts", data.get("addresses"))
            if not isinstance(data, list):
                raise ValueError('JSON object must hold a "payouts" or '
                                 '"addresses" list')
        entries = []
        for item in data:
            if isinstance(item, str) and item.strip():
                entries.append({"address": item})
            elif isinstance(item, dict) and isinstance(item.get("address"), str) \
                    and item["address"].strip() \
                    and all(item.get(k) is None or isinstance(item[k], str)
                            for k in ("chain", "label")):
                entries.append({"address": item["address"],
                                "chain": item.get("chain"),
                                "label": item.get("label")})
            else:
                raise ValueError(f"bad entry: {item!r}")
        return entries
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and _norm_chain(parts[0]) is not None:
            entries.append({"address": parts[1].strip(), "chain": parts[0]})
        else:
            entries.append({"address": line})
    return entries

def check_entries(entries, default_chain=None):
    """Return (results, exit_code). Duplicates get a warning note; secret
    material is never echoed back in the result's `input` field."""
    results, seen = [], {}
    bad_chain_name = False
    for i, e in enumerate(entries):
        declared = e.get("chain") or default_chain
        expected = _norm_chain(declared)
        r = check(e["address"], expected)
        if declared and expected is None:
            bad_chain_name = True
            r.notes.append(f"unknown chain name {declared!r}: fix the "
                           "config (a typo here would silently skip the "
                           "wrong-network check)")
        mismatch = bool(expected and r.valid
                        and not _chain_matches(expected, r.chain))
        # duplicate key: URI wrappers unwrap to the same address; case is
        # folded only where the encoding is case-insensitive (EVM/bech32),
        # never for case-sensitive base58 (Solana, TRON, ...)
        canon = (r.canonical or e["address"]).strip()
        if canon.lower().startswith("0x") or r.chain in (
                "bitcoin", "bitcoin-testnet", "litecoin", "litecoin-testnet",
                "cardano", "cardano-testnet", "zcash", "lightning") \
                or r.chain in set(_COSMOS_HRPS.values()):
            canon = canon.lower()
        key = (r.chain if r.chain not in _EVM_FAMILY else "evm", canon)
        if key in seen:
            r.notes.append(f"duplicate of entry {seen[key]}: same address "
                           "listed twice in the payout config")
        else:
            seen[key] = i
        secret = "private" in r.kind.lower() or "secret" in r.kind.lower() \
            or bool(re.search(r"\s", e["address"].strip()))
        results.append({
            "index": i, "label": e.get("label"),
            "input": "<redacted: looks like secret material>" if secret
                     else e["address"],
            **r.as_dict(), "expected_chain": expected,
            "chain_match": (not mismatch) if expected else None})
    if bad_chain_name or any(not r["valid"] for r in results):
        code = 2
    elif any(r["chain_match"] is False for r in results):
        code = 3
    else:
        code = 0
    return results, code

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("address", nargs="*",
                   help="one or more addresses (or payment URIs)")
    p.add_argument("--file", help="payout list file: text lines "
                                  "(`[chain] address`, # comments) or JSON; "
                                  "'-' reads stdin")
    p.add_argument("--chain", help="expected chain, e.g. evm/base/btc/sui "
                                   "(use solana, tron, stellar, base... for USDC networks)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version",
                   version=f"payout-address-check {__version__}")
    args = p.parse_args(argv)
    if args.chain and _norm_chain(args.chain) is None:
        print(f"error: unknown chain {args.chain!r}; known: "
              + ", ".join(sorted(_KNOWN_CHAINS)), file=sys.stderr)
        return 2
    entries = [{"address": a} for a in args.address]
    if args.file:
        try:
            text = sys.stdin.read() if args.file == "-" else \
                open(args.file, encoding="utf-8").read()
            entries += parse_entries(text)
        except (OSError, ValueError) as e:
            print(f"error: cannot read payout list: {e}", file=sys.stderr)
            return 2
    if not entries:
        print("error: give at least one address or --file with entries",
              file=sys.stderr)
        return 2
    results, code = check_entries(entries, args.chain)
    if args.json:
        # single address keeps the v0.1 object shape; batch is an array
        out = results[0] if len(results) == 1 and not args.file else results
        if isinstance(out, dict):
            out = {k: v for k, v in out.items()
                   if k not in ("index", "label", "input")}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        for r in results:
            label = f"[{r['label']}] " if r["label"] else ""
            print(f"{'VALID' if r['valid'] else 'INVALID'}  {label}"
                  f"chain={r['chain']}  kind={r['kind']}  {r['input']}")
            for n in r["notes"]:
                print(f"  note: {n}")
            if r["chain_match"] is False:
                print(f"  MISMATCH: expected {r['expected_chain']}, this is "
                      f"{r['chain']} -- sending to the wrong network "
                      "usually loses the funds")
        if len(results) > 1:
            ok = sum(1 for r in results if r["valid"] and r["chain_match"] is not False)
            print(f"summary: {ok}/{len(results)} ok")
    return code

if __name__ == "__main__":
    sys.exit(main())
