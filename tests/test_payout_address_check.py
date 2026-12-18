import base64, hashlib, os, sys, unittest, zlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import payout_address_check as pac

# --- small encoders, only to build round-trip fixtures ---
def b58encode(raw, alphabet=pac._B58):
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return alphabet[0] * pad + out

def b58check(payload):
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + chk)

def bech32_encode(hrp, data_vals, enc="bech32"):
    const = 1 if enc == "bech32" else 0x2bc830a3
    vals = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data_vals + [0]*6
    polymod = pac.bech32_polymod(vals) ^ const
    chk = [(polymod >> 5*(5-i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(pac._BECH[d] for d in data_vals + chk)

class TestKeccak(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(pac.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    def test_abc(self):
        self.assertEqual(pac.keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")

class TestEvm(unittest.TestCase):
    def test_eip55_vectors(self):
        for a in ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
                  "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
                  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
                  "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"]:
            r = pac.check(a); self.assertTrue(r.valid, a); self.assertEqual(r.chain, "evm")
    def test_eip55_typo(self):
        r = pac.check("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
        self.assertFalse(r.valid)
    def test_lowercase_warns(self):
        r = pac.check("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed")
        self.assertTrue(r.valid); self.assertTrue(r.notes)

class TestBitcoin(unittest.TestCase):
    def test_segwit_bip173(self):
        r = pac.check("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "bitcoin")
    def test_taproot_bip350(self):
        r = pac.check("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
        self.assertTrue(r.valid); self.assertIn("taproot", r.kind)
    def test_legacy_genesis_and_p2sh(self):
        self.assertTrue(pac.check("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").valid)
        r = pac.check("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")
        self.assertTrue(r.valid); self.assertEqual(r.kind, "P2SH")
    def test_segwit_typo(self):
        self.assertFalse(pac.check("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").valid)
    def test_testnet_flagged(self):
        r = pac.check("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "bitcoin-testnet")

class TestOtherChains(unittest.TestCase):
    def test_tron_usdt_contract(self):
        r = pac.check("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "tron")
    def test_xrp_example(self):
        r = pac.check("r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "xrp")
    def test_solana_usdc_mint_and_system_program(self):
        r = pac.check("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "solana")
        # all-zero system program is a burn destination, not a payout
        self.assertFalse(pac.check("11111111111111111111111111111111").valid)
    def test_lightning_address(self):
        r = pac.check("satoshi@example.com")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "lightning")
    def test_dogecoin_roundtrip(self):
        a = b58check(b"\x1e" + bytes(range(20)))
        r = pac.check(a); self.assertTrue(r.valid); self.assertEqual(r.chain, "dogecoin")

class TestRoundTrips(unittest.TestCase):
    def test_zcash_transparent(self):
        a = b58check(b"\x1c\xb8" + bytes(range(20)))
        r = pac.check(a); self.assertTrue(r.valid, a); self.assertEqual(r.chain, "zcash")
    def test_zcash_ua(self):
        vals = list(pac.convertbits(bytes(range(60)), 8, 5))
        a = bech32_encode("u", vals, "bech32m")
        r = pac.check(a); self.assertTrue(r.valid, a); self.assertIn("unified", r.kind)
    def test_zcash_sapling(self):
        vals = list(pac.convertbits(bytes(range(43)), 8, 5))
        a = bech32_encode("zs", vals, "bech32")
        r = pac.check(a); self.assertTrue(r.valid, a)
    def test_stellar_account(self):
        payload = b"\x30" + bytes(range(32))
        raw = payload + pac._crc16_xmodem(payload).to_bytes(2, "little")
        a = base64.b32encode(raw).decode()
        r = pac.check(a); self.assertTrue(r.valid, a); self.assertEqual(r.chain, "stellar")
    def test_stellar_secret_rejected(self):
        payload = b"\x90" + bytes(range(32))
        raw = payload + pac._crc16_xmodem(payload).to_bytes(2, "little")
        a = base64.b32encode(raw).decode()
        self.assertFalse(pac.check(a).valid)
    def test_monero_standard(self):
        body = bytes([18]) + bytes(range(64))
        raw = body + pac.keccak256(body)[:4]
        sizes = {0:0,1:2,2:3,3:5,4:6,5:7,6:9,7:10,8:11}
        out = ""
        for i in range(0, len(raw), 8):
            chunk = raw[i:i+8]
            enc = b58encode(chunk).rjust(sizes[len(chunk)], "1")
            out += enc
        r = pac.check(out); self.assertTrue(r.valid, out); self.assertEqual(r.chain, "monero")
    def test_bolt11_roundtrip(self):
        vals = list(pac.convertbits(bytes(range(120)), 8, 5))
        a = bech32_encode("lnbc2500u", vals, "bech32")
        r = pac.check(a); self.assertTrue(r.valid, a); self.assertEqual(r.chain, "lightning")

class TestSafety(unittest.TestCase):
    def test_seed_phrase_shape_rejected(self):
        r = pac.check("abandon ability able about above absent absorb abstract absurd abuse access accident")
        self.assertFalse(r.valid)
    def test_garbage(self):
        self.assertFalse(pac.check("not-an-address!!").valid)
        self.assertFalse(pac.check("").valid)
    def test_chain_mismatch_exit(self):
        self.assertEqual(pac.main(["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "--chain", "base"]), 3)
        self.assertEqual(pac.main(["TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "--chain", "tron"]), 0)
        self.assertEqual(pac.main(["garbage!!"]), 2)

class TestSecretsAndLookalikes(unittest.TestCase):
    def test_evm_private_key_flagged(self):
        for a in ["0x" + "ab" * 32, "ab" * 32]:
            r = pac.check(a)
            self.assertFalse(r.valid); self.assertIn("private key", r.kind)
    def test_wif_flagged(self):
        a = b58check(b"\x80" + bytes(range(1, 33)) + b"\x01")
        r = pac.check(a)
        self.assertFalse(r.valid); self.assertIn("WIF", r.kind)
    def test_xprv_flagged_xpub_not_address(self):
        xprv = b58check(bytes.fromhex("0488ade4") + bytes(74))
        xpub = b58check(bytes.fromhex("0488b21e") + bytes(74))
        self.assertFalse(pac.check(xprv).valid)
        self.assertIn("PRIVATE", pac.check(xprv).kind)
        self.assertFalse(pac.check(xpub).valid)
    def test_invisible_char_rejected(self):
        r = pac.check("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\u200b")
        self.assertFalse(r.valid); self.assertIn("U+200B", r.notes[0])
        self.assertFalse(pac.check("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
                                   .replace("a", "\u0430", 1)).valid)

class TestPaymentUris(unittest.TestCase):
    def test_bip21(self):
        r = pac.check("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.1")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "bitcoin")
    def test_eip681_pay_and_chainid(self):
        r = pac.check("ethereum:pay-0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed@8453")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "base")
    def test_eip681_erc20_transfer_recipient(self):
        r = pac.check("ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
                      "/transfer?address=0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
                      "&uint256=100")
        self.assertTrue(r.valid); self.assertIn("recipient", r.kind)
        bad = pac.check("ethereum:0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48/transfer")
        self.assertFalse(bad.valid)
    def test_uri_scheme_mismatch_rejected(self):
        self.assertFalse(pac.check(
            "bitcoin:TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t").valid)
    def test_lightning_uri(self):
        r = pac.check("lightning:satoshi@example.com")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "lightning")

class TestBatch(unittest.TestCase):
    def test_parse_text_and_json(self):
        e = pac.parse_entries("# c\nbase 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n"
                              "xrp r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59\n")
        self.assertEqual([x["chain"] for x in e], ["base", "xrp"])
        e = pac.parse_entries('[{"address": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",'
                              ' "chain": "tron", "label": "usdt"}]')
        self.assertEqual(e[0]["label"], "usdt")
    def test_exit_precedence_and_duplicates(self):
        good = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        res, code = pac.check_entries([{"address": good}, {"address": good}])
        self.assertEqual(code, 0)
        self.assertIn("duplicate", res[1]["notes"][-1])
        _, code = pac.check_entries([{"address": good, "chain": "tron"}])
        self.assertEqual(code, 3)
        _, code = pac.check_entries([{"address": good, "chain": "tron"},
                                     {"address": "garbage!!"}])
        self.assertEqual(code, 2)
    def test_secret_not_echoed(self):
        res, code = pac.check_entries([{"address": "0x" + "ab" * 32}])
        self.assertEqual(code, 2)
        self.assertNotIn("abab", res[0]["input"])
    def test_cli_batch(self):
        self.assertEqual(pac.main(
            ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
             "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]), 0)

class TestV03Chains(unittest.TestCase):
    def test_cardano_and_cosmos_vectors(self):
        r = pac.check("addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3"
                      "vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x")
        self.assertTrue(r.valid, r.notes); self.assertEqual(r.chain, "cardano")
        r = pac.check("cosmos1hsk6jryyqjfhp5dhc55tc9jtckygx0eph6dd02")
        self.assertTrue(r.valid, r.notes); self.assertEqual(r.chain, "cosmos")
        # validator operator address is not a payout account
        vals = list(pac.convertbits(bytes(range(20)), 8, 5))
        r = pac.check(bech32_encode("cosmosvaloper", vals))
        self.assertFalse(r.valid); self.assertIn("validator", r.kind)
    def test_tezos_ton_near_icp(self):
        r = pac.check("tz1burnburnburnburnburnburnburjAYjjX")
        self.assertTrue(r.valid); self.assertEqual(r.chain, "tezos")
        kt = b58check(b"\x02\x5a\x79" + bytes(range(20)))
        self.assertTrue(kt.startswith("KT1"))
        self.assertTrue(pac.check(kt).valid)
        r = pac.check("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N")
        self.assertTrue(r.valid, r.notes); self.assertEqual(r.chain, "ton")
        self.assertTrue(pac.check("example.near").valid)
        self.assertFalse(pac.check("aaaaa-aa").valid)  # management canister
        payload = bytes(range(10))
        raw = (zlib.crc32(payload) & 0xFFFFFFFF).to_bytes(4, "big") + payload
        text = base64.b32encode(raw).decode().rstrip("=").lower()
        principal = "-".join(text[i:i+5] for i in range(0, len(text), 5))
        r = pac.check(principal)
        self.assertTrue(r.valid, r.notes); self.assertEqual(r.chain, "icp")
    def test_algorand_and_ss58_roundtrips(self):
        key = bytes(range(32))
        raw = key + hashlib.new("sha512_256", key).digest()[-4:]
        a = base64.b32encode(raw).decode().rstrip("=")
        r = pac.check(a); self.assertTrue(r.valid, r.notes)
        self.assertEqual(r.chain, "algorand")
        body = bytes([42]) + bytes(range(32))
        chk = hashlib.blake2b(b"SS58PRE" + body, digest_size=64).digest()[:2]
        r = pac.check(b58encode(body + chk))
        self.assertTrue(r.valid, r.notes); self.assertEqual(r.chain, "substrate")
    def test_stellar_muxed_and_signers(self):
        payload = b"\x60" + (12345).to_bytes(8, "big") + bytes(range(32))
        r = pac.check(pac._strkey_encode(payload))
        self.assertTrue(r.valid, r.notes); self.assertIn("muxed", r.kind)
        self.assertIn("12345", r.notes[0])
        for ver in (0x98, 0xB8):  # pre-auth / hash signer: not destinations
            r = pac.check(pac._strkey_encode(bytes([ver]) + bytes(range(32))))
            self.assertFalse(r.valid)
    def test_xrp_x_address(self):
        payload = b"\x05\x44" + bytes(range(20)) + b"\x01" \
            + (777).to_bytes(4, "little") + b"\x00" * 4
        chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
        a = b58encode(payload + chk, pac._B58_RIPPLE)
        r = pac.check(a)
        self.assertTrue(r.valid, r.notes); self.assertIn("777", r.notes[0])
    def test_declared_64hex_chains(self):
        a = "0x" + "ab" * 32
        self.assertFalse(pac.check(a).valid)  # undeclared: possible key
        for chain in ("sui", "aptos"):
            r = pac.check(a, chain)
            self.assertTrue(r.valid); self.assertEqual(r.chain, chain)
        self.assertEqual(pac.main([a, "--chain", "sui"]), 0)
        self.assertTrue(pac.check("cd" * 32, "near").valid)
        self.assertFalse(pac.check("0x" + "00" * 32, "sui").valid)

class TestV03Safety(unittest.TestCase):
    def test_eip681_chainid_network_mismatch(self):
        uri = "ethereum:0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed@1"
        self.assertEqual(pac.main([uri, "--chain", "base"]), 3)
        self.assertEqual(pac.main([uri, "--chain", "ethereum"]), 0)
        self.assertEqual(pac.main([uri, "--chain", "evm"]), 0)
        # bare address names no network: matches a named expectation
        self.assertEqual(pac.main(
            ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
             "--chain", "base"]), 0)
    def test_unknown_chain_name_is_error_not_mismatch(self):
        self.assertEqual(pac.main(
            ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
             "--chain", "etherum"]), 2)
        _, code = pac.check_entries(
            [{"address": "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
              "chain": "etherum"}])
        self.assertEqual(code, 2)
    def test_seed_phrase_not_echoed(self):
        seed = "abandon ability able about above absent absorb abstract " \
               "absurd abuse access accident"
        res, code = pac.check_entries([{"address": seed}])
        self.assertEqual(code, 2); self.assertNotIn("abandon", res[0]["input"])
    def test_zero_evm_and_short_bolt11_and_bad_lnurl(self):
        self.assertFalse(pac.check(
            "0x0000000000000000000000000000000000000000").valid)
        self.assertFalse(pac.check(bech32_encode("lnbc", [1, 2, 3])).valid)
        vals = list(pac.convertbits(b"not a url at all", 8, 5))
        self.assertFalse(pac.check(bech32_encode("lnurl", vals)).valid)
        vals = list(pac.convertbits(b"https://example.com/lnurl", 8, 5))
        self.assertTrue(pac.check(bech32_encode("lnurl", vals)).valid)
    def test_malformed_sapling_no_crash(self):
        self.assertFalse(pac.check(bech32_encode("zs", [31] * 10)).valid)
    def test_uri_raw_duplicate_and_json_strict(self):
        addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        res, _ = pac.check_entries([{"address": addr},
                                    {"address": f"bitcoin:{addr}"}])
        self.assertIn("duplicate", res[1]["notes"][-1])
        with self.assertRaises(ValueError):
            pac.parse_entries('{"foo": 1}')
        with self.assertRaises(ValueError):
            pac.parse_entries('[{"address": 123}]')

if __name__ == "__main__":
    unittest.main()
