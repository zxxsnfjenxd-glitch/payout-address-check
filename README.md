# payout-address-check

Offline validator for crypto payout addresses. Zero dependencies, Python 3.9+.

Before you hand a payout address to a bounty platform — or trust one someone
gave you — check offline that it is well-formed for the intended chain with
its embedded checksum intact. Catches typos, truncation, secret keys pasted
by mistake, and wrong-network pastes (TRON vs EVM USDC, testnet vs mainnet).

```bash
python3 payout_address_check.py 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed --chain base
python3 payout_address_check.py TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t --chain base   # exit 3: mismatch
python3 payout_address_check.py bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
python3 payout_address_check.py --file examples/payouts.txt   # lint a whole payout config
python3 payout_address_check.py "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.1"
```

Exit codes: `0` valid (and chain matches), `2` invalid, `3` valid but wrong
chain — usable as a CI/pre-commit gate for payout configs. Batch mode
(multiple addresses, `--file` text/JSON, `--file -` for stdin) checks every
entry, flags duplicates, and exits `2` if any entry is invalid, else `3` if
any is on the wrong chain. Text files: one `[chain] address` per line,
`#` comments; JSON: list of strings or `{address, chain, label}` objects.

Also: payment URIs are unwrapped and cross-checked against their scheme
(BIP-21 `bitcoin:`, EIP-681 `ethereum:` including ERC-20 `/transfer`
recipients and `@chainId` network matching — `ethereum:...@1 --chain base`
exits 3, `solana:`, `lightning:`, ...); secret material pasted by
mistake is named as such (EVM private key, Bitcoin WIF, `xprv`, Stellar
`S...`, seed-phrase shape) and never echoed back in output;
invisible/non-ASCII lookalike characters (zero-width, homoglyphs) are
rejected with their codepoints; zero/burn destinations and signer-only
keys (Stellar `T...`/`X...`) are rejected as payout addresses; an unknown
`--chain` name is an error (exit 2), not a silent mismatch.

Supported: EVM (EIP-55), Bitcoin legacy/P2SH/SegWit/Taproot + testnet,
Lightning address / BOLT11 / LNURL, Solana, TRON, XRP classic +
X-address, Monero (standard/integrated/subaddress), Zcash
transparent/Sapling/Unified, Stellar `G...`/muxed `M...`, Litecoin,
Dogecoin, Cardano (incl. stake/testnet), Cosmos-family bech32
(cosmos/osmo/noble/...; validator addresses rejected), Tezos, TON,
Algorand, NEAR named accounts, ICP principals, Substrate SS58
(1-byte prefix). Sui/Aptos `0x`+64-hex and NEAR implicit accounts are
accepted only when the chain is declared (`--chain sui` or a config
entry), since undeclared that shape is indistinguishable from a private
key and is flagged as one. Pure-Python Keccak-256 included
(`hashlib.sha3_256` is not Keccak).

Limits, honestly: format/checksum only. It cannot prove an address exists,
is funded, or belongs to anyone; Solana and lowercase EVM addresses carry
no checksum, so typos there still "pass" (the tool says so). Always compare
against your wallet and send a small test amount first for large payouts.
Never paste a seed phrase or private key into any tool — this one rejects
whitespace/secret-key shapes, but the rule is yours to keep.

Tests: `python3 -m unittest discover -s tests` (50 tests; EIP-55, BIP-173
and BIP-350 vectors included).

Monetization path: free open-source tool; optional crypto donations, and a
hosted "payout-config lint" API for bounty platforms/DAOs paid per check in
USDC. Donation address: TBD by owner at publish time.

AI-assisted code, disclosed. MIT license.

---

中文：离线校验加密收款地址的格式与校验和，零依赖。给悬赏平台交收款地址前先验一遍，防打错、防截断、防错链（TRON/EVM USDC、测试网/主网、EIP-681 chainId 与期望网络不一致）、防误贴私钥/助记词（点名且不回显）、防隐形字符/同形字粘贴、防零地址/仅签名密钥当收款地址。支持支付 URI 解包（BIP-21/EIP-681 等）与整份收款配置批量校验（`--file` 文本/JSON、查重含 URI 与裸地址重复）。链覆盖 EVM/BTC/Lightning/Solana/TRON/XRP（含 X-address）/Monero/Zcash/Stellar（含 muxed）/LTC/DOGE/Cardano/Cosmos 系/Tezos/TON/Algorand/NEAR/ICP/SS58；Sui/Aptos 的 64-hex 须声明链才接受，未声明按疑似私钥拦截。退出码 0/2/3 可进 CI。只验格式不验归属；无校验和的地址工具会明说。变现：开源免费+加密捐赠，后续可做按次 USDC 付费的托管校验 API。捐赠地址待发布时由所有者提供。AI 辅助开发，已披露。
