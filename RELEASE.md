# payout-address-check — 发布包（未发布 / NOT PUBLISHED）

> 本文件只是发布前的准备材料。未经用户批准，不推送、不建仓、不发布。
> 收款只收加密货币：捐赠地址由用户在发布时提供，发布前不写任何地址。

## GitHub 仓库建议

- **仓库名**：`payout-address-check`
- **Description（英文，GitHub 上限 350 字符）**：
  `Offline validator for crypto payout addresses: EVM, Bitcoin, Lightning, Solana, TRON, XRP, Cardano, Cosmos, TON, Stellar, Sui/Aptos and more. Catches typos, wrong-network pastes (incl. EIP-681 chainId) and secret keys, unwraps payment URIs, lints whole payout configs. Exit codes for CI, stdlib only.`
- **Topics**：`crypto` `wallet-security` `address-validation` `bitcoin`
  `ethereum` `lightning` `cli` `python` `no-dependencies`
- **License**：MIT（已有 LICENSE）
- **默认分支**：`main`；建议开启 Issues，关闭 Wiki/Projects（小工具用不上）

## 发布说明 / Release notes（v0.3.0 草稿）

### payout-address-check v0.3.0

An offline, zero-dependency checker for crypto payout addresses. Before you
hand an address to a bounty platform — or trust one someone gave you — verify
its format and embedded checksum, and that it is actually for the chain you
expect. Exit codes `0/2/3` (ok / invalid / wrong chain) make it a CI or
pre-commit gate for payout configs.

**New in v0.3**
- **More payout chains**: Cardano (base/enterprise/pointer/stake,
  testnet), Cosmos-family bech32 (cosmos/osmo/noble/injective/...;
  validator operator addresses rejected), Tezos (tz1–tz4/KT1), TON
  (friendly + raw), Algorand, NEAR named accounts, ICP principals,
  Substrate SS58 (1-byte prefix), XRP X-addresses (embedded tag shown),
  Stellar muxed `M...` accounts (id + underlying `G...` shown).
- **Declared-chain 64-hex**: Sui/Aptos `0x`+64-hex and NEAR implicit
  accounts pass only with `--chain sui|aptos|near` (or a config entry);
  undeclared they are still flagged as possible private keys.
- **EIP-681 network check**: `@chainId` is resolved (1=ethereum,
  8453=base, ...) and matched against `--chain`; a named-network
  mismatch exits 3. Bare EVM addresses still match any EVM expectation.
  Note: `expected_chain` in JSON is now the named network (e.g. `base`),
  not collapsed to `evm`.
- **Burn/signer rejection**: EVM/Sui/Aptos zero address, Solana system
  program, Algorand zero account, ICP management canister, and Stellar
  pre-auth/hash signer keys (`T...`/`X...`, previously mislabeled as
  muxed/valid) are invalid payout destinations.
- **Hardening**: seed-phrase-shaped input is never echoed in batch
  output; unknown `--chain`/config chain names exit 2 instead of a
  misleading mismatch; BOLT11 must contain timestamp+signature and a
  well-formed amount prefix; LNURL must decode to an https URL;
  malformed Sapling/UA payloads fail cleanly instead of crashing;
  URI-vs-raw duplicates are detected; JSON config parsing is strict.

**New in v0.2**
- **Batch / payout-config lint**: multiple addresses, `--file` (text
  `[chain] address` lines or JSON `{address, chain, label}`), `--file -`
  for stdin; duplicate entries flagged; exit `2` if any invalid, else `3`
  if any wrong-chain. See `examples/payouts.txt`.
- **Payment-URI unwrapping** with scheme cross-check: BIP-21 `bitcoin:`,
  EIP-681 `ethereum:` (incl. `pay-`, `@chainId`, and ERC-20 `/transfer`
  recipients), `solana:`, `lightning:`, `tron:`, `monero:`, `zcash:`, ...
- **Secret material named, never echoed**: EVM private key (64 hex),
  Bitcoin WIF, `xprv/tprv` (and `xpub` rejected as not-an-address), on top
  of the existing seed-phrase shape and Stellar `S...` rejection.
- **Lookalike paste rejection**: invisible/non-ASCII characters
  (zero-width, homoglyphs) rejected with their codepoints.
- `--version` (0.2.0); single-address `--json` shape unchanged from v0.1.

**Already in v0.1**
- EVM (EIP-55, pure-Python Keccak-256), Bitcoin legacy/P2SH/SegWit/Taproot
  + testnet, Lightning address/BOLT11/LNURL, Solana, TRON, XRP, Monero
  (standard/integrated/subaddress), Zcash transparent/Sapling/Unified,
  Stellar StrKey, Litecoin, Dogecoin; `--chain` mismatch detection.

**Honest limits**: format/checksum only — cannot prove an address exists,
is funded, or belongs to anyone; Solana and same-case EVM addresses carry
no checksum, so typos there still "pass" (the tool says so); URI parameters
(amount/label) are not validated. Compare against your wallet and send a
small test amount first for large payouts.

中文：离线校验加密收款地址，防打错/截断/错链/误贴私钥/隐形字符粘贴；
v0.2 新增整份收款配置批量校验、支付 URI 解包、私钥点名不回显。局限见上。

## CHANGELOG

### v0.3.0 — 2026-12-18（本地，未发布）
- 新增 Cardano/Cosmos 系/Tezos/TON/Algorand/NEAR/ICP/SS58/XRP X-address/
  Stellar muxed 校验；Sui/Aptos/NEAR-implicit 64-hex 须声明链
- EIP-681 `@chainId` 网络解析与 `--chain` 匹配（错网 exit 3）；
  JSON `expected_chain` 改为具体网络名
- 修 Stellar 版本字节误标（T 型曾误报 muxed 可收款、真 muxed 不可达）
- 零地址/系统程序/仅签名密钥拒绝；助记词形状批量输出不回显；
  未知链名 exit 2；BOLT11/LNURL 结构校验；Sapling 畸形不再崩溃；
  URI 与裸地址查重；JSON 配置严格解析
- 测试 38 → 50，全部通过；示例配置扩至 4 条

### v0.2.0 — 2026-12-18（本地，未发布）
- 批量校验：多地址、`--file` 文本/JSON/stdin、查重、退出码优先级 2>3>0
- 支付 URI 解包+ scheme 交叉校验（BIP-21/EIP-681 含 ERC-20 transfer 收款人等）
- 私钥识别：EVM 64hex、BTC WIF、xprv/tprv 点名且输出不回显；xpub 拒绝
- 隐形/非 ASCII 同形字字符拒绝并报码点
- 新增 `--version`、`examples/payouts.txt`、`.gitignore`、本 RELEASE.md
- 测试 25 → 38，全部通过

### v0.1.0 — 2026-12-18（本地，未发布）
- 首版：11 类链地址格式/校验和校验（EIP-55/BIP-173/BIP-350 向量在测试内）、
  `--chain` 错链退出码 3、助记词形状与 Stellar 私钥拒绝，25 测试

## 发布检查清单（发布前逐项确认，需用户批准后执行）

- [ ] 用户明确批准发布（建仓/推送），并提供加密捐赠地址（发布时才写进 README）
- [ ] `python3 -m unittest discover -s tests` 全部通过（当前 50/50）
- [ ] README 示例命令可直接复制运行；`--file examples/payouts.txt` 应 4/4 ok
- [ ] 版本号一致（0.3.0，`--version` 可查）
- [ ] LICENSE 版权行确认（年份/署名是否要改）
- [ ] 仓库无敏感信息：无 token、无个人路径、无 `__pycache__`（已有 `.gitignore`）
- [ ] 填 Description 与 Topics（见上）
- [ ] 打 tag `v0.3.0` 并贴上方发布说明
- [ ] 发布后回链检查：README 渲染、topics 生效、clone 后测试可跑
- [ ] 变现后续（不在发布动作内）：USDC 按次托管 API 需另行批准再建
