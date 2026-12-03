# Development gates

- [x] Confirm Dash fork baseline and inspect header serialization.
- [x] Pin RinHash revision and implement opt-in CPU adapter and upstream-vector test source.
- [ ] Execute adapter build/tests on supported platforms; compare native and external-oracle builds, sanitizer runs and endian vectors.
- [x] Implement deterministic offline genesis generator and target boundary test source.
- [x] Operator built and mined all four genesis candidates; supplied hashes pass numeric compact-target checks.
- [x] Record fixed genesis constants and candidate network identities; implement full recomputation test.
- [ ] Execute fixed genesis regression test and independent oracle comparison; remove inherited trust anchors and seeds; activate network identity in Core.
- [ ] Verify DNS seeder with reachable AdsCoin nodes; deploy seed.ads.rin.vc after chain activation.
- [x] Switch CBlockHeader::GetHash and all four base genesis constructors to RinHash; make dependency mandatory.
- [x] Wire network magic, P2P/RPC/Tor ports, DNS seed, address prefixes and default data directories; remove inherited checkpoint/snapshot/assume-valid hashes and spork addresses.
- [ ] Build and verify full Core; audit remaining X11 call sites, named devnet height-one genesis, activation rules, wallet replay and external mining tools.
- [x] Define integer-only 250 ADS / 2M-block subsidy schedule, 60/30/10 split and 1B money-range cap; add boundary tests.
- [x] Replace historical difficulty-dependent issuance with transitional miner-only subsidy; disable new superblock subsidy accounting.
- [x] Connect deterministic masternode payout construction to mining and validation, enforce distinct output matching, reserve unissued shares and remove legacy coinbase budget exceptions and platform subsidy.
- [ ] Run integration tests for no eligible payee, eligible payee, duplicate outputs, fees, credit-pool accounting and excess issuance; audit all other minting paths.
- [ ] Implement consensus-governed treasury UTXO and spending rules; treasury remains unissued and no retroactive issuance is authorized.
- [x] Implement integer-only per-block 24-interval difficulty retarget with bounded scaling and canonical compact target checks; add arithmetic tests.
- [ ] Run difficulty tests, migrate inherited historical vectors, simulate low-hashrate, timestamp manipulation, testnet escape recovery and abrupt hash-rate changes; review bootstrap powLimit and run full subsidy/issuance regression suite.
- [x] Set central regular/Evo collateral to 100,000/400,000 ADS; bound shared collateral accumulation; set provisional main/test DIP3 and payout start to height 1, main collateral confirmations to 60.
- [ ] Audit RPC/wallet/test hard-coded collateral and shared collateral arithmetic; verify DIP3 bootstrap dependencies and special coinbase activation from block 1.
- [x] Define four AdsCoin LLMQ profiles, register on main/test, select 10-member ChainLocks profile, enforce full initial membership in selection and non-null commitment validation.
- [x] Reject recovered signatures from unrelated quorum types at ChainLocks and InstantSend callback boundaries.
- [x] Fix public-network spork policy and reject administrative spork keys/messages/cache; preserve private-network test overrides.
- [x] Define separate nonrotating InstantSend quorum type 24 and configure main/test; use full-membership rule.
- [x] Bind nonrotating InstantSend cycle hash to signing quorum; require active-chain ancestry, recent height and active quorum before accepting new locks; avoid legacy retry for AdsCoin profiles; allow private-network startup without a spork key/address.
- [ ] Test nonrotating InstantSend deterministic signer selection, deployment gates, delayed delivery, replay and reorg behavior; audit fixed spork policy and remaining legacy paths. Historical already accepted locks must retain their existing lifecycle.
- [ ] Verify DKG null commitment behavior, quorum cache and type dispatch, ChainLocks signing/verification, InstantSend rotation and legacy type assumptions; implement deterministic growth transitions and spork-independent activation. Larger profiles remain inactive; existing Dash quorums remain registered for dependent code. Node startup stays disabled.
- [x] Remove historical DGW header difficulty tolerance; enforce exact expected nBits on every non-genesis header. Activate BIP34/65/66/147, CSV and DIP1 from height 1 on main/test.
- [ ] Verify initial special coinbase and script rules, BLS scheme transition, remaining DIP/V19/V20/withdrawal deployments and inherited activation dates; retain startup gate until dependencies are tested.
- [ ] Add isolated data directories, binary names, RPC/P2P defaults, wallet address and network replay protection.
- [ ] Add CPU/GPU mining integration through pinned RinHash API and getblocktemplate; CPU verify all submitted work.
- [ ] Implement canonical campaign and escrow state transitions, constrained UTXO spending, refund, settlement and reorg undo.
- [ ] Add verifier registry, epoch selection, quorum attestations, evidence commitments, disputes and objective slashing.
- [ ] Add off-chain Go network, OpenRTB/VAST/VMAP/OM SDK, SDKs and dashboards.
- [ ] Run adversarial consensus, integration, performance and testnet tests; external audit and legal review.
- [ ] Enable public mainnet only after all launch gates pass.

Core source now uses the independent base genesis and RinHash. Node startup is intentionally disabled until the remaining consensus migration is complete. Offline tools remain available. No full Core build/test claim. Transitional miner/masternode reward is not final tokenomics. Treasury remains unissued.
