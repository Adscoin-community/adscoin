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
- [ ] Implement final deterministic masternode and treasury payout validation and mining; eliminate inherited payout and governance exceptions before node activation.
- [ ] Implement and test 60-second difficulty rules. Run full subsidy and issuance regression suite.
- [ ] Rework activation heights, LLMQ bootstrap, ChainLocks and InstantSend thresholds, governance and collateral.
- [ ] Add isolated data directories, binary names, RPC/P2P defaults, wallet address and network replay protection.
- [ ] Add CPU/GPU mining integration through pinned RinHash API and getblocktemplate; CPU verify all submitted work.
- [ ] Implement canonical campaign and escrow state transitions, constrained UTXO spending, refund, settlement and reorg undo.
- [ ] Add verifier registry, epoch selection, quorum attestations, evidence commitments, disputes and objective slashing.
- [ ] Add off-chain Go network, OpenRTB/VAST/VMAP/OM SDK, SDKs and dashboards.
- [ ] Run adversarial consensus, integration, performance and testnet tests; external audit and legal review.
- [ ] Enable public mainnet only after all launch gates pass.

Core source now uses the independent base genesis and RinHash. Node startup is intentionally disabled until the remaining consensus migration is complete. Offline tools remain available. No full Core build/test claim. Transitional miner-only reward is not final tokenomics.
