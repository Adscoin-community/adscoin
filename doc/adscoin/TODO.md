# Development gates

- [x] Confirm Dash fork baseline and inspect header serialization.
- [x] Pin RinHash revision and implement opt-in CPU adapter and upstream-vector test source.
- [ ] Execute adapter build/tests on supported platforms; compare native and external-oracle builds, sanitizer runs and endian vectors.
- [x] Implement deterministic offline genesis generator and target boundary test source.
- [ ] Build/run genesis tool; verify and freeze unique genesis/network parameters; remove inherited trust anchors and seeds.
- [ ] Switch block hash and all mining/validation paths atomically with independent genesis. Audit all X11 call sites and external mining tools.
- [ ] Implement 60-second difficulty rules and 250 ADS / 2M-block subsidy schedule, treasury, masternode split and money-range checks.
- [ ] Rework activation heights, LLMQ bootstrap, ChainLocks and InstantSend thresholds, governance and collateral.
- [ ] Add isolated data directories, binary names, RPC/P2P defaults, wallet address and network replay protection.
- [ ] Add CPU/GPU mining integration through pinned RinHash API and getblocktemplate; CPU verify all submitted work.
- [ ] Implement canonical campaign and escrow state transitions, constrained UTXO spending, refund, settlement and reorg undo.
- [ ] Add verifier registry, epoch selection, quorum attestations, evidence commitments, disputes and objective slashing.
- [ ] Add off-chain Go network, OpenRTB/VAST/VMAP/OM SDK, SDKs and dashboards.
- [ ] Run adversarial consensus, integration, performance and testnet tests; external audit and legal review.
- [ ] Enable public mainnet only after all launch gates pass.

No existing Dash consensus changes are activated in the foundation commit.
