# AdsCoin architecture

Development fork of Dash, with independent UTXO currency and off-chain advertising. This branch is not a launchable AdsCoin network. Existing Dash behavior remains until the coordinated chain migration is complete. Do not run inherited binaries on public networks for AdsCoin.

## Consensus target (provisional parameters)

- RinHash v1, pinned source revision, 80-byte canonical serialized header, 32-byte raw digest.
- Target comparison follows the inherited little-endian uint256 arithmetic convention; no byte reversal before storing the digest. Display is reversed. Verify target boundary vectors before activation.
- 60-second target spacing, 250 ADS initial total subsidy, 2,000,000-block halvings, geometric cap below 1 billion ADS with integer truncation. Genesis reward not spendable; zero premine.
- Initial subsidy allocation 60% PoW, 30% masternodes, 10% treasury; deterministic integer rounding and bootstrap handling must conserve subsidy. No inherited Dash reward curves or superblock overissuance.
- CPU-only deterministic validation, optional CPU/GPU mining through external miners. No GPU dependency for full nodes.
- Adapt difficulty adjustment to new spacing and low initial hashrate; test timestamp manipulation, retarget transitions and stalls.
- Retain LLMQ/InstantSend/ChainLocks concepts, but activate only with explicit safe quorum population and reviewed bootstrap rules.

## Network isolation

Generate independent genesis blocks for mainnet/testnet/devnet/regtest, unique magic bytes, P2P/RPC ports, address prefixes and HD paths. Replace inherited DNS/fixed seeds, checkpoints, minimum chain work, assume-valid, assumeutxo data, deployment heights, spork keys, governance and platform trust anchors. Audit data directories, binaries, chain identifiers and wallet replay/domain separation. No inherited network should be reachable by an AdsCoin production binary. Do not publish mainnet until tests prove isolation. Freeze genesis constants from a reproducible offline tool, not a runtime mining loop.

## Advertising protocol

Keep OpenRTB, VAST (2/3/4.x), VMAP, OM SDK/OMID, SIMID, ads.txt, app-ads.txt, sellers.json and SupplyChain parsing outside consensus. Support CPM/vCPM/CPC/CPV/CPCV/CPA/CPI and explicitly labeled rewarded placements. No personal data on-chain. DSP, SSP, exchange, delivery, verification, settlement and indexer nodes communicate via signed versioned messages; use regional real-time auctions, not global broadcast.

Native versioned special transaction families: campaign registration, escrow, settlement, refund, dispute, resolution, ad-node register/update/exit, slash. Escrow is a constrained UTXO with campaign/terms commitment, expiry height, owner and verifier epoch. Spend only via authorized state transitions; enforce conservation, bounded canonical serialization, replay protection, unique batch sequence, deterministic rounding and reorg undo. A payload alone cannot constrain an ordinary spend: script/UTXO validation must enforce escrow rules. No arbitrary VM.

Settlement batches commit to Merkle roots, campaign and epoch, amount, recipients and prior batch state. Quorum signatures bind the full domain (chain ID, protocol version, campaign, sequence, roots, amounts). Default illustrative division 85/5/5/5 for publisher/delivery/verifier/protocol. Fees and exchange-node compensation must be explicitly specified without double counting. Ad payments come from advertiser deposits, not inflation. Define challenge window, evidence availability, refund and timeout, and prevent duplicate claims across reorganizations. Minimum payout and UTXO limits apply.

Proof of Ad Delivery is application-level evidence, not chain PoW. Signatures attest observations, not proof that a human saw an ad. Use independent verifier selection, stake, invalid traffic detection, replay controls, measurement standards, disputes and slashing only for objectively provable violations. A 3-of-5 pilot is not a general BFT safety guarantee; define adversarial thresholds and non-equivocation before production.

## Releases

No ICO, no premine, no guaranteed exchange value. Obtain legal review and independent consensus/security audit before handling real funds. Public deployment requires independent hashpower and quorum operators. Preserve Dash and dependency license notices.
