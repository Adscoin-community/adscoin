# Candidate network identities

Genesis mined by the operator from Core revision 0a8985f8e152bc6cfbb425376d83738b06ce43a7 using RinHash efc208ee49fd1e503165f083550dd1c308334717. Timestamp 1796302787 (2026-12-03 12:59:47 UTC). Numeric compact-target comparison independently passed for all four submitted hashes. Full digest/Merkle recomputation is provided by LoadFixedGenesis; execution pending.

| Network | Bits | Nonce | Magic (wire order) | P2P | RPC | Tor | DNS |
|---|---|---|---|---|---|---|---|
| main | 1e0ffff0 | 1334870 | a7 d3 91 e5 | 28449 | 28448 | 28447 | seed.ads.rin.vc |
| test | 1f00ffff | 203864 | a8 d3 91 e5 | 28459 | 28458 | 28457 | none |
| dev | 2000ffff | 411 | a9 d3 91 e5 | 28469 | 28468 | 28467 | none |
| regtest | 207fffff | 1 | aa d3 91 e5 | 28479 | 28478 | 28477 | none |

Port/magic choices are provisional local assignments, not claims of registered ports or globally unique magic. Core active chain parameters have not yet switched. The seeder must use matching main/test wire magic and P2P ports. DNS seed is not a bootstrap peer itself; seed the crawler with independently operated reachable AdsCoin nodes before publishing DNS records. No Dash seeds or cached Dash peer database should be reused. Main/test seed databases must be separate.

Never launch until the chain hash, genesis, difficulty, subsidy, activation rules, trust anchors and wallet isolation are migrated together. Devnet's inherited named height-one genesis behavior needs explicit redesign.
