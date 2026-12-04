# AdsCoin treasury consensus — staged implementation

## Current gate

Treasury issuance is zero until the complete funding and spending rules are implemented and tested. The reserved script is not a wallet address and its script interpreter success alone must never authorize spending. All exact reserved-script outputs and spends are rejected during this stage. Do not fund it. No historical allocation is accrued or minted later.

## Target design

- Treasury allocation: floor(total scheduled subsidy / 10), once per post-genesis block after explicit consensus activation. No fee share and no extra budget inflation.
- Exact reserved script, version 1; recognize it by byte equality. After activation only coinbase and authorized treasury change outputs may use it. Require exactly one allocation output of the scheduled amount when nonzero.
- Native treasury spend transaction type 32, reserved and explicitly rejected pending activation. No ordinary transaction may consume reserved outputs.
- Authorization must commit to network genesis, protocol version, proposal ID, authorization epoch, expiry height, every input outpoint and sequence, every output script and value, fees and locktime. The authorization field itself is excluded from its canonical digest.
- Governance approval is distinct from threshold signature authentication. Use deterministic eligible Masternode snapshots and on-chain proposal approvals, then a dedicated governance quorum certificate; ChainLocks and InstantSend keys do not authorize treasury spends.
- Require positive matured treasury inputs, no mixed ordinary inputs, bounded fees, exact output conservation, unique proposal execution, and at most one treasury change output. No issuance through withdrawal. Canonical order and serialization must be specified before activation.
- A quorum must have a non-null mined commitment on the candidate parent chain, satisfy the dedicated type and authorization epoch, and be inside its permitted signing interval. Validation must not consult wall time, mutable spork messages or a different active tip.
- Proposal execution and authorization state must connect/disconnect atomically with UTXO updates. Reorgs must restore consumed proposal IDs. Mempool admission uses the same rules against the next-block state.
- Fail closed on unavailable governance history. Keep PoW mining independent of governance quorum availability; treasury remains locked during quorum outages.

## Reserved authorization format v1

Payload: version u8, proposal ID 32 bytes, epoch height u32, expiry height u32, quorum hash 32 bytes, explicit fee i64, signature 96 bytes. Total 177 bytes with standard little-endian integral serialization. Signature bytes are decoded and verified by offline helpers against an explicitly supplied trusted key; no consensus authorization path is active.

AuthorizationHash uses SHA256d of the CompactSize-prefixed domain string AdsCoin/Treasury/Authorization/v1, genesis hash, all payload fields except signature, transaction version i16, type u16, CompactSize input count, ordered outpoints and sequences, serialized output vector and locktime u32. Empty scriptSig and unique non-null inputs are mandatory; explicit fee must match the UTXO-derived fee. Neither the raw extra payload nor txid is signed, avoiding a circular signature dependency.

Reserved dedicated quorum type 25 (25 members, 22 valid participants for DKG commitment, 19 threshold shares); this profile is not registered or activated yet. It is separate from ChainLocks and InstantSend. The minimum population and governance approval rules are provisional until adversarial tests.

## Draft proposal and vote model

The proposal commits to its nonce, description hash, snapshot height, voting end height, execution expiry, fee ceiling and ordered payout vector. Its ID is domain-separated by the network genesis. Payouts are limited to 128 positive, spendable, non-treasury outputs. Execution must match that exact vector followed by at most one positive treasury change output. Fees cannot exceed the approved ceiling.

A vote commits to proposal ID, voter ProTx hash, snapshot block hash and a binary choice. Its signature is excluded from the signing digest. The provisional approval threshold is ceil(2N/3) of the entire eligible snapshot (minimum 25), not merely those voting. Eligibility, uniqueness and signature validation must precede counting. Vote replacement and registration cutoffs still require consensus implementation; no on-chain proposal or vote is accepted yet.

A standalone treasury test target covers payload serialization, digest mutation, network separation, metadata boundaries, payout matching, duplicate inputs and approval thresholds. It has not been executed.

## Reserved transaction and verification helpers

Types 32 (spend), 33 (proposal) and 34 (vote) are explicitly consensus-disabled. Offline parsing checks the type and special transaction version, caps proposal payloads at 32 KiB, requires exactly 194 bytes for votes and 177 bytes for authorization, rejects trailing/truncated payloads, and checks proposal/vote shapes. The underlying vector deserializer and allocation limits still need adversarial coverage.

Basic BLS verification requires a valid caller-supplied public key and a valid signature whose canonical re-encoding equals the supplied bytes. Vote keys must eventually come from the eligible snapshot; authorization keys must come from the dedicated quorum's mined commitment on the candidate parent branch. The helpers themselves establish neither trust nor approval. Tests exercise valid signatures and mutations of network, vote choice, spend height and payout.

## Offline governance state transitions

TreasuryState stores proposal records by network-specific proposal ID. Registration requires an electorate from the declared historical snapshot, at least 25 eligible IDs and valid operator keys, and occurs strictly after the snapshot and before voting ends. Votes are immutable: one signed binary vote per eligible ProTx ID, bound to the snapshot hash, through the inclusive voting deadline. Approval is available only after the deadline and through proposal expiry. The resolver must supply the exact electorate and keys from the candidate parent branch; matching height/hash/count alone is not a trust proof.

RecordVerifiedExecution is a post-validation state transition, NOT an authorization function. Its caller must first verify all UTXO ownership, maturity, fee/conservation, and dedicated mined quorum authorization. It then checks the approved proposal's exact payout vector and marks it executed once. Each transition produces an undo record; reverse-order application restores votes, execution state and registration. Proposal records support serialization. This reference implementation keeps full prior records in memory; compact delta undo, bounded retention, block-tip binding, durable atomic batches and recovery/reindex validation are required before integration. No consensus gate has changed.

## Candidate-branch electorate and EvoDB adapter

The resolver obtains the historical ancestor of the supplied candidate parent, loads its deterministic masternode list, checks list identity, and includes confirmed, non-banned registrations with valid operator keys. Duplicate operator keys or registration IDs fail closed. Each eligible registration has one vote, irrespective of its Evo weight. This rule is provisional. Historical-state errors must remain local-state errors, not invalid-block judgments.

TreasuryDb reserves versioned proposal, undo and tip keys in EvoDB. Initialization requires a separately validated activation parent. Connect checks the stored parent tip and records one prior value per changed proposal before staging the new records, undo and tip in the existing EvoDB block transaction. Disconnect checks the expected tip and parent, restores the prior values or erases newly registered records, and stages the restored tip. The caller must hold the normal block validation synchronization and roll back the entire transaction on failure. This adapter is not called by ConnectBlock or DisconnectBlock yet; restart, snapshot promotion, reindex, atomicity and corruption tests remain required. It does not authorize a spend or enable issuance.

## Candidate-parent spend verification

The offline spend adapter combines approved proposal matching, candidate UTXO facts, dedicated mined quorum resolution and Basic BLS signature verification. Input amounts are read from the supplied coins view. Missing, spent, non-treasury, same-height or immature coinbase inputs fail; duplicate inputs and monetary overflow fail; outputs must conserve value minus the exact authorized fee. Ordinary input mixing is prohibited.

The provisional quorum rule selects the latest non-null mined Treasury type 25 commitment as of the authorization epoch, not any quorum nominated by the signer. Both the base and mining carrier must be ancestors of the epoch on the candidate parent branch. The carrier must lie in the profile's 25..45-block mining window, with a Basic non-indexed commitment and at least 22 signers and valid members. Authorization lifetime is at most 60 blocks and base age at the epoch at most 120 blocks. These parameters require review and boundary tests. Missing/unreadable indexed data must be treated as local-state failure; snapshot completeness and index semantics remain integration gates.

The helpers do not write UTXOs or proposal state, bypass scripts, register/activate the Treasury quorum or admit transaction types. Value-check test source covers maturity, ownership, missing inputs, fee and value mutations and duplicate inputs. The complete branch resolver needs real mined-commitment/reorg tests.

## Candidate block overlay and integration adapter

TreasuryOverlay reads proposal records from the parent state on demand and holds only modified records locally. Repeated changes to one proposal collapse into one final record; failed transitions leave prior local state unchanged. Execution requires a supplied external validator to succeed before marking the proposal executed. TreasuryBlockContext composes the real payload, electorate and spend helpers, checks the database's parent tip and processes treasury transactions in block order. Any failed treasury transition poisons that context. Stage may be called once after all normal consensus checks succeed and stages the final changes and undo through the existing EvoDB transaction. It does not itself commit the transaction.

The adapter is not yet wired into Chainstate. Integration must run before UpdateCoins for each transaction and stage only after all block checks; TestBlockValidity must discard its candidate state. DisconnectBlock must restore the matching treasury tip. ReplayBlocks, reindex, VerifyDB, snapshot promotion and mempool admission require explicit coverage. Tip mismatches and DB corruption are local errors, not invalid-block evidence; the adapter's boolean result is not yet a complete validation error classification. Normal script checks, treasury output funding restrictions and closed activation remain in force.

## Closed-gate chainstate enforcement

ConnectBlock explicitly rejects reserved treasury transaction types and exact treasury outputs, independently of contextual checks and cached CheckBlock results. RollforwardBlock refuses these records during interrupted-flush replay. DisconnectBlock refuses unexpected treasury records rather than claiming that the still-disabled treasury undo path has restored them. The transaction input gate continues to reject treasury spends. TreasuryBlockContext now throws EvoDbInconsistencyError for a mismatched database tip or failed staging rather than conflating those failures with an invalid authorization. Before activation, callers must classify those exceptions as local-state errors and roll back the candidate transaction.

This is closed-gate integration only, not active treasury state processing. The block adapter remains uncalled by Chainstate. No treasury database is initialized, no treasury quorum is activated, and no rewards are deposited. DisconnectBlock's failed view is discarded by its caller. Tests for the common closed-gate predicate are registered but not executed.

## Reserved activation policy

Consensus::Params::adscoinTreasuryHeight defaults to INT_MAX (unscheduled) for every network. TreasuryScheduledAt rejects zero, negative and unscheduled heights. Mainnet and Testnet register the dedicated quorum profile but its creation remains disabled by the existing quorum-type selector. ConnectBlock returns a local error if the reserved activation height is reached before integration is complete; it must not silently continue with legacy issuance. No network enables this height yet. The closed funding/spending restrictions remain unconditional. Corrected the misplaced input gate in GetP2SHSigOpCount by moving it to CheckTxInputs and bounding input accumulation before addition.

## Governance-only chainstate integration

The reserved activation height now gates proposal/vote admission separately from funding/spending. Contextual validation and block special-transaction dispatch recognize the two governance types only after the configured height. The special-transaction prepass checks payloads; Chainstate validates the actual proposal/vote transitions in transaction order immediately before UpdateCoins. Ordinary UTXO, fee and script rules still apply. ConnectBlock initializes the treasury tip at activation, stages changes only after block validation and skips staging for fJustCheck. DisconnectBlock restores undo and erases the treasury tip when disconnecting the activation block. Mempool remains closed. Active-governance interrupted-flush rollforward explicitly refuses to proceed until recovery is implemented. Snapshot promotion and VerifyDB remain integration gates.

All network activation heights remain unscheduled, the startup restriction remains, and treasury outputs and spend type 32 remain forbidden. This is actual chainstate wiring for the future governance phase, not a claim of a runnable treasury network.

## Required tests before funding

Ordinary spends, alternate script encodings, malformed payloads, wrong network/domain/quorum, expired certificates, repeated proposal IDs, duplicate inputs, altered recipients/fees/change, overflows, coinbase maturity, missing/double/wrong allocation, absent quorum, branch reorg and restart/reindex. Verify miner and validator agree at activation and every halving boundary. Audit every UTXO insertion and spend path including snapshots, special transactions and external consensus library limitations.

The current implementation reserves the exact marker and rejects its use; it does not implement governance certificates or enable actual treasury UTXOs.
