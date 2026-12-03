# Offline genesis generation

This tool does not select active chain parameters and does not use Dash's X11 GetHash(). It constructs a zero-value OP_RETURN coinbase and distinct network-tagged message for each candidate. Merkle roots use the inherited transaction hash rules. RinHash v1 is used only for the header. The compact target must be canonical, positive, nonzero and nonoverflowing. The digest is interpreted using the inherited little-endian uint256 convention.

Build from the repository root:

    cmake -S . -B build -DADSCOIN_ENABLE_RINHASH_ADAPTER=ON -DBUILD_TESTS=ON
    cmake --build build --target adscoin-genesis adscoin_genesis_test adscoin_rinhash_header_test
    ctest --test-dir build -R adscoin --output-on-failure

Example development-only candidate (timestamp and target are not frozen network parameters):

    ./build/src/adscoin-genesis regtest 1796299200 207fffff 0 127

Repeat with main, test and dev for candidate generation only. Mainnet target and timestamp require review; do not publish these example values as mainnet constants. Search ranges are inclusive, bounded and deterministic. Record the exact dependency revision, command, nonce, Merkle root, block hash and independent verification results before freezing constants. No runtime genesis mining. A valid candidate is not sufficient for launch: remove inherited checkpoints, seeds, assume-valid/UTXO, sporks and other trust anchors and coordinate the actual block hash switch.

Build/test execution is pending.
