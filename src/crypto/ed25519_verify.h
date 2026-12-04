// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_CRYPTO_ED25519_VERIFY_H
#define ADSCOIN_CRYPTO_ED25519_VERIFY_H
#include <array>
#include <cstdint>
#include <span>

// Pure Ed25519 (RFC 8032), with canonical encodings and nonidentity
// prime-order public key and R. Verification only; never use the
// variable-time arithmetic for signing or other secret operations.
[[nodiscard]] bool VerifyEd25519Strict(const std::array<uint8_t, 32>& key,
    std::span<const uint8_t> message, const std::array<uint8_t, 64>& signature);
#endif
