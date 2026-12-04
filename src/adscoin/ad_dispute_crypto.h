// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DISPUTE_CRYPTO_H
#define ADSCOIN_AD_DISPUTE_CRYPTO_H
#include <adscoin/ad_dispute.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/sha256.h>
#include <random.h>
#include <support/allocators/secure.h>
#include <streams.h>
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
#include <openssl/evp.h>
#include <openssl/kdf.h>
#endif

namespace adscoin {
// One independent ephemeral X25519 key per recipient; the derived AEAD
// key is used exactly once. Ciphertext is bound to the confirmed assignment.
struct AdPrivateEvidence {
    uint8_t version{1};
    uint256 award, assignment, anchor, evidence, recipient;
    std::array<uint8_t, 32> ephemeral{}, recipient_key{};
    std::vector<uint8_t> cipher;
    static constexpr size_t MAX_PLAIN = 1024 * 1024 - 512;
    static constexpr size_t MAX_WIRE = 1024 * 1024;
    SERIALIZE_METHODS(AdPrivateEvidence, obj) {
        READWRITE(obj.version, obj.award, obj.assignment, obj.anchor, obj.evidence,
            obj.recipient, obj.ephemeral, obj.recipient_key,
            LIMITED_VECTOR(obj.cipher, MAX_PLAIN + 16));
    }
    [[nodiscard]] bool ValidShape() const {
        return version == 1 && !award.IsNull() && !assignment.IsNull() &&
            !anchor.IsNull() && !evidence.IsNull() && !recipient.IsNull() &&
            cipher.size() > 16 && cipher.size() <= MAX_PLAIN + 16;
    }
    [[nodiscard]] uint256 Context(const uint256& genesis) const {
        HashWriter h;
        h << std::string_view{"AdsCoin/Dispute/PrivateEvidence/v1"} << genesis
          << version << award << assignment << anchor << evidence << recipient
          << ephemeral << recipient_key;
        return h.GetHash();
    }
};
inline uint256 PrivateEvidenceDigest(Span<const uint8_t> bytes)
{
    uint256 result;
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(result.begin());
    return result;
}
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
inline bool DerivePrivateEvidenceKey(Span<const uint8_t> secret,
    const std::array<uint8_t, 32>& remote, const uint256& context, SecureVector& key)
{
    if (secret.size() != 32) return false;
    using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    PKey local{EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret.data(), secret.size()), EVP_PKEY_free};
    PKey peer{EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, remote.data(), remote.size()), EVP_PKEY_free};
    if (!local || !peer) return false;
    using Ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    Ctx derive{EVP_PKEY_CTX_new(local.get(), nullptr), EVP_PKEY_CTX_free};
    SecureVector shared(32);
    size_t size = shared.size();
    if (!derive || EVP_PKEY_derive_init(derive.get()) != 1 ||
        EVP_PKEY_derive_set_peer(derive.get(), peer.get()) != 1 ||
        EVP_PKEY_derive(derive.get(), shared.data(), &size) != 1 || size != 32 ||
        std::all_of(shared.begin(), shared.end(), [](uint8_t b) { return b == 0; })) return false;
    Ctx hkdf{EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free};
    constexpr unsigned char info[] = "AdsCoin/Dispute/AEAD/v1";
    key.resize(32);
    size = key.size();
    return hkdf && EVP_PKEY_derive_init(hkdf.get()) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(hkdf.get(), EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_salt(hkdf.get(), context.begin(), context.size()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_key(hkdf.get(), shared.data(), shared.size()) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(hkdf.get(), info, sizeof(info) - 1) == 1 &&
        EVP_PKEY_derive(hkdf.get(), key.data(), &size) == 1 && size == 32;
}
#endif
inline bool EncryptPrivateEvidence(const uint256& genesis, const AdDisputeEncryptionKey& recipient,
    const uint256& evidence, Span<const uint8_t> plain, AdPrivateEvidence& result)
{
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
    if (genesis.IsNull() || !recipient.ValidShape() || plain.empty() ||
        plain.size() > AdPrivateEvidence::MAX_PLAIN || PrivateEvidenceDigest(plain) != evidence) return false;
    AdPrivateEvidence out;
    out.award = recipient.award;
    out.anchor = recipient.slot.anchor;
    out.assignment = recipient.slot.assignment;
    out.recipient = recipient.slot.node_id;
    out.recipient_key = recipient.encryption_key;
    out.evidence = evidence;
    SecureVector secret(32), key;
    GetStrongRandBytes(secret);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ephemeral{
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret.data(), secret.size()), EVP_PKEY_free};
    size_t size = out.ephemeral.size();
    if (!ephemeral || EVP_PKEY_get_raw_public_key(ephemeral.get(), out.ephemeral.data(), &size) != 1 ||
        size != out.ephemeral.size()) return false;
    const auto context = out.Context(genesis);
    if (!DerivePrivateEvidenceKey(secret, out.recipient_key, context, key)) return false;
    AEADChaCha20Poly1305 aead{AsBytes(Span{key})};
    out.cipher.resize(plain.size() + 16);
    aead.Encrypt(AsBytes(plain), AsBytes(Span{context.begin(), context.size()}), {0, 0},
        AsWritableBytes(Span{out.cipher}));
    result = std::move(out);
    return true;
#else
    return false;
#endif
}
inline bool DecryptPrivateEvidence(const uint256& genesis, const AdPrivateEvidence& packet,
    Span<const uint8_t> secret, SecureVector& plain)
{
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
    if (!packet.ValidShape() || genesis.IsNull() || secret.size() != 32) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> local{
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret.data(), secret.size()), EVP_PKEY_free};
    std::array<uint8_t, 32> pub{};
    size_t size = pub.size();
    if (!local || EVP_PKEY_get_raw_public_key(local.get(), pub.data(), &size) != 1 ||
        size != pub.size() || pub != packet.recipient_key) return false;
    const auto context = packet.Context(genesis);
    SecureVector key, candidate(packet.cipher.size() - 16);
    if (!DerivePrivateEvidenceKey(secret, packet.ephemeral, context, key)) return false;
    AEADChaCha20Poly1305 aead{AsBytes(Span{key})};
    if (!aead.Decrypt(AsBytes(Span{packet.cipher}), AsBytes(Span{context.begin(), context.size()}),
            {0, 0}, AsWritableBytes(Span{candidate})) ||
        PrivateEvidenceDigest(candidate) != packet.evidence) return false;
    plain = std::move(candidate);
    return true;
#else
    return false;
#endif
}
}
#endif
