// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_WALLET_AD_DELIVERY_SIGNER_H
#define ADSCOIN_WALLET_AD_DELIVERY_SIGNER_H
#include <adscoin/ad_poad.h>
#include <crypto/ed25519_verify.h>
#include <support/allocators/secure.h>
#include <util/fs.h>
#include <memory>
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace wallet {
// The key file contains exactly one raw 32-byte RFC 8032 seed. Never accept
// secrets through RPC, command-line arguments, or an untrusted network peer.
inline bool SignDeliveryEvent(const fs::path& path, const adscoin::AdDeliveryKey& expected,
    const uint256& digest, adscoin::AdDeliverySignature& signature)
{
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
    struct File {
        int fd;
        ~File() { if (fd >= 0) close(fd); }
    } file{open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (file.fd < 0 || fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 || st.st_size != 32) return false;
    SecureVector seed(32);
    size_t offset{0};
    while (offset < seed.size()) {
        const auto n = read(file.fd, seed.data() + offset, seed.size() - offset);
        if (n <= 0) return false;
        offset += static_cast<size_t>(n);
    }
    unsigned char extra{};
    if (read(file.fd, &extra, 1) != 0) return false;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free};
    if (!key) return false;
    adscoin::AdDeliveryKey actual{};
    size_t size = actual.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), actual.data(), &size) != 1 ||
        size != actual.size() || actual != expected) return false;
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    adscoin::AdDeliverySignature candidate{};
    size = candidate.size();
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(ctx.get(), candidate.data(), &size, digest.begin(), digest.size()) != 1 ||
        size != candidate.size() || !VerifyEd25519Strict(expected,
            std::span<const uint8_t>{digest.begin(), digest.size()}, candidate)) return false;
    signature = candidate;
    return true;
#else
    (void)path; (void)expected; (void)digest; (void)signature;
    return false;
#endif
}
}
#endif
