// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DELIVERY_SIGNER_H
#define ADSCOIN_AD_DELIVERY_SIGNER_H
#include <adscoin/ad_poad.h>
#include <crypto/ed25519_verify.h>
#include <support/allocators/secure.h>
#include <util/fs.h>
#include <memory>
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
#include <openssl/evp.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#endif

namespace adscoin {
// The key file contains exactly one raw 32-byte RFC 8032 seed. Never accept
// secrets through RPC, command-line arguments, or an untrusted network peer.
inline bool LoadOrSignDeliveryKey(const fs::path& path, const AdDeliveryKey* expected,
    const uint256& digest, AdDeliverySignature& signature, AdDeliveryKey* public_key)
{
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
    SecureVector seed(32);
#ifdef _WIN32
    // Open without following reparse points, deny concurrent writers, and
    // inspect the same handle that is used for the secret read.
    struct File {
        HANDLE handle;
        ~File() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } file{CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    if (file.handle == INVALID_HANDLE_VALUE || GetFileType(file.handle) != FILE_TYPE_DISK) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file.handle, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow != seed.size()) return false;
    PSID owner{nullptr};
    PACL acl{nullptr};
    PSECURITY_DESCRIPTOR descriptor{nullptr};
    const DWORD status = GetSecurityInfo(file.handle, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &acl, nullptr, &descriptor);
    struct Security {
        PSECURITY_DESCRIPTOR ptr;
        ~Security() { if (ptr) LocalFree(ptr); }
    } security{descriptor};
    if (status != ERROR_SUCCESS || !owner || !IsValidSid(owner) || !acl || !IsValidAcl(acl)) return false;
    HANDLE raw_token{nullptr};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw_token)) return false;
    struct Token {
        HANDLE handle;
        ~Token() { CloseHandle(handle); }
    } token{raw_token};
    DWORD needed{0};
    GetTokenInformation(token.handle, TokenUser, nullptr, 0, &needed);
    if (!needed || needed > 65536) return false;
    std::vector<unsigned char> user(needed);
    if (!GetTokenInformation(token.handle, TokenUser, user.data(), needed, &needed)) return false;
    const auto* identity = reinterpret_cast<const TOKEN_USER*>(user.data());
    if (!EqualSid(owner, identity->User.Sid)) return false;
    // Intentionally conservative: allow only ordinary allow ACEs for the
    // process owner and deny ACEs. Reject unfamiliar or broad grants.
    for (DWORD n = 0; n < acl->AceCount; ++n) {
        void* raw{nullptr};
        if (!GetAce(acl, n, &raw)) return false;
        const auto* header = static_cast<const ACE_HEADER*>(raw);
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
            header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return false;
        const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        PSID sid = const_cast<DWORD*>(&allow->SidStart);
        if (!IsValidSid(sid) || !EqualSid(sid, identity->User.Sid)) return false;
    }
    DWORD read_bytes{0};
    if (!ReadFile(file.handle, seed.data(), static_cast<DWORD>(seed.size()), &read_bytes, nullptr) ||
        read_bytes != seed.size()) return false;
    unsigned char extra{};
    if (!ReadFile(file.handle, &extra, 1, &read_bytes, nullptr) || read_bytes != 0) return false;
#else
    struct File {
        int fd;
        ~File() { if (fd >= 0) close(fd); }
    } file{open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (file.fd < 0 || fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 || st.st_size != 32) return false;
    size_t offset{0};
    while (offset < seed.size()) {
        const auto n = read(file.fd, seed.data() + offset, seed.size() - offset);
        if (n <= 0) return false;
        offset += static_cast<size_t>(n);
    }
    unsigned char extra{};
    if (read(file.fd, &extra, 1) != 0) return false;
#endif
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free};
    if (!key) return false;
    adscoin::AdDeliveryKey actual{};
    size_t size = actual.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), actual.data(), &size) != 1 ||
        size != actual.size() || (expected && actual != *expected)) return false;
    if (public_key) { *public_key = actual; return true; }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    adscoin::AdDeliverySignature candidate{};
    size = candidate.size();
    if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1 ||
        EVP_DigestSign(ctx.get(), candidate.data(), &size, digest.begin(), digest.size()) != 1 ||
        size != candidate.size() || !VerifyEd25519Strict(actual,
            std::span<const uint8_t>{digest.begin(), digest.size()}, candidate)) return false;
    signature = candidate;
    return true;
#else
    (void)path; (void)expected; (void)digest; (void)signature; (void)public_key;
    return false;
#endif
}

inline bool SignDeliveryEvent(const fs::path& path, const AdDeliveryKey& expected,
    const uint256& digest, AdDeliverySignature& signature)
{
    return LoadOrSignDeliveryKey(path, &expected, digest, signature, nullptr);
}

inline std::optional<AdDeliveryKey> ReadDeliveryPublicKey(const fs::path& path)
{
    AdDeliveryKey key{};
    AdDeliverySignature unused{};
    if (!LoadOrSignDeliveryKey(path, nullptr, uint256{}, unused, &key)) return std::nullopt;
    return key;
}
}
#endif
