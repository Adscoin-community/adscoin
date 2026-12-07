// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#ifndef ADSCOIN_AD_DELIVERY_SIGNER_H
#define ADSCOIN_AD_DELIVERY_SIGNER_H
#include <adscoin/ad_poad.h>
#include <crypto/ed25519_verify.h>
#include <support/allocators/secure.h>
#include <util/fs.h>
#include <common/args.h>
#include <util/strencodings.h>
#include <memory>
#ifdef ADSCOIN_MACOS_KEYCHAIN
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif
#ifdef ADSCOIN_SECRET_SERVICE
#include <libsecret/secret.h>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#endif
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <wincrypt.h>
#include <openssl/rand.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/keyctl.h>
#include <sys/syscall.h>
#include <cerrno>
#endif
#endif
#endif

namespace adscoin {
// Read a bounded secret from the same handle whose ownership and access
// permissions were checked. Neither secrets nor passphrases enter argv or RPC.
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
inline bool ReadOwnerOnlyDeliverySecret(const fs::path& path, size_t maximum, SecureVector& seed)
{
    SecureVector candidate;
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
        info.nFileSizeHigh != 0 || info.nFileSizeLow == 0 || info.nFileSizeLow > maximum ||
        info.nNumberOfLinks != 1) return false;
    candidate.resize(info.nFileSizeLow);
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
    if (!ReadFile(file.handle, candidate.data(), static_cast<DWORD>(candidate.size()), &read_bytes, nullptr) ||
        read_bytes != candidate.size()) return false;
    unsigned char extra{};
    if (!ReadFile(file.handle, &extra, 1, &read_bytes, nullptr) || read_bytes != 0) return false;
#else
    struct File {
        int fd;
        ~File() { if (fd >= 0) close(fd); }
    } file{open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (file.fd < 0 || fstat(file.fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 0077) != 0 || st.st_nlink != 1 ||
        st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > maximum) return false;
    candidate.resize(static_cast<size_t>(st.st_size));
    size_t offset{0};
    while (offset < candidate.size()) {
        const auto n = read(file.fd, candidate.data() + offset, candidate.size() - offset);
        if (n <= 0) return false;
        offset += static_cast<size_t>(n);
    }
    unsigned char extra{};
    if (read(file.fd, &extra, 1) != 0) return false;
#endif
    seed = std::move(candidate);
    return true;
}
#endif

// Offline provisioning: never replace an existing path and never create a
// plaintext seed file. The caller supplies an already protected passphrase.
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
inline bool WriteNewDeliveryKeyFile(const fs::path& path, Span<const uint8_t> bytes)
{
    if (bytes.empty() || bytes.size() > 16384) return false;
#ifdef _WIN32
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
    auto* identity = reinterpret_cast<TOKEN_USER*>(user.data());
    EXPLICIT_ACCESSW access{};
    access.grfAccessPermissions = GENERIC_ALL;
    access.grfAccessMode = SET_ACCESS;
    access.grfInheritance = NO_INHERITANCE;
    access.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    access.Trustee.TrusteeType = TRUSTEE_IS_USER;
    access.Trustee.ptstrName = reinterpret_cast<LPWSTR>(identity->User.Sid);
    PACL acl{nullptr};
    if (SetEntriesInAclW(1, &access, nullptr, &acl) != ERROR_SUCCESS || !acl) return false;
    struct Acl {
        PACL ptr;
        ~Acl() { LocalFree(ptr); }
    } owned_acl{acl};
    SECURITY_DESCRIPTOR descriptor{};
    if (!InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&descriptor, identity->User.Sid, FALSE) ||
        !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) return false;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), &descriptor, FALSE};
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written{0};
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
        written == bytes.size() && FlushFileBuffers(file);
    const bool closed = CloseHandle(file);
    return ok && closed;
#else
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = true;
    size_t offset{0};
    while (offset < bytes.size()) {
        const auto n = write(fd, bytes.data() + offset, bytes.size() - offset);
        if (n <= 0) { ok = false; break; }
        offset += static_cast<size_t>(n);
    }
    if (ok && fsync(fd) != 0) ok = false;
    const bool closed = close(fd) == 0;
    return ok && closed;
#endif
}

inline std::optional<AdDeliveryKey> ProvisionEncryptedDeliveryKey(
    const std::optional<fs::path>& raw_source, const fs::path& output, const fs::path& password_path)
{
    SecureVector password;
    if (!ReadOwnerOnlyDeliverySecret(password_path, 1024, password) || password.size() < 16)
        return std::nullopt;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{nullptr, EVP_PKEY_free};
    if (raw_source) {
        SecureVector seed;
        if (!ReadOwnerOnlyDeliverySecret(*raw_source, 32, seed) || seed.size() != 32) return std::nullopt;
        key.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
    } else {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx{
            EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free};
        if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1) return std::nullopt;
        EVP_PKEY* generated{nullptr};
        if (EVP_PKEY_keygen(ctx.get(), &generated) != 1) return std::nullopt;
        key.reset(generated);
    }
    if (!key) return std::nullopt;
    AdDeliveryKey pub{};
    size_t size = pub.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &size) != 1 || size != pub.size())
        return std::nullopt;
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> plain{
        EVP_PKEY2PKCS8(key.get()), PKCS8_PRIV_KEY_INFO_free};
    if (!plain) return std::nullopt;
    // PBES2/PBKDF2 with a fresh provider-generated salt and IV.
    std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)> encrypted{
        PKCS8_encrypt(-1, EVP_aes_256_cbc(), reinterpret_cast<const char*>(password.data()),
            static_cast<int>(password.size()), nullptr, 16, 600000, plain.get()), X509_SIG_free};
    if (!encrypted) return std::nullopt;
    const int length = i2d_X509_SIG(encrypted.get(), nullptr);
    if (length <= 0 || length > 16384) return std::nullopt;
    SecureVector encoded(static_cast<size_t>(length));
    auto* cursor = encoded.data();
    if (i2d_X509_SIG(encrypted.get(), &cursor) != length) return std::nullopt;
    // Verify the generated container round-trips before creating any file.
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> decoded{
        PKCS8_decrypt(encrypted.get(), reinterpret_cast<const char*>(password.data()),
            static_cast<int>(password.size())), PKCS8_PRIV_KEY_INFO_free};
    if (!decoded) return std::nullopt;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> restored{
        EVP_PKCS82PKEY(decoded.get()), EVP_PKEY_free};
    AdDeliveryKey check{};
    size = check.size();
    if (!restored || EVP_PKEY_base_id(restored.get()) != EVP_PKEY_ED25519 ||
        EVP_PKEY_get_raw_public_key(restored.get(), check.data(), &size) != 1 ||
        size != check.size() || check != pub ||
        !WriteNewDeliveryKeyFile(output, encoded)) return std::nullopt;
    return pub;
}
#endif

#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
using DeliveryPrivateKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

// A backend owns the private key handle. Consumers never require seed export.
class DeliveryKeyBackend {
public:
    virtual ~DeliveryKeyBackend() = default;
    virtual bool PublicKey(AdDeliveryKey& result) = 0;
    virtual bool Sign(const uint256& digest, AdDeliverySignature& result) = 0;
};

class EvpDeliveryKeyBackend final : public DeliveryKeyBackend {
    DeliveryPrivateKey m_key;
public:
    explicit EvpDeliveryKeyBackend(DeliveryPrivateKey key) : m_key(std::move(key)) {}
    bool PublicKey(AdDeliveryKey& result) override
    {
        if (!m_key || EVP_PKEY_base_id(m_key.get()) != EVP_PKEY_ED25519) return false;
        AdDeliveryKey candidate{};
        size_t size = candidate.size();
        if (EVP_PKEY_get_raw_public_key(m_key.get(), candidate.data(), &size) != 1 ||
            size != candidate.size()) return false;
        result = candidate;
        return true;
    }
    bool Sign(const uint256& digest, AdDeliverySignature& result) override
    {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
        AdDeliverySignature candidate{};
        size_t size = candidate.size();
        if (!m_key || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, m_key.get()) != 1 ||
            EVP_DigestSign(ctx.get(), candidate.data(), &size, digest.begin(), digest.size()) != 1 ||
            size != candidate.size()) return false;
        result = candidate;
        return true;
    }
};

#ifdef _WIN32
// DPAPI protects the seed at rest under the Windows user identity.
// The format is explicitly tagged and has a dedicated entropy domain.
inline constexpr unsigned char DELIVERY_DPAPI_MAGIC[] = {'A','D','D','P','A','P','I',1};
inline bool TransformDeliveryDpapi(SecureVector& input, SecureVector& output, bool protect)
{
    if (input.empty() || input.size() > 16384) return false;
    unsigned char domain[] = "AdsCoin/Delivery/DPAPI/v1";
    DATA_BLOB entropy{static_cast<DWORD>(sizeof(domain)-1), domain};
    DATA_BLOB in{static_cast<DWORD>(input.size()), input.data()}, out{};
    const BOOL ok = protect
        ? CryptProtectData(&in, L"AdsCoin delivery key", &entropy, nullptr, nullptr,
                           CRYPTPROTECT_UI_FORBIDDEN, &out)
        : CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr,
                             CRYPTPROTECT_UI_FORBIDDEN, &out);
    struct BlobGuard {
        DATA_BLOB& value;
        ~BlobGuard() {
            if (value.pbData) {
                SecureZeroMemory(value.pbData, value.cbData);
                LocalFree(value.pbData);
            }
        }
    } guard{out};
    if (!ok || !out.pbData || !out.cbData || out.cbData > 16384 ||
        (!protect && out.cbData != 32)) return false;
    output.assign(out.pbData, out.pbData + out.cbData);
    return true;
}

inline std::optional<AdDeliveryKey> ProvisionDpapiDeliveryKey(
    const std::optional<fs::path>& raw_source, const fs::path& output)
{
    SecureVector seed(32);
    if (raw_source) {
        if (!ReadOwnerOnlyDeliverySecret(*raw_source, 32, seed) || seed.size() != 32)
            return std::nullopt;
    } else if (RAND_priv_bytes(seed.data(), static_cast<int>(seed.size())) != 1) {
        return std::nullopt;
    }
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    EvpDeliveryKeyBackend backend{std::move(key)};
    AdDeliveryKey pub{};
    SecureVector protected_seed, roundtrip;
    if (!backend.PublicKey(pub) || !TransformDeliveryDpapi(seed, protected_seed, true) ||
        !TransformDeliveryDpapi(protected_seed, roundtrip, false) || roundtrip != seed ||
        protected_seed.size() > 16384 - sizeof(DELIVERY_DPAPI_MAGIC)) return std::nullopt;
    SecureVector encoded(std::begin(DELIVERY_DPAPI_MAGIC), std::end(DELIVERY_DPAPI_MAGIC));
    encoded.insert(encoded.end(), protected_seed.begin(), protected_seed.end());
    if (!WriteNewDeliveryKeyFile(output, encoded)) return std::nullopt;
    return pub;
}
#endif

#if defined(__linux__) && defined(SYS_keyctl) && defined(SYS_add_key)
// Keyring names are derived from public keys, not arbitrary user input.
// Use the UID keyring explicitly; no request_key upcalls or shell commands.
inline std::string DeliveryKeyringName(const AdDeliveryKey& pub)
{
    return "adscoin:delivery:v1:" + HexStr(pub);
}
inline long FindDeliveryKeyringSecret(const std::string& name)
{
    return syscall(SYS_keyctl, static_cast<unsigned long>(KEYCTL_SEARCH),
        static_cast<long>(KEY_SPEC_USER_KEYRING), "user", name.c_str(), 0UL);
}
inline bool ReadDeliveryKeyringSecret(long serial, SecureVector& seed)
{
    if (serial <= 0) return false;
    // Verify owner and reject any group or other permissions.
    char description[512]{};
    const long size = syscall(SYS_keyctl, static_cast<unsigned long>(KEYCTL_DESCRIBE),
        serial, description, sizeof(description), 0UL);
    if (size <= 0 || size > static_cast<long>(sizeof(description)) ||
        description[size - 1] != '\0') return false;
    const std::string metadata(description);
    const auto a = metadata.find(';');
    const auto b = a == std::string::npos ? a : metadata.find(';', a + 1);
    const auto c = b == std::string::npos ? b : metadata.find(';', b + 1);
    const auto d = c == std::string::npos ? c : metadata.find(';', c + 1);
    if (a != 4 || metadata.substr(0, a) != "user" || b == std::string::npos ||
        c == std::string::npos || d == std::string::npos ||
        metadata.substr(a + 1, b - a - 1) != std::to_string(geteuid())) return false;
    const auto permissions = metadata.substr(c + 1, d - c - 1);
    if (permissions.size() != 8 || !IsHex(permissions) ||
        permissions.substr(4) != "0000") return false;
    SecureVector candidate(32);
    const long read = syscall(SYS_keyctl, static_cast<unsigned long>(KEYCTL_READ),
        serial, candidate.data(), candidate.size(), 0UL);
    if (read != static_cast<long>(candidate.size())) return false;
    seed = std::move(candidate);
    return true;
}
inline std::unique_ptr<DeliveryKeyBackend> OpenLinuxKeyringDeliveryKey(const std::string& public_hex)
{
    if (public_hex.size() != 64 || !IsHex(public_hex)) return nullptr;
    const auto bytes = ParseHex(public_hex);
    AdDeliveryKey expected{};
    if (bytes.size() != expected.size()) return nullptr;
    std::copy(bytes.begin(), bytes.end(), expected.begin());
    SecureVector seed;
    if (!ReadDeliveryKeyringSecret(FindDeliveryKeyringSecret(DeliveryKeyringName(expected)), seed))
        return nullptr;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    auto backend = std::make_unique<EvpDeliveryKeyBackend>(std::move(key));
    AdDeliveryKey actual{};
    if (!backend->PublicKey(actual) || actual != expected) return nullptr;
    return backend;
}
inline std::optional<AdDeliveryKey> ImportLinuxKeyringDeliveryKey(const fs::path& source)
{
    SecureVector seed;
    if (!ReadOwnerOnlyDeliverySecret(source, 32, seed) || seed.size() != 32) return std::nullopt;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    EvpDeliveryKeyBackend backend{std::move(key)};
    AdDeliveryKey pub{};
    if (!backend.PublicKey(pub)) return std::nullopt;
    const auto name = DeliveryKeyringName(pub);
    long serial = FindDeliveryKeyringSecret(name);
    if (serial > 0) {
        SecureVector previous;
        if (!ReadDeliveryKeyringSecret(serial, previous) || previous != seed) return std::nullopt;
        return pub;
    }
    if (errno != ENOKEY) return std::nullopt;
    serial = syscall(SYS_add_key, "user", name.c_str(), seed.data(), seed.size(),
        static_cast<long>(KEY_SPEC_USER_KEYRING));
    if (serial <= 0) return std::nullopt;
    // Possessor/user only; no group or other access.
    if (syscall(SYS_keyctl, static_cast<unsigned long>(KEYCTL_SETPERM),
        serial, 0x3f3f0000UL, 0UL, 0UL) != 0) {
        (void)syscall(SYS_keyctl, static_cast<unsigned long>(KEYCTL_REVOKE), serial, 0UL, 0UL, 0UL);
        return std::nullopt;
    }
    SecureVector roundtrip;
    if (!ReadDeliveryKeyringSecret(serial, roundtrip) || roundtrip != seed) return std::nullopt;
    return pub;
}
#endif

#ifdef ADSCOIN_SECRET_SERVICE
inline const SecretSchema& DeliverySecretSchema()
{
    static const SecretSchema schema = [] {
        SecretSchema value{};
        value.name = "org.adscoin.DeliveryKey.v1";
        value.flags = SECRET_SCHEMA_NONE;
        value.attributes[0].name = "public_key";
        value.attributes[0].type = SECRET_SCHEMA_ATTRIBUTE_STRING;
        return value;
    }();
    return schema;
}

// Bound synchronous calls even when the desktop service is locked or absent.
// Cancellation is independent of the scheduler and does not require a GUI.
class DeliverySecretDeadline {
    GCancellable* m_cancel{g_cancellable_new()};
    std::mutex m_mutex;
    std::condition_variable m_cv;
    bool m_done{false};
    std::thread m_thread;
public:
    DeliverySecretDeadline() : m_thread([this] {
        std::unique_lock lock(m_mutex);
        if (!m_cv.wait_for(lock, std::chrono::seconds{5}, [this] { return m_done; })) {
            lock.unlock();
            g_cancellable_cancel(m_cancel);
        }
    }) {}
    ~DeliverySecretDeadline() {
        { std::lock_guard lock(m_mutex); m_done = true; }
        m_cv.notify_one();
        m_thread.join();
        g_object_unref(m_cancel);
    }
    GCancellable* Get() const { return m_cancel; }
};
inline bool ReadSecretServiceSeed(const AdDeliveryKey& pub, SecureVector& seed, bool& found)
{
    found = false;
    const auto hex = HexStr(pub);
    DeliverySecretDeadline deadline;
    GError* error{nullptr};
    gchar* raw = secret_password_lookup_sync(&DeliverySecretSchema(), deadline.Get(), &error,
        "public_key", hex.c_str(), static_cast<const char*>(nullptr));
    std::unique_ptr<gchar, decltype(&secret_password_free)> password{raw, secret_password_free};
    if (error) { g_error_free(error); return false; }
    if (!password) return true;
    found = true;
    if (std::strlen(password.get()) != 64) return false;
    SecureVector candidate(32);
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < candidate.size(); ++i) {
        const int a = nibble(password.get()[2*i]), b = nibble(password.get()[2*i+1]);
        if (a < 0 || b < 0) return false;
        candidate[i] = static_cast<unsigned char>((a << 4) | b);
    }
    seed = std::move(candidate);
    return true;
}
inline std::unique_ptr<DeliveryKeyBackend> OpenSecretServiceDeliveryKey(const std::string& reference)
{
    if (reference.size() != 64 || !IsHex(reference)) return nullptr;
    const auto bytes = ParseHex(reference);
    AdDeliveryKey pub{};
    if (bytes.size() != pub.size()) return nullptr;
    std::copy(bytes.begin(), bytes.end(), pub.begin());
    SecureVector seed;
    bool found{false};
    if (!ReadSecretServiceSeed(pub, seed, found) || !found) return nullptr;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    auto backend = std::make_unique<EvpDeliveryKeyBackend>(std::move(key));
    AdDeliveryKey actual{};
    if (!backend->PublicKey(actual) || actual != pub) return nullptr;
    return backend;
}
inline std::optional<AdDeliveryKey> ImportSecretServiceDeliveryKey(const fs::path& source)
{
    SecureVector seed;
    if (!ReadOwnerOnlyDeliverySecret(source, 32, seed) || seed.size() != 32) return std::nullopt;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    EvpDeliveryKeyBackend backend{std::move(key)};
    AdDeliveryKey pub{};
    if (!backend.PublicKey(pub)) return std::nullopt;
    SecureVector previous;
    bool found{false};
    if (!ReadSecretServiceSeed(pub, previous, found)) return std::nullopt;
    if (found) return previous == seed ? std::optional<AdDeliveryKey>{pub} : std::nullopt;
    SecureString password(64, '0');
    constexpr char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < seed.size(); ++i) {
        password[2*i] = digits[seed[i] >> 4];
        password[2*i+1] = digits[seed[i] & 15];
    }
    const auto hex = HexStr(pub);
    {
        DeliverySecretDeadline deadline;
        GError* error{nullptr};
        const bool stored = secret_password_store_sync(&DeliverySecretSchema(),
            SECRET_COLLECTION_DEFAULT, "AdsCoin delivery key", password.c_str(),
            deadline.Get(), &error, "public_key", hex.c_str(), static_cast<const char*>(nullptr));
        if (error) { g_error_free(error); return std::nullopt; }
        if (!stored) return std::nullopt;
    }
    SecureVector check;
    if (!ReadSecretServiceSeed(pub, check, found) || !found || check != seed) return std::nullopt;
    return pub;
}
#endif

#ifdef ADSCOIN_MACOS_KEYCHAIN
// Use the macOS default file-based keychain so independently installed
// command-line programs do not require an application access-group entitlement.
// The operator must authorize the daemon in the item's Keychain ACL.
struct DeliveryCFGuard {
    CFTypeRef value;
    ~DeliveryCFGuard() { if (value) CFRelease(value); }
    DeliveryCFGuard(const DeliveryCFGuard&) = delete;
    DeliveryCFGuard& operator=(const DeliveryCFGuard&) = delete;
    explicit DeliveryCFGuard(CFTypeRef ref) : value(ref) {}
};
inline CFMutableDictionaryRef DeliveryKeychainQuery(const AdDeliveryKey& pub)
{
    const auto hex = HexStr(pub);
    const auto account = CFStringCreateWithCString(kCFAllocatorDefault, hex.c_str(), kCFStringEncodingUTF8);
    if (!account) return nullptr;
    DeliveryCFGuard account_guard{account};
    auto query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!query) return nullptr;
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, CFSTR("org.adscoin.DeliveryKey.v1"));
    CFDictionarySetValue(query, kSecAttrAccount, account);
    return query;
}
inline bool ReadMacKeychainSeed(const AdDeliveryKey& pub, SecureVector& seed, bool& found)
{
    found = false;
    auto query = DeliveryKeychainQuery(pub);
    if (!query) return false;
    DeliveryCFGuard query_guard{query};
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
    CFDictionarySetValue(query, kSecUseAuthenticationUI, kSecUseAuthenticationUIFail);
    CFTypeRef result{nullptr};
    const auto status = SecItemCopyMatching(query, &result);
    DeliveryCFGuard result_guard{result};
    if (status == errSecItemNotFound) return true;
    if (status != errSecSuccess || !result || CFGetTypeID(result) != CFDataGetTypeID()) return false;
    const auto data = static_cast<CFDataRef>(result);
    if (CFDataGetLength(data) != 32) return false;
    SecureVector candidate(32);
    CFDataGetBytes(data, CFRangeMake(0, 32), candidate.data());
    seed = std::move(candidate);
    found = true;
    return true;
}
inline std::unique_ptr<DeliveryKeyBackend> OpenMacKeychainDeliveryKey(const std::string& reference)
{
    if (reference.size() != 64 || !IsHex(reference)) return nullptr;
    const auto bytes = ParseHex(reference);
    AdDeliveryKey pub{};
    if (bytes.size() != pub.size()) return nullptr;
    std::copy(bytes.begin(), bytes.end(), pub.begin());
    SecureVector seed;
    bool found{false};
    if (!ReadMacKeychainSeed(pub, seed, found) || !found) return nullptr;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    auto backend = std::make_unique<EvpDeliveryKeyBackend>(std::move(key));
    AdDeliveryKey actual{};
    if (!backend->PublicKey(actual) || actual != pub) return nullptr;
    return backend;
}
inline std::optional<AdDeliveryKey> ImportMacKeychainDeliveryKey(const fs::path& source)
{
    SecureVector seed;
    if (!ReadOwnerOnlyDeliverySecret(source, 32, seed) || seed.size() != 32) return std::nullopt;
    DeliveryPrivateKey key{EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        seed.data(), seed.size()), EVP_PKEY_free};
    EvpDeliveryKeyBackend backend{std::move(key)};
    AdDeliveryKey pub{};
    if (!backend.PublicKey(pub)) return std::nullopt;
    SecureVector previous;
    bool found{false};
    if (!ReadMacKeychainSeed(pub, previous, found)) return std::nullopt;
    if (found) return previous == seed ? std::optional<AdDeliveryKey>{pub} : std::nullopt;
    auto query = DeliveryKeychainQuery(pub);
    if (!query) return std::nullopt;
    DeliveryCFGuard query_guard{query};
    // No-copy input avoids a second application-owned plaintext allocation.
    const auto data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault, seed.data(),
        static_cast<CFIndex>(seed.size()), kCFAllocatorNull);
    if (!data) return std::nullopt;
    DeliveryCFGuard data_guard{data};
    CFDictionarySetValue(query, kSecValueData, data);
    CFDictionarySetValue(query, kSecAttrLabel, CFSTR("AdsCoin delivery key"));
    const auto status = SecItemAdd(query, nullptr);
    if (status != errSecSuccess && status != errSecDuplicateItem) return std::nullopt;
    SecureVector check;
    if (!ReadMacKeychainSeed(pub, check, found) || !found || check != seed) return std::nullopt;
    return pub;
}
#endif

inline std::unique_ptr<DeliveryKeyBackend> OpenFileDeliveryKey(
    const fs::path& path, const std::string& password_path)
{
    SecureVector encoded;
    if (!ReadOwnerOnlyDeliverySecret(path, 16384, encoded)) return nullptr;
    DeliveryPrivateKey key{nullptr, EVP_PKEY_free};
    if (password_path == "@dpapi") {
#ifdef _WIN32
        if (encoded.size() <= sizeof(DELIVERY_DPAPI_MAGIC) ||
            !std::equal(std::begin(DELIVERY_DPAPI_MAGIC), std::end(DELIVERY_DPAPI_MAGIC), encoded.begin()))
            return nullptr;
        SecureVector blob(encoded.begin() + sizeof(DELIVERY_DPAPI_MAGIC), encoded.end()), seed;
        if (!TransformDeliveryDpapi(blob, seed, false)) return nullptr;
        key.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
#else
        return nullptr;
#endif
    } else if (password_path.empty()) {
        if (encoded.size() != 32) return nullptr;
        key.reset(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, encoded.data(), encoded.size()));
    } else {
        // EncryptedPrivateKeyInfo (DER), not an unencrypted PKCS#8 object.
        // A configured password file must never silently fall back to raw keys.
        SecureVector password;
        if (!ReadOwnerOnlyDeliverySecret(fs::u8path(password_path), 1024, password)) return nullptr;
        const unsigned char* cursor = encoded.data();
        std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)> encrypted{
            d2i_X509_SIG(nullptr, &cursor, static_cast<long>(encoded.size())), X509_SIG_free};
        if (!encrypted || cursor != encoded.data() + encoded.size()) return nullptr;
        std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> plain{
            PKCS8_decrypt(encrypted.get(), reinterpret_cast<const char*>(password.data()),
                static_cast<int>(password.size())), PKCS8_PRIV_KEY_INFO_free};
        if (!plain) return nullptr;
        key.reset(EVP_PKCS82PKEY(plain.get()));
    }
    if (!key || EVP_PKEY_base_id(key.get()) != EVP_PKEY_ED25519) return nullptr;
    return std::make_unique<EvpDeliveryKeyBackend>(std::move(key));
}

// Keep the strict consensus verifier independent of the chosen signing backend.
inline bool UseDeliveryKeyBackend(DeliveryKeyBackend& backend, const AdDeliveryKey* expected,
    const uint256& digest, AdDeliverySignature& signature, AdDeliveryKey* public_key)
{
    AdDeliveryKey actual{};
    if (!backend.PublicKey(actual) || (expected && actual != *expected)) return false;
    if (public_key) { *public_key = actual; return true; }
    AdDeliverySignature candidate{};
    if (!backend.Sign(digest, candidate) ||
        !VerifyEd25519Strict(actual, std::span<const uint8_t>{digest.begin(), digest.size()}, candidate))
        return false;
    signature = candidate;
    return true;
}
#endif

inline bool LoadOrSignDeliveryKey(const fs::path& path, const AdDeliveryKey* expected,
    const uint256& digest, AdDeliverySignature& signature, AdDeliveryKey* public_key,
    const std::string& password_path)
{
#ifdef ADSCOIN_NATIVE_DELIVERY_SIGNER
    std::unique_ptr<DeliveryKeyBackend> backend;
    if (password_path == "@keychain") {
#ifdef ADSCOIN_MACOS_KEYCHAIN
        backend = OpenMacKeychainDeliveryKey(fs::PathToString(path));
#else
        return false;
#endif
    } else if (password_path == "@secretservice") {
#ifdef ADSCOIN_SECRET_SERVICE
        backend = OpenSecretServiceDeliveryKey(fs::PathToString(path));
#else
        return false;
#endif
    } else if (password_path == "@keyring") {
#if defined(__linux__) && defined(SYS_keyctl) && defined(SYS_add_key)
        backend = OpenLinuxKeyringDeliveryKey(fs::PathToString(path));
#else
        return false;
#endif
    } else {
        backend = OpenFileDeliveryKey(path, password_path);
    }
    return backend && UseDeliveryKeyBackend(*backend, expected, digest, signature, public_key);
#else
    (void)path; (void)expected; (void)digest; (void)signature; (void)public_key; (void)password_path;
    return false;
#endif
}

inline bool SignDeliveryEvent(const fs::path& path, const AdDeliveryKey& expected,
    const uint256& digest, AdDeliverySignature& signature)
{
    return LoadOrSignDeliveryKey(path, &expected, digest, signature, nullptr,
        gArgs.GetArg("-addeliverykeypassfile", ""));
}

// Additional keys are selected by the exact expected public key from
// confirmed award state or the current on-chain service commitment.
// Each additional key has its own protected password file.
inline bool SignHistoricalDeliveryEvent(const AdDeliveryKey& expected,
    const uint256& digest, AdDeliverySignature& signature)
{
    const auto active = gArgs.GetArg("-addeliverykeyfile", "");
    if (!active.empty() && SignDeliveryEvent(fs::u8path(active), expected, digest, signature)) return true;
    const auto entries = gArgs.GetArgs("-addeliveryretiredkey");
    if (entries.size() > 16) return false;
    const auto hex = HexStr(expected);
    for (const auto& entry : entries) {
        const auto first = entry.find('|');
        const auto second = first == std::string::npos ? first : entry.find('|', first + 1);
        if (first != 64 || second == std::string::npos || entry.find('|', second + 1) != std::string::npos ||
            entry.substr(0, first) != hex || second == first + 1 || second + 1 == entry.size()) continue;
        return LoadOrSignDeliveryKey(fs::u8path(entry.substr(first + 1, second - first - 1)),
            &expected, digest, signature, nullptr, entry.substr(second + 1));
    }
    return false;
}

inline std::optional<AdDeliveryKey> ReadDeliveryPublicKey(const fs::path& path)
{
    AdDeliveryKey key{};
    AdDeliverySignature unused{};
    if (!LoadOrSignDeliveryKey(path, nullptr, uint256{}, unused, &key,
        gArgs.GetArg("-addeliverykeypassfile", ""))) return std::nullopt;
    return key;
}
}
#endif
