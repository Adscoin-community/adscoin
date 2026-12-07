// Copyright (c) 2026 The AdsCoin developers
// Distributed under the MIT software license, see COPYING.
#include <adscoin/ad_delivery_signer.h>
#include <util/strencodings.h>
#include <cstdio>
#include <string_view>

int main(int argc, char* argv[])
{
    const auto usage = [] {
        std::fprintf(stderr,
            "Usage:\n"
            "  adscoin-delivery-key generate <encrypted-output> <passphrase-file>\n"
            "  adscoin-delivery-key migrate <raw-seed> <encrypted-output> <passphrase-file>\n"
            "Passphrase files contain exact bytes (16-1024), with owner-only permissions.\n"
            "Use a new output path in a trusted directory. Existing files are never replaced.\n");
#ifdef _WIN32
        std::fprintf(stderr,
            "  adscoin-delivery-key generate-dpapi <protected-output>\n"
            "  adscoin-delivery-key migrate-dpapi <raw-seed> <protected-output>\n");
#endif
#if defined(__linux__) && defined(SYS_keyctl) && defined(SYS_add_key)
        std::fprintf(stderr, "  adscoin-delivery-key import-keyring <raw-seed>\n");
#endif
#ifdef ADSCOIN_SECRET_SERVICE
        std::fprintf(stderr, "  adscoin-delivery-key import-secretservice <raw-seed>\n");
#endif
#ifdef ADSCOIN_MACOS_KEYCHAIN
        std::fprintf(stderr, "  adscoin-delivery-key import-keychain <raw-seed>\n");
#endif
        return 1;
    };
    try {
#ifdef ADSCOIN_MACOS_KEYCHAIN
        if (argc == 3 && std::string_view{argv[1]} == "import-keychain") {
            const auto key = adscoin::ImportMacKeychainDeliveryKey(fs::u8path(argv[2]));
            if (!key) {
                std::fprintf(stderr, "Keychain import failed. Check keychain access and file permissions.\n");
                return 1;
            }
            std::printf("%s\n", HexStr(*key).c_str());
            return 0;
        }
#endif
#ifdef ADSCOIN_SECRET_SERVICE
        if (argc == 3 && std::string_view{argv[1]} == "import-secretservice") {
            const auto key = adscoin::ImportSecretServiceDeliveryKey(fs::u8path(argv[2]));
            if (!key) {
                std::fprintf(stderr, "Secret Service import failed. Check service availability and file permissions.\n");
                return 1;
            }
            std::printf("%s\n", HexStr(*key).c_str());
            return 0;
        }
#endif
#if defined(__linux__) && defined(SYS_keyctl) && defined(SYS_add_key)
        if (argc == 3 && std::string_view{argv[1]} == "import-keyring") {
            const auto key = adscoin::ImportLinuxKeyringDeliveryKey(fs::u8path(argv[2]));
            if (!key) {
                std::fprintf(stderr, "Keyring import failed. Check UID, permissions and kernel keyring availability.\n");
                return 1;
            }
            std::printf("%s\n", HexStr(*key).c_str());
            return 0;
        }
#endif
#ifdef _WIN32
        if ((argc == 3 && std::string_view{argv[1]} == "generate-dpapi") ||
            (argc == 4 && std::string_view{argv[1]} == "migrate-dpapi")) {
            const auto output = fs::u8path(argv[argc - 1]);
            std::optional<fs::path> source;
            if (argc == 4) source = fs::u8path(argv[2]);
            if (output.empty() || (source && (source->empty() || *source == output))) return usage();
            const auto key = adscoin::ProvisionDpapiDeliveryKey(source, output);
            if (!key) {
                std::fprintf(stderr, "DPAPI key provisioning failed. Check account, file permissions and output path.\n");
                return 1;
            }
            std::printf("%s\n", HexStr(*key).c_str());
            return 0;
        }
#endif
        std::optional<fs::path> source;
        fs::path output, password;
        if (argc == 4 && std::string_view{argv[1]} == "generate") {
            output = fs::u8path(argv[2]);
            password = fs::u8path(argv[3]);
        } else if (argc == 5 && std::string_view{argv[1]} == "migrate") {
            source = fs::u8path(argv[2]);
            output = fs::u8path(argv[3]);
            password = fs::u8path(argv[4]);
        } else return usage();
        if (output.empty() || password.empty() || output == password ||
            (source && (source->empty() || *source == output || *source == password))) return usage();
        const auto key = adscoin::ProvisionEncryptedDeliveryKey(source, output, password);
        if (!key) {
            std::fprintf(stderr, "Key provisioning failed. Check file permissions, passphrase and output path. An incomplete encrypted output may remain after an I/O error.\n");
            return 1;
        }
        std::printf("%s\n", HexStr(*key).c_str());
        return 0;
    } catch (const std::exception&) {
        std::fprintf(stderr, "Key provisioning failed.\n");
        return 1;
    }
}
