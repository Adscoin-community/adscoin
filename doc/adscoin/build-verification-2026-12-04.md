# Full Core build verification and compile fix log (2026-12-04)

Branch: `adscoin/rinhash-foundation` (PR #1), starting HEAD
`c7b8e9d619e22d945088b84f21d7a7f9bbcbdf60`.
Build executed by rincoin-official under the operator's explicit approval
(2026-12-04: "PR1ブランチを含め、adscoinのclone・checkout・ビルド・実行を許可する").

## Environment

- Ubuntu 24.04.5 LTS, x86_64, 4 cores, 7.7 GiB RAM
- GCC/G++ 13.3.0, CMake 3.28.3, Python 3
- System packages installed for this build: `libevent-dev`,
  `libboost-all-dev` (Boost 1.83), `libsqlite3-dev`, `libgmp-dev`,
  `libdb++-dev` (Berkeley DB 5.3, unused: `WITH_BDB` is OFF by default),
  `libzmq3-dev` (unused: `WITH_ZMQ` OFF by default), `libsodium-dev`.
  `libzstd-dev` could not be installed (the host ships a custom
  `libzstd1` build whose version does not match the archive package);
  it is not needed because `WITH_ZSTD` is OFF by default.

## What was built

1. Default configuration (`cmake -B build -DCMAKE_BUILD_TYPE=Release`,
   GUI off, wallet on with SQLite, tests on): full build of all targets
   (`dashd`, `dash-cli`, `dash-wallet`, `dash-tx`, `dash-util`,
   `test_dash`, libraries) completed with **zero compile errors**.
2. AdsCoin adapter configuration (`-DADSCOIN_ENABLE_RINHASH_ADAPTER=ON`):
   builds the additional targets `adscoin-genesis`, `adscoin_difficulty_test`,
   `adscoin_treasury_test`, `adscoin_subsidy_test`, `adscoin_genesis_test`,
   `adscoin_rinhash_header_test`. One error was found and fixed (below);
   after the fix all six targets build cleanly.

## Compile error found and fixed

### `adscoin_treasury_test`: undefined reference to `G_TRANSLATION_FUN` (link)

```
/usr/bin/ld: util/libbitcoin_util.a(clientversion.cpp.o): in function
  `std::_Function_base::_M_empty() const':
  std_function.h:247: undefined reference to `G_TRANSLATION_FUN[abi:cxx11]'
collect2: error: ld returned 1 exit status
```

- Cause: `bitcoin_util`'s `clientversion.cpp` references the extern
  `G_TRANSLATION_FUN` declared in `util/translation.h`. In this codebase
  every standalone executable defines that symbol itself
  (`bitcoind.cpp`, `bitcoin-cli.cpp`, `bitcoin-tx.cpp`,
  `bitcoin-util.cpp`, `bitcoin-wallet.cpp` all define it as `nullptr`).
  `adscoin_treasury_test` is a standalone executable linking
  `bitcoin_util` but did not define it, and unlike the other AdsCoin
  test targets it pulls `clientversion.cpp.o` out of the archive, so
  the link failed. This is a build/link error in the PR branch, not an
  environment problem.
- Fix (`src/adscoin/treasury_test.cpp`): include `util/translation.h`
  and define, exactly as `bitcoin-util.cpp` does:

  ```cpp
  const std::function<std::string(const char*)> G_TRANSLATION_FUN = nullptr;
  ```

- After the fix: `adscoin_treasury_test` compiles and links, and the
  full adapter target set builds with no errors.

No other compile errors were found anywhere in Core (default and
adapter configurations). 24 warnings remain in the default build log;
none are errors (`-Werror` is off) and none were introduced by this fix.

## Test results (honest status)

- AdsCoin CTest suites (adapter build): **5/5 passed**
  (`adscoin_difficulty`, `adscoin_treasury`, `adscoin_subsidy`,
  `adscoin_genesis`, `adscoin_rinhash_header`).
- Full CTest in the default build: **124/185 passed, 61 failed**.
  The 61 failures are *runtime assertion* failures in inherited Dash
  test suites, not compile errors. Representative example:
  `blockfilter_tests/blockfilters_json_test` compares GCS filter
  encodings/headers against inherited vectors, which no longer match
  because AdsCoin changed the block hash (RinHash) and other chain
  parameters. Migrating those inherited vectors is already tracked as
  open work in `doc/adscoin/TODO.md` (e.g. "migrate inherited
  historical vectors", "Execute adapter build/tests on supported
  platforms; compare native and external-oracle builds, sanitizer
  runs and endian vectors") and was **not** attempted here; this log
  only claims the compile errors are fixed and the AdsCoin suites pass.

## Notes

- During the build the VM rootfs was rebuilt once and the apt packages
  above temporarily disappeared; they were restored automatically and
  the build was re-run to a clean exit (final confirmation build:
  exit 0, 0 errors). Build directories (`build/`, `build-ads/`) are
  local artifacts and are not committed.
