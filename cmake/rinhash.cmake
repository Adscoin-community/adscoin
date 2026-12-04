# Copyright (c) 2026 The AdsCoin developers
# Distributed under the MIT software license, see COPYING.
# Development-only integration. Do not activate chain consensus here.
include(FetchContent)
function(adscoin_add_rinhash)
  # CPU-only native configuration for reproducible dependency-minimal builds.
  # Keep settings local to the dependency and do not alter parent BUILD_TESTING.
  set(BUILD_TESTING OFF)
  foreach(opt ENABLE_OPENSSL ENABLE_LIBARGON2 ENABLE_UPSTREAM_BLAKE3 ENABLE_OPENMP ENABLE_CUDA ENABLE_CUDA_STAGES BUILD_BENCHMARKS ENABLE_SSE2 ENABLE_AVX2 ENABLE_AVX512 ENABLE_NEON)
    set(RINHASH_${opt} OFF)
  endforeach()
  foreach(opt USE_NATIVE_BLAKE3 USE_NATIVE_ARGON2D USE_NATIVE_SHA3)
    set(RINHASH_${opt} ON)
  endforeach()
  # An exact revision is required; no moving branch or shallow checkout.
  FetchContent_Declare(adscoin_rinhash
    GIT_REPOSITORY https://github.com/Rin-coin/Rinhash.git
    GIT_TAG efc208ee49fd1e503165f083550dd1c308334717
    GIT_SHALLOW FALSE)
  FetchContent_MakeAvailable(adscoin_rinhash)
  set_target_properties(rinhash PROPERTIES POSITION_INDEPENDENT_CODE ON)
endfunction()
adscoin_add_rinhash()
