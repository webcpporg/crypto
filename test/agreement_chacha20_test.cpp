// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20 on libsodium, BearSSL and OpenSSL against one another and against the test's portable
// reference (design D9), from a fixed seed and from one the system draws, printed first; on
// Emscripten, which has no OpenSSL, libsodium against BearSSL. Each run: 2000 random cases of
// key, nonce, initial counter (0, 1, a random one that fits the data, the last that fits) and
// length (0 to 1024 bytes, or 63, 64, 65, 127, 128, 129 or 64 KiB); two calls that continue by
// the counter equal one; one object reused with several nonces and counters. Natively in a
// release build, one case of 2^30 + 64 bytes, which OpenSSL takes in two pieces, 2^30 bytes then
// 64 (its ChaCha20 pieces are 2^30 bytes, design R18; Review Focus 4).
// agreement_chacha20_portable_test.cpp compiles this source again with
// WEBCPP_CRYPTO_DETAIL_BEARSSL_PORTABLE defined, so that both of BearSSL's code paths meet the
// others'; each program first checks that BearSSL runs the code the seam says.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/agreement.hpp"
#include "support/stream_cipher_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <random>
#include <span>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;

using sodium_cipher = crypto::ciphers::chacha20<crypto::backends::sodium>;
using bearssl_cipher = crypto::ciphers::chacha20<crypto::backends::bearssl>;
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
using openssl_cipher = crypto::ciphers::chacha20<crypto::backends::openssl>;
#endif

/** Checks that BearSSL runs the code the seam selects. */
void check_code_paths() {
#ifdef WEBCPP_CRYPTO_DETAIL_BEARSSL_PORTABLE
    // On every target the seam keeps the constant-time portable code.
    BOOST_TEST(crypto::detail::bearssl_chacha20() == &br_chacha20_ct_run);
#else
    // Without it, SSE2's ChaCha20 where the CPU and the build have it.
    br_chacha20_run const sse2 = br_chacha20_sse2_get();
    BOOST_TEST(crypto::detail::bearssl_chacha20() ==
               (sse2 != nullptr ? sse2 : &br_chacha20_ct_run));
    std::printf("BearSSL's ChaCha20: %s\n", sse2 != nullptr ? "SSE2" : "ct");
#endif
}

/** The reference's keystream XORed into `data`, from the block `counter`. */
void reference_apply(std::span<std::uint8_t const> key, std::span<std::uint8_t const> nonce,
                     std::uint32_t counter, std::span<std::uint8_t> data) {
    for (std::size_t offset = 0; offset < data.size(); offset += 64) {
        auto const block = webcpp::test::reference_chacha20_block(
            key, nonce, static_cast<std::uint32_t>(counter + (offset / 64)));
        for (std::size_t i = 0; i < 64 && offset + i < data.size(); ++i) {
            data[offset + i] ^= block[i];
        }
    }
}

/** Applies `Cipher`'s keystream to a copy of `message`; empty when a call fails. */
template <class Cipher>
std::vector<std::uint8_t> applied(std::span<std::uint8_t const> key,
                                  std::span<std::uint8_t const> nonce, std::uint32_t counter,
                                  std::vector<std::uint8_t> message) {
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value()) ||
        !BOOST_TEST(made->apply_keystream(nonce, message, counter).has_value())) {
        return {};
    }
    return message;
}

/** One case on every backend of the target and the reference; false once they disagree. */
bool agree_once(std::mt19937_64& generator, std::uint64_t seed) {
    constexpr std::array<std::size_t, 7> fixed_sizes{63, 64, 65, 127, 128, 129, 65536};
    std::size_t const size =
        generator() % 2 == 0 ? generator() % 1025 : fixed_sizes[generator() % fixed_sizes.size()];
    std::uint64_t const blocks = (size + 63) / 64;
    // The last counter at which the data still fits: 2^32 - blocks.
    std::uint64_t const last_fitting = (std::uint64_t{1} << 32U) - (blocks == 0 ? 1 : blocks);
    std::uint32_t counter = 0;
    switch (generator() % 4) {
        case 0: counter = 0; break;
        case 1: counter = 1; break;
        case 2: counter = static_cast<std::uint32_t>(generator() % (last_fitting + 1)); break;
        default: counter = static_cast<std::uint32_t>(last_fitting); break;
    }
    auto const key = webcpp::test::random_bytes(generator, 32);
    auto const nonce = webcpp::test::random_bytes(generator, 12);
    auto const message = webcpp::test::random_bytes(generator, size);
    auto expected = message;
    reference_apply(key, nonce, counter, expected);
    bool same = applied<sodium_cipher>(key, nonce, counter, message) == expected &&
                applied<bearssl_cipher>(key, nonce, counter, message) == expected;
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
    same = same && applied<openssl_cipher>(key, nonce, counter, message) == expected;
#endif
    if (!BOOST_TEST(same)) {
        webcpp::test::print_disagreement(seed, "ChaCha20", 32, size);
    }
    return same;
}

/** Two calls that continue by the counter equal one, and one object takes several nonces. */
template <class Cipher>
void continue_and_reuse(std::mt19937_64& generator) {
    auto const key = webcpp::test::random_bytes(generator, 32);
    auto made = Cipher::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    for (int round = 0; round < 8; ++round) {
        auto const nonce = webcpp::test::random_bytes(generator, 12);
        auto const counter = static_cast<std::uint32_t>(generator() % 1000);
        auto const message = webcpp::test::random_bytes(generator, (64 * 5) + 17);
        auto whole = message;
        auto pieces = message;
        auto expected = message;
        reference_apply(key, nonce, counter, expected);
        BOOST_TEST(made->apply_keystream(nonce, whole, counter).has_value());
        BOOST_TEST(made->apply_keystream(nonce, std::span(pieces).first(128), counter).has_value());
        BOOST_TEST(
            made->apply_keystream(nonce, std::span(pieces).subspan(128), counter + 2).has_value());
        BOOST_TEST(whole == expected);
        BOOST_TEST(pieces == expected);
    }
}

/** Every backend of the target from one seed. */
void agree(std::uint64_t seed) {
    std::mt19937_64 generator(seed);
    for (int index = 0; index < 2000; ++index) {
        if (!agree_once(generator, seed)) {
            return;
        }
    }
    continue_and_reuse<sodium_cipher>(generator);
    continue_and_reuse<bearssl_cipher>(generator);
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
    continue_and_reuse<openssl_cipher>(generator);
#endif
}

#if !defined(__wasi__) && !defined(__EMSCRIPTEN__) && defined(NDEBUG)
/** Applies `Cipher`'s keystream to `data`, in place; false when a call fails. */
template <class Cipher>
bool apply_in_place(std::span<std::uint8_t const> key, std::span<std::uint8_t const> nonce,
                    std::uint32_t counter, std::span<std::uint8_t> data) {
    auto made = Cipher::from_key(key);
    return BOOST_TEST(made.has_value()) &&
           BOOST_TEST(made->apply_keystream(nonce, data, counter).has_value());
}
#endif

/**
 * Natively in a release build, one case of 2^30 + 64 bytes, which crosses the end of OpenSSL's
 * first piece of 2^30 bytes (`detail::openssl_chacha20_piece`): every backend gives the same bytes.
 * One buffer of the message's size, applied in place: libsodium's keystream, whose last block is
 * the reference's; then each other backend's keystream over it and libsodium's again, which restore
 * the message exactly when the keystreams are equal.
 */
void agree_large() {
#if !defined(__wasi__) && !defined(__EMSCRIPTEN__) && defined(NDEBUG)
    if constexpr (sizeof(std::size_t) == 8) {
        constexpr std::uint8_t filler = 0x5a;
        constexpr std::uint32_t counter = 3;
        std::vector<std::uint8_t> const key(32, 0x42);
        std::vector<std::uint8_t> const nonce(12, 0x24);
        std::vector<std::uint8_t> data((std::size_t{1} << 30U) + 64, filler);
        auto const restored = [&data] {
            return std::ranges::all_of(data, [](std::uint8_t byte) { return byte == filler; });
        };
        if (!apply_in_place<sodium_cipher>(key, nonce, counter, data)) {
            return;
        }
        auto const last_block = webcpp::test::reference_chacha20_block(
            key, nonce, counter + static_cast<std::uint32_t>((data.size() - 64) / 64));
        bool last_is_reference = true;
        for (std::size_t i = 0; i < 64; ++i) {
            last_is_reference =
                last_is_reference &&
                data[data.size() - 64 + i] == static_cast<std::uint8_t>(filler ^ last_block[i]);
        }
        BOOST_TEST(last_is_reference);
        BOOST_TEST(apply_in_place<bearssl_cipher>(key, nonce, counter, data));
        BOOST_TEST(restored());
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
        BOOST_TEST(apply_in_place<openssl_cipher>(key, nonce, counter, data));
        BOOST_TEST(apply_in_place<sodium_cipher>(key, nonce, counter, data));
        BOOST_TEST(restored());
#endif
        std::printf("2^30 + 64 bytes: agree\n");
    }
#else
    std::printf("2^30 + 64 bytes: natively in a release build only\n");
#endif
}

}  // namespace

int main() {
    check_code_paths();
    // A fixed seed, so that a failure repeats.
    agree(20261205);
    std::uint64_t const seed = std::random_device{}();
    std::printf("seed %llu\n", static_cast<unsigned long long>(seed));
    agree(seed);
    agree_large();
    return webcpp::test::exit_status(boost::report_errors());
}
