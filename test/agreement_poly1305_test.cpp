// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Poly1305 on libsodium and OpenSSL against each other and against the test's portable reference
// (design D16), from a fixed seed and from one the system draws, printed first; on Emscripten,
// which has no OpenSSL, libsodium against the reference alone. Each run: 2000 random keys and
// messages (0 to 1024 bytes, or 15, 16, 17 or 64 KiB), each backend's tag equal to the reference's
// and verified by every backend.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif
#include <webcpp/test/exit_status.hpp>

#include "support/agreement.hpp"
#include "support/authenticator_checks.hpp"

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <random>
#include <span>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;

using sodium_poly1305 = crypto::authenticators::poly1305<crypto::backends::sodium>;
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
using openssl_poly1305 = crypto::authenticators::poly1305<crypto::backends::openssl>;
#endif

/** `Authenticator`'s tag equals `expected`, and `Authenticator` verifies it. */
template <class Authenticator>
bool tagged_as(std::span<std::uint8_t const> key, std::span<std::uint8_t const> message,
               std::array<std::uint8_t, 16> const& expected) {
    auto const tag = Authenticator::authenticate(key, message);
    return BOOST_TEST(tag.has_value()) && std::ranges::equal(*tag, expected) &&
           BOOST_TEST(Authenticator::verify(key, message, expected).has_value());
}

/** One case on every backend of the target and the reference; false once they disagree. */
bool agree_once(std::mt19937_64& generator, std::uint64_t seed) {
    constexpr std::array<std::size_t, 4> fixed_sizes{15, 16, 17, 65536};
    std::size_t const size =
        generator() % 2 == 0 ? generator() % 1025 : fixed_sizes[generator() % fixed_sizes.size()];
    auto const key = webcpp::test::random_bytes(generator, 32);
    auto const message = webcpp::test::random_bytes(generator, size);
    auto const expected = webcpp::test::reference_poly1305(key, message);
    bool same = tagged_as<sodium_poly1305>(key, message, expected);
#ifdef WEBCPP_CRYPTO_HAS_OPENSSL
    same = tagged_as<openssl_poly1305>(key, message, expected) && same;
#endif
    if (!BOOST_TEST(same)) {
        webcpp::test::print_disagreement(seed, "Poly1305", 32, size);
    }
    return same;
}

/** Every backend of the target from one seed. */
void agree(std::uint64_t seed) {
    std::mt19937_64 generator(seed);
    for (int index = 0; index < 2000; ++index) {
        if (!agree_once(generator, seed)) {
            return;
        }
    }
}

}  // namespace

int main() {
    // A fixed seed, so that a failure repeats.
    agree(20261205);
    std::uint64_t const seed = std::random_device{}();
    std::printf("seed %llu\n", static_cast<unsigned long long>(seed));
    agree(seed);
    return webcpp::test::exit_status(boost::report_errors());
}
