// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On a test-only P-256 backend whose engine checks a point but has no decompress
// (test/backends/message_only.hpp), a public key's from_bytes stops with the assertion that names
// the capability it uses, p256_point, and the compiler's notes name the operation the engine lacks,
// decompress: the diagnostic of backend-concepts design D5, the concept and the operation, at the
// member that needs them (D9, ruling 1.1-M7).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/curves/p256.hpp:* {{webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_point: a public key's point cannot be checked, and from_bytes is not available on it.}}
// expected-note@webcpp/crypto/curves/p256.hpp:* {{does not satisfy 'p256_point'}}
// expected-note@webcpp/crypto/detail/backend/p256.hpp:* {{because 'Engine::decompress(parity_prefix, x_bytes, y_output)' would be invalid: no member named 'decompress'}}
// clang-format on
#include "../../backends/message_only.hpp"

#include <webcpp/crypto/curves/p256.hpp>

#include <array>
#include <cstdint>

/** Makes a public key of the message-only backend from a compressed point. */
int main() {
    std::array<std::uint8_t, 33> point_bytes{};
    point_bytes[0] = 0x02;
    auto const made_key = webcpp::crypto::curves::p256::basic_public_key<
        webcpp::test::message_only_backend::message_only>::from_bytes(point_bytes);
    return made_key ? 0 : 1;
}
