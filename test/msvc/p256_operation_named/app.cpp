// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/p256_operation_named/p256_operation_named.cpp: the same program
// does not compile on MSVC, whose text is not checked; clang checks it there.
//
// On a test-only P-256 backend whose engine checks a point but has no decompress
// (test/backends/message_only.hpp), a public key's from_bytes stops with the assertion that names
// the capability it uses, p256_point, and the compiler's notes name the operation the engine lacks,
// decompress: the diagnostic of backend-concepts design D5, the concept and the operation, at the
// member that needs them (D9, ruling 1.1-M7).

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
