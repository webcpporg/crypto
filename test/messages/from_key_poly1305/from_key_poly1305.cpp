// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto::from_key given Poly1305, which has no object and no from_key (design R21), stops with
// factories.hpp's existing refusal, its requirement on a static from_key, and with that error
// alone: the key enters every call of authenticate and verify.

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/factories.hpp>

#include <array>
#include <cstdint>

int main() {
    namespace crypto = webcpp::crypto;
    std::array<std::uint8_t, 32> const key{};
    // expected-error@+1 {{no matching function for call to 'from_key'}}
    static_cast<void>(crypto::from_key<crypto::authenticators::poly1305<>>(key));
    return 0;
}
