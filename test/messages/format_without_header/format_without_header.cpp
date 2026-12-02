// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that includes only P-256's header and names crypto::formats::spki stops at a missing
// member of the namespace crypto::formats, which config.hpp declares and only the formats headers
// fill (the spec's scenario "A format named without its header"), and with that error alone.

#include <webcpp/crypto/curves/p256.hpp>

int main() {
    namespace crypto = webcpp::crypto;
    // expected-error@+1 {{no member named 'spki' in namespace 'webcpp::crypto::formats'}}
    auto const format = crypto::formats::spki;
    return format.name.empty() ? 0 : 1;
}
