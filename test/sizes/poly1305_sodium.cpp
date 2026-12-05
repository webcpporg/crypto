// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The size of Poly1305, the one-time authenticator, on libsodium: bench/operations.hpp's poly1305,
// once (test/sizes/Jamfile).

#include <webcpp/crypto/backends/sodium.hpp>

#include "sized.hpp"

int main(int argument_count, char** /*arguments*/) {
    return webcpp::crypto::test::sized<
        webcpp::crypto::bench::poly1305<webcpp::crypto::backends::sodium>>(argument_count);
}
