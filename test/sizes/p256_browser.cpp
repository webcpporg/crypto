// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The size of P-256's ECDSA signing on the browser's WebCrypto, of a message, since WebCrypto has
// no prehashed form: bench/operations.hpp's p256_message, once (test/sizes/Jamfile). Built on
// Emscripten alone, in the program's default suspension variant (JSPI): the cell holds the browser
// backend's JavaScript and webcpp::asio, which it needs.

#include <webcpp/crypto/backends/browser.hpp>

#include "sized.hpp"

int main(int argument_count, char** /*arguments*/) {
    return webcpp::crypto::test::sized<
        webcpp::crypto::bench::p256_message<webcpp::crypto::backends::browser>>(argument_count);
}
