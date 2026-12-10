// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser's backend on Emscripten without /webcpp/crypto//browser in the program's Jamfile:
// its header stops the build with the message that names the target to add, and with that error
// alone.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/backends/browser.hpp:* {{webcpp::crypto: the backend browser is used and not linked. In the program's Jamfile, add /webcpp/crypto//browser beside /webcpp/crypto//crypto. (without b2: define WEBCPP_CRYPTO_HAS_BROWSER=1 and link with --js-library src/browser/webcrypto.js, --js-library src/browser/suspension.js, -lembind, and -sJSPI or -sASYNCIFY)}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
