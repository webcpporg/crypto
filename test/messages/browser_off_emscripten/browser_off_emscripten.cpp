// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser's backend off Emscripten (design D1): its header stops the build with the message
// that names the family's default backend, and with that error alone, even where the program's
// Jamfile names /webcpp/crypto//browser.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/backends/browser.hpp:* {{webcpp::crypto: backends::browser is WebCrypto in a browser or node, on Emscripten only; on this target use the family's default backend}}
// clang-format on
#include <webcpp/crypto/backends/browser.hpp>
