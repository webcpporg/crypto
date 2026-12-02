// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program that includes the removed <webcpp/crypto/pem.hpp> does not compile on MSVC. The text
// is checked on clang, in test/messages/pem_header_removed.
#include <webcpp/crypto/pem.hpp>

int main() {
    return 0;
}
