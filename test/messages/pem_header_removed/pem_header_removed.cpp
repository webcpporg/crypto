// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// PEM is codecs' armor over a DER format, crypto::formats::pem(inner) in formats.hpp, with no
// header left at the old path (design D8, R23): a program that still includes pem.hpp stops at
// the include, with that error alone.

// expected-error@+1 {{'webcpp/crypto/pem.hpp' file not found}}
#include <webcpp/crypto/pem.hpp>

int main() {
    return 0;
}
