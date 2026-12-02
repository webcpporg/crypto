// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/secretbox_header_removed/secretbox_header_removed.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// The secret boxes' header moved to secret_key_encryption/secretbox.hpp, with no header left at the
// old path (design D11): a program that still includes ciphers/secretbox.hpp stops at the include,
// with that error alone.

#include <webcpp/crypto/ciphers/secretbox.hpp>

int main() {
    return 0;
}
