// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/hybrid_header_removed/hybrid_header_removed.cpp: the same program
// does not compile on MSVC, whose text is not checked; clang checks it there.
//
// The boxes' header moved to public_key_encryption/box.hpp, with no header left at the old path
// (design D3b): a program that still includes hybrid/box.hpp stops at the include, with that error
// alone. crypto::hybrid is kept free for the post-quantum hybrids.

#include <webcpp/crypto/hybrid/box.hpp>

int main() {
    return 0;
}
