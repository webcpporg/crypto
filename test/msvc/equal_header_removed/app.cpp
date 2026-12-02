// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/equal_header_removed/equal_header_removed.cpp: the same program
// does not compile on MSVC, whose text is not checked; clang checks it there.
//
// The constant-time comparison's header is constant_time_equal.hpp, with no header left at the old
// path (design D10): a program that still includes equal.hpp stops at the include, with that error
// alone.

#include <webcpp/crypto/equal.hpp>

int main() {
    return 0;
}
