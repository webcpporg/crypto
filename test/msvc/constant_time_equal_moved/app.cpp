// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/constant_time_equal_moved/constant_time_equal_moved.cpp: the same
// program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// The constant-time comparison is webcpp::secure's constant_time_equal, with no alias left in
// crypto: a program that still calls crypto::constant_time_equal stops at the call, with that
// error alone, although crypto's convenience header is included.

#include <webcpp/crypto.hpp>

#include <array>
#include <cstdint>

int main() {
    std::array<std::uint8_t, 4> const first{1, 2, 3, 4};
    std::array<std::uint8_t, 4> const second{1, 2, 3, 4};
    bool const same = webcpp::crypto::constant_time_equal(first, second);
    return same ? 0 : 1;
}
