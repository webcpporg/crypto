// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Under JSPI a suspending import suspends on whatever it returns (browser_thenable.js): a thenable
// which is no Promise and has no finally, and a plain number. suspension.js's wrapper of
// WebAssembly.Suspending counts both as suspensions: no exception reaches main, each value comes
// back, and main's activation is the running one again after each, so that
// webcpp_crypto_can_suspend answers 1 as before (final review A, N2).

#include <webcpp/crypto/detail/browser/suspension.hpp>

#include <boost/core/lightweight_test.hpp>

#include <webcpp/test/exit_status.hpp>

extern "C" {
/** browser_thenable.js: a thenable, no Promise, from a suspending import. */
int webcpp_test_thenable() noexcept;
/** browser_thenable.js: a plain number from a suspending import. */
int webcpp_test_plain() noexcept;
}

int main() {
    BOOST_TEST_EQ(webcpp_crypto_can_suspend(), 1);
    BOOST_TEST_EQ(webcpp_test_plain(), 5);
    BOOST_TEST_EQ(webcpp_crypto_can_suspend(), 1);
    BOOST_TEST_EQ(webcpp_test_thenable(), 7);
    BOOST_TEST_EQ(webcpp_crypto_can_suspend(), 1);
    return webcpp::test::exit_status(boost::report_errors());
}
