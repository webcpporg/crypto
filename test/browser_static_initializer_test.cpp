// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The static initializer's case of owner decision 2, under JSPI and Asyncify, with exceptions on
// and off: a static object's constructor asks require_suspension before main (Task 6 changes it to
// P-256's generate() on backends::browser), main runs, the result is cannot_suspend, and main
// prints the line "static initializer: " and the error's message, which equals the pinned text in
// all four builds.

#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/test/exit_status.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/result.hpp>

#include <iostream>
#include <string>

namespace crypto = webcpp::crypto;

namespace {

/** The pinned line. */
constexpr char const* pinned =
    "static initializer: this call waits for the browser's WebCrypto, but the WebAssembly stack "
    "cannot suspend here (a static initializer before main, a plain export called from a "
    "JavaScript event, a main_thread_context handler, a worker thread): call it on main's stack or "
    "an export listed for suspension, or call its async_ form";

/** Asks before main, as a program's global key would. */
struct early_call {
    boost::system::result<void> result = crypto::detail::browser::require_suspension();
};

early_call const early;

}  // namespace

int main() {
    BOOST_TEST(!early.result);
    if (!early.result) {
        BOOST_TEST(early.result.error() == crypto::error::cannot_suspend);
        std::string const line = "static initializer: " + early.result.error().message();
        std::cout << line << '\n';
        BOOST_TEST_EQ(line, pinned);
    }
    return webcpp::test::exit_status(boost::report_errors());
}
