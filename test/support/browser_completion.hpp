// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser tests' checks of webcrypto.js's tables and of one asynchronous completion, on
// Emscripten: the tables empty, and an operation's completion run on a fresh run of an io_context,
// checked to come once and after the initiating call returned.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_COMPLETION_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_COMPLETION_HPP

#include "browser.hpp"

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <optional>
#include <utility>

namespace webcpp::test::crypto_browser {

namespace asio = webcpp::asio;

/** The tables empty: no key, no pending promise, no envelope, nothing abandoned or settling. */
inline void check_tables_empty() {
    BOOST_TEST_EQ(held(table::keys), 0);
    BOOST_TEST_EQ(held(table::pending), 0);
    BOOST_TEST_EQ(held(table::envelopes), 0);
    BOOST_TEST_EQ(held(table::abandoned), 0);
    BOOST_TEST_EQ(held(table::settling), 0);
}

/** What one asynchronous completion handed over, and whether it came after the initiation. */
template <class Value>
struct completion {
    int calls = 0;
    bool after_initiation = false;
    boost::system::error_code code;
    std::optional<Value> value;
};

/** The same for an operation without a value. */
struct plain_completion {
    int calls = 0;
    bool after_initiation = false;
    boost::system::error_code code;
};

/**
 Runs `start(executor, handler)` on a fresh run of `context` and returns the completion, checked
 to come once and after the initiating call returned.
*/
template <class Value, class Start>
completion<Value> complete(asio::io_context& context, Start start) {
    completion<Value> done;
    bool returned = false;
    start(context.get_executor(), [&done, &returned](boost::system::error_code code, Value value) {
        ++done.calls;
        done.after_initiation = returned;
        done.code = code;
        done.value.emplace(std::move(value));
    });
    returned = true;
    context.restart();
    context.run();  // lint-run: the test's event loop, until the completion
    BOOST_TEST_EQ(done.calls, 1);
    BOOST_TEST(done.after_initiation);
    return done;
}

/** `complete` for an operation without a value. */
template <class Start>
plain_completion complete_plain(asio::io_context& context, Start start) {
    plain_completion done;
    bool returned = false;
    start(context.get_executor(), [&done, &returned](boost::system::error_code code) {
        ++done.calls;
        done.after_initiation = returned;
        done.code = code;
    });
    returned = true;
    context.restart();
    context.run();  // lint-run: the test's event loop, until the completion
    BOOST_TEST_EQ(done.calls, 1);
    BOOST_TEST(done.after_initiation);
    return done;
}

}  // namespace webcpp::test::crypto_browser

#endif
