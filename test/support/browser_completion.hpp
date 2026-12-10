// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The browser tests' checks of webcrypto.js's tables and of one asynchronous completion, on
// Emscripten: the tables empty, an operation's completion run on a fresh run of an io_context,
// checked to come once and after the initiating call returned, and a run of an io_context until an
// event the test waits for has happened (never for a fixed time, which a loaded machine outlasts).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_COMPLETION_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_BROWSER_COMPLETION_HPP

#include "browser.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/steady_timer.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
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

/** No promise in flight: none pending, settling or abandoned (the keys and envelopes aside). */
inline bool nothing_in_flight() {
    return held(table::pending) == 0 && held(table::settling) == 0 && held(table::abandoned) == 0;
}

/**
 Runs `context` until `done()` holds, which it asks every millisecond, the JavaScript event loop
 turning between: for an event the test waits for (a promise settling, an event's export called),
 never a fixed time. Fails the test when `done()` has not held after `limit`, a bound no healthy run
 comes near.

 @param context The test's io_context, restarted first. @param done The condition.
 @param limit The bound. @return Whether `done()` held.
*/
template <class Done>
bool run_until(asio::io_context& context, Done done,
               std::chrono::milliseconds limit = std::chrono::milliseconds(10000)) {
    struct poller {
        asio::steady_timer& tick;
        Done& condition;
        std::chrono::steady_clock::time_point deadline;
        bool& held_once;

        void operator()(boost::system::error_code const& /*code*/) {
            if (condition()) {
                held_once = true;
                return;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                return;
            }
            tick.expires_after(std::chrono::milliseconds(1));
            tick.async_wait(*this);
        }
    };

    asio::steady_timer tick(context);
    bool held_once = false;
    context.restart();
    poller{tick, done, std::chrono::steady_clock::now() + limit, held_once}({});
    context.run();  // lint-run: the test's event loop, until the condition or the bound
    BOOST_TEST(held_once);
    return held_once;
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
