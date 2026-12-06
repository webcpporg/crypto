// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Where the WebAssembly stack can suspend, on Emscripten under JSPI and Asyncify (design D4, D5;
// Review Focus 1), with browser_entries.mjs, its post-js, as the JavaScript events:
// - in main: require_suspension succeeds before and after a wait, and wait of a promise that
//   fulfils after a 10 ms timer returns its envelope with the value;
// - while main waits in an io_context's run: a plain export, refused_from_event, called from
//   setTimeout returns cannot_suspend without a WebCrypto call (webcrypto.js's count unchanged,
//   which main's own wait is seen to raise); under JSPI the export listed in JSPI_EXPORTS,
//   allowed_from_event, waits and returns the value;
// - inside a handler of that run, on main's stack: require_suspension succeeds and a wait returns;
// - after main returned (the driver, browser_entries.mjs): the plain export is refused again,
//   and the listed export waits and returns the value, called as a promising export under JSPI
//   and through ccall and cwrap with {async: true} under Asyncify, which cannot run one while main
//   sleeps.
// The driver ends the test with the status of both halves.

#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include "support/browser.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/steady_timer.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <chrono>

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;

namespace {

/** What the exports saw while main waited in run: the plain export's error and the listed one's
    value, -2 until called. */
struct observations {
    int refused_during_run = -2;
    bool refusal_called_nothing = false;
    int allowed_during_run = -2;
};

/** The one record of what the exports saw, which main reads after run. */
observations& observed() noexcept {
    static observations record;
    return record;
}

/**
 The body of both exports: cannot_suspend's value where the stack cannot suspend, with no
 WebCrypto call, or the value of a waited promise.
*/
int entry(int value, bool& refusal_called_nothing_out) {
    int const before = browser::calls();
    auto const allowed = crypto::detail::browser::require_suspension();
    if (!allowed) {
        refusal_called_nothing_out = browser::calls() == before;
        return allowed.error().value();
    }
    return browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(value)));
}

}  // namespace

extern "C" {

/** A plain export, called by the driver from a JavaScript event. */
EMSCRIPTEN_KEEPALIVE int refused_from_event() {
    int const result = entry(5, observed().refusal_called_nothing);
    if (observed().refused_during_run == -2) {
        observed().refused_during_run = result;
    }
    return result;
}

/** An export listed for suspension: JSPI_EXPORTS, or ccall's {async: true} under Asyncify. */
EMSCRIPTEN_KEEPALIVE int allowed_from_event() {
    bool unused = false;
    int const result = entry(7, unused);
    if (observed().allowed_during_run == -2) {
        observed().allowed_during_run = result;
    }
    return result;
}
}

#ifdef WEBCPP_TEST_CRYPTO_MAIN_ARGUMENTS
// main with its parameters (review 1 fix N1): Emscripten's callMain allocates argv on the stack
// through an export before it calls main.
int main(int argc, char const* const* argv) {
    BOOST_TEST_GE(argc, 1);
    BOOST_TEST(argv != nullptr);
#else
int main() {
#endif
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
    int const before = browser::calls();
    BOOST_TEST_EQ(
        browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(42))), 42);
    BOOST_TEST_EQ(browser::calls(), before + 1);
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());

    // The driver calls the exports from a timer while main waits in run.
    // clang-format off
    EM_ASM({ Module['webcppCryptoEntries'].duringRun(); });
    // clang-format on
    asio::io_context context;
    asio::steady_timer timer(context, std::chrono::milliseconds(300));
    bool handled = false;
    timer.async_wait([&](boost::system::error_code const& code) {
        BOOST_TEST(!code);
        BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
        BOOST_TEST_EQ(
            browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(9))), 9);
        handled = true;
    });
    context.run();  // lint-run: main waits in run while the driver calls the exports
    BOOST_TEST(handled);
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());

    BOOST_TEST_EQ(observed().refused_during_run, static_cast<int>(crypto::error::cannot_suspend));
    BOOST_TEST(observed().refusal_called_nothing);
    // clang-format off
    bool const jspi = EM_ASM_INT({ return Module['webcppCryptoEntries'].jspi ? 1 : 0; }) != 0;
    // clang-format on
    if (jspi) {
        BOOST_TEST_EQ(observed().allowed_during_run, 7);
    }

    // The driver checks the exports after main returned and ends the test with both halves.
    // clang-format off
    EM_ASM({ Module['webcppCryptoEntries'].afterMain($0); }, boost::report_errors());
    // clang-format on
    return 0;
}
