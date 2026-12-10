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
//   allowed_from_event, is refused the same way: main, suspended below it on the one C stack,
//   resumes every millisecond and would unwind over the export's frames while its 50 ms wait
//   lasts, as under Asyncify through ccall with {async: true}; and so is that export called
//   synchronously from JavaScript that main calls, since its
//   suspension would let main go on over its frames, under JSPI and, through ccall with
//   {async: true}, under Asyncify, which cannot unwind through that JavaScript;
// - inside a handler of that run, on main's stack: require_suspension succeeds and a wait returns;
// - under Asyncify, the plain export called synchronously from JavaScript that main calls is
//   refused;
// - after main returned (the driver, browser_entries.mjs): the plain export is refused again, a
//   listed export called while another is suspended is refused, and the listed export waits and
//   returns the value, called as a promising export under JSPI
//   and through ccall and cwrap with {async: true} under Asyncify, which cannot run one while main
//   sleeps.
// - under Asyncify, after another module's exports were passed through Asyncify's
//   instrumentation, as the dynamic linker passes each side module's (-sMAIN_MODULE): main still
//   suspends inside a try block, where JavaScript exception handling calls the program's own
//   dynCall_* exports, and inside a catch block while its exception is alive; and main's run and
//   the exports keep every case above.
// The driver ends the test with the status of both halves.

#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/post.hpp>

#include <boost/core/lightweight_test.hpp>

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <cstdio>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;

namespace {

/** What the exports saw while main waited in run: the plain export's error and the listed one's,
    -2 until called, and whether each refusal called nothing. */
struct observations {
    int refused_during_run = -2;
    bool refusal_called_nothing = false;
    int allowed_during_run = -2;
    bool allowed_refusal_called_nothing = false;
    int last_allowed = -2;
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
int entry(int value, bool& refusal_called_nothing_out, int milliseconds = 10) {
    int const before = browser::calls();
    auto const allowed = crypto::detail::browser::require_suspension();
    if (!allowed) {
        refusal_called_nothing_out = browser::calls() == before;
        return allowed.error().value();
    }
    return browser::envelope_value(
        crypto::detail::browser::wait(browser::timer_promise(value, milliseconds)));
}

/** Under Asyncify, passes another module's exports through its instrumentation, as a side's. */
void instrument_another_module() {
    // clang-format off
    EM_ASM({
        if (Module['webcppCryptoEntries'].jspi) {
            return;
        }
        const bytes = new Uint8Array([
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
            0x03, 0x02, 0x01, 0x00,
            0x07, 0x0e, 0x01, 0x0a, 0x64, 0x79, 0x6e, 0x43, 0x61, 0x6c, 0x6c, 0x5f, 0x69, 0x69,
            0x00, 0x00,
            0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b]);
        const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {});
        Asyncify.instrumentWasmExports(instance.exports);
    });
    // clang-format on
}

/** A wait inside a try block (JavaScript exception handling's invoke_* imports): its value. */
int wait_in_try() {
#ifdef __cpp_exceptions
    try {
        std::vector<int> const kept(1, 0);  // a destructor, so that the call goes through invoke_*
        auto const allowed = crypto::detail::browser::require_suspension();
        if (!allowed) {
            return allowed.error().value();
        }
        return browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(11))) +
               kept.front();
    } catch (...) {
        return -1;
    }
#else
    return browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(11)));
#endif
}

/**
 A wait inside a catch block, while the exception it caught is alive (design D4): its value. Under
 JSPI the catch is WebAssembly's, under Asyncify JavaScript's, whose exception handling Asyncify
 unwinds through. A build that aborts at a throw (-sABORT_ON_WASM_EXCEPTIONS under Asyncify)
 leaves it out.
*/
int wait_in_catch() {
#if defined(__cpp_exceptions) && !defined(WEBCPP_TEST_CRYPTO_ABORTS_ON_THROW)
    try {
        throw std::length_error("caught");
    } catch (std::length_error const& caught) {
        auto const allowed = crypto::detail::browser::require_suspension();
        if (!allowed) {
            return allowed.error().value();
        }
        int const waited =
            browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(6)));
        std::printf("a wait inside a catch block: %d\n", waited);
        return waited + static_cast<int>(std::string_view(caught.what()).size());
    }
#else
    return 12;
#endif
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

// Under Asyncify, hides Emscripten's internal dynCalls table, which the detector relies on, as an
// Emscripten without it would (hidden 1), or gives it back (hidden 0); the detector's cache of
// the dynCall_* exports is reset either way.
// clang-format off
EM_JS(void, test_hide_dyncalls, (int hidden), {
    const state = webcppCryptoSuspension;
    if (hidden) {
        state.keptDynCallsTable = state.dynCallsTable;
        state.dynCallsTable = () => undefined;
    } else {
        state.dynCallsTable = state.keptDynCallsTable;
    }
    state.dynCallExports = null;
});
// clang-format on

/**
 Under Asyncify, an Emscripten without dynCalls: the detector refuses (cannot_suspend) and says why
 on the console, never a JavaScript exception into the C++ frames (ruling R2; Task 12 fix I1's
 audit).
*/
void without_dyncalls(bool jspi) {
    if (jspi) {
        return;
    }
    test_hide_dyncalls(1);
    auto const verdict = crypto::detail::browser::require_suspension();
    test_hide_dyncalls(0);
    BOOST_TEST(!verdict.has_value() && verdict.error() == crypto::error::cannot_suspend);
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
}

/** An export listed for suspension: JSPI_EXPORTS, or ccall's {async: true} under Asyncify. */
EMSCRIPTEN_KEEPALIVE int allowed_from_event() {
    bool called_nothing = false;
    int const result = entry(7, called_nothing, 50);
    if (observed().allowed_during_run == -2) {
        observed().allowed_during_run = result;
        observed().allowed_refusal_called_nothing = called_nothing;
    }
    observed().last_allowed = result;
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
    instrument_another_module();
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
    BOOST_TEST_EQ(wait_in_try(), 11);
    BOOST_TEST_EQ(wait_in_catch(), 12);
    int const before = browser::calls();
    BOOST_TEST_EQ(
        browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(42))), 42);
    BOOST_TEST_EQ(browser::calls(), before + 1);
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());

    // The driver calls the exports from a JavaScript event while main waits in run, its stack
    // suspended: main runs until each has been called.
    // clang-format off
    bool const jspi = EM_ASM_INT({ return Module['webcppCryptoEntries'].jspi ? 1 : 0; }) != 0;
    EM_ASM({ Module['webcppCryptoEntries'].duringRun(); });
    // clang-format on
    without_dyncalls(jspi);
    asio::io_context context;
    bool handled = false;
    asio::post(context, [&] {
        BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
        BOOST_TEST_EQ(
            browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(9))), 9);
        handled = true;
    });
    BOOST_TEST(browser::run_until(context, [&] {
        return handled && observed().refused_during_run != -2 &&
               observed().allowed_during_run != -2;
    }));
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());

    BOOST_TEST_EQ(observed().refused_during_run, static_cast<int>(crypto::error::cannot_suspend));
    BOOST_TEST(observed().refusal_called_nothing);
    BOOST_TEST_EQ(observed().allowed_during_run, static_cast<int>(crypto::error::cannot_suspend));
    BOOST_TEST(observed().allowed_refusal_called_nothing);
    // The listed export called synchronously from JavaScript that main calls: under JSPI, its
    // suspension would return its promise to that JavaScript and let main go on over its frames;
    // under Asyncify, called through ccall with {async: true}, it would unwind through that
    // JavaScript into main. It is refused, and returns before its promise does.
    observed().last_allowed = -2;
    int const before_nested = browser::calls();
    // clang-format off
    EM_ASM({
        if (Module['webcppCryptoEntries'].jspi) {
            Module['_allowed_from_event']();
        } else {
            Module['ccall']('allowed_from_event', 'number', [], [], {async: true});
        }
    });
    // clang-format on
    BOOST_TEST_EQ(observed().last_allowed, static_cast<int>(crypto::error::cannot_suspend));
    BOOST_TEST_EQ(browser::calls(), before_nested);
    // Under Asyncify, the plain export called synchronously from JavaScript that main calls is
    // refused too: Asyncify's stack of exports holds two calls (final review B, m1). Under JSPI
    // that call is out of the detector's sight (detail/browser/suspension.hpp).
    if (!jspi) {
        // clang-format off
        int const plain = EM_ASM_INT({ return Module['_refused_from_event'](); });
        // clang-format on
        BOOST_TEST_EQ(plain, static_cast<int>(crypto::error::cannot_suspend));
        BOOST_TEST_EQ(browser::calls(), before_nested);
    }

    // The driver checks the exports after main returned and ends the test with both halves.
    // clang-format off
    EM_ASM({ Module['webcppCryptoEntries'].afterMain($0); }, boost::report_errors());
    // clang-format on
    return 0;
}
