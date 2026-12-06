// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Two webcpp::crypto modules of one page (review I1; ruling R5), under JSPI and Asyncify: the
// program's post-js, browser_two_modules.mjs, loads a second instance of the same program, a module
// of its own that shares the page's WebAssembly, while the first one instantiates. The second
// instance only serves its exports. The first one, in main:
// - waits, its stack suspended, until the second instance's runtime is up;
// - calls the second instance's plain export synchronously from its own main's stack: it is
//   refused with cannot_suspend, since no activation of the second module runs, whatever the
//   first module's stack holds;
// - can still suspend itself.
// After main returned, the driver checks that the second instance's listed export waits and
// returns its value, and that WebAssembly's own functions are back whatever order the two modules
// instantiated in, and ends both instances with one status.

#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>

#include "support/browser.hpp"

#include <boost/core/lightweight_test.hpp>

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;

namespace {

/** cannot_suspend's value where the stack cannot suspend, else the value of a waited promise. */
int entry(int value) {
    if (auto const allowed = crypto::detail::browser::require_suspension(); !allowed) {
        return allowed.error().value();
    }
    return browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(value)));
}

/** Whether the other instance serves its exports. */
bool other_ready() {
    // clang-format off
    return EM_ASM_INT({ return Module['webcppCryptoTwoModules'].otherReady() ? 1 : 0; }) != 0;
    // clang-format on
}

}  // namespace

extern "C" {

/** A plain export, which the other instance calls. */
EMSCRIPTEN_KEEPALIVE int plain_export() {
    return entry(5);
}

/** An export listed for suspension: JSPI_EXPORTS, or ccall's {async: true} under Asyncify. */
EMSCRIPTEN_KEEPALIVE int listed_export() {
    return entry(7);
}
}

int main() {
    // clang-format off
    bool const second =
        EM_ASM_INT({ return Module['webcppCryptoTwoModules'].second ? 1 : 0; }) != 0;
    // clang-format on
    if (second) {
        // The second instance serves its exports until the first one ends the test.
        // clang-format off
        EM_ASM({ Module['webcppCryptoTwoModules'].ready = true; });
        // clang-format on
        emscripten_exit_with_live_runtime();
    }
    BOOST_TEST(crypto::detail::browser::require_suspension().has_value());
    int waits = 0;
    while (!other_ready() && waits < 500) {
        BOOST_TEST_EQ(entry(1), 1);
        ++waits;
    }
    BOOST_TEST_LT(waits, 500);
    // clang-format off
    BOOST_TEST_EQ(EM_ASM_INT({ return Module['webcppCryptoTwoModules'].callOtherPlain(); }),
                  static_cast<int>(crypto::error::cannot_suspend));
    // clang-format on
    BOOST_TEST_EQ(entry(3), 3);

    // The driver checks the second instance after main returned and ends the test.
    // clang-format off
    EM_ASM({ Module['webcppCryptoTwoModules'].afterMain($0); }, boost::report_errors());
    // clang-format on
    return 0;
}
