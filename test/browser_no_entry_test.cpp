// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A program without main (--no-entry), the usual shape of a browser library: JavaScript calls its
// exports, with browser_no_entry.mjs, its post-js, as the page. A plain export is refused
// (cannot_suspend) without a WebCrypto call; the export listed for suspension (JSPI_EXPORTS under
// JSPI, ccall's {async: true} under Asyncify) waits and returns the value. Its closure twin is
// the build whose suspension.js once named main's export where there is none, which Closure
// refuses (review 2 re-review NF1).

#include <webcpp/crypto/detail/browser/suspension.hpp>

#include "support/browser.hpp"

#include <emscripten/emscripten.h>

namespace crypto = webcpp::crypto;
namespace browser = webcpp::test::crypto_browser;

namespace {

/**
 The body of both exports: cannot_suspend's value where the stack cannot suspend, -1 when that
 refusal called WebCrypto, or the value of a waited promise.
*/
int entry(int value) {
    int const before = browser::calls();
    auto const allowed = crypto::detail::browser::require_suspension();
    if (!allowed) {
        return browser::calls() == before ? allowed.error().value() : -1;
    }
    return browser::envelope_value(crypto::detail::browser::wait(browser::timer_promise(value)));
}

}  // namespace

extern "C" {

/** A plain export, which cannot suspend. */
EMSCRIPTEN_KEEPALIVE int refused_from_event() {
    return entry(5);
}

/** An export listed for suspension. */
EMSCRIPTEN_KEEPALIVE int allowed_from_event() {
    return entry(7);
}
}
