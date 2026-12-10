// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 How a synchronous form of `backends::browser` waits for WebCrypto (design D4, D5): it asks
 `require_suspension` first, which refuses with `error::cannot_suspend` where the WebAssembly stack
 cannot suspend, and then `wait`s for its operation's promise by suspending the stack, under JSPI
 or Asyncify, the variant the program's `webcpp-suspend` links.

 The two imports are crypto's JavaScript libraries: `webcpp_crypto_can_suspend` and the
 bookkeeping it reads are `src/browser/suspension.js`, `webcpp_crypto_wait` is
 `src/browser/webcrypto.js`; `/webcpp/crypto//browser` links both.
 Out of the detector's sight (ruling R6, design D5):
 - Under JSPI, a plain export (one not listed for suspension) called synchronously from JavaScript
   that C++ called, `main`'s stack below it: the detector sees `main`'s activation and answers that
   the stack can suspend, which it cannot through the JavaScript frames, and JSPI throws its
   `SuspendError`. Asyncify refuses that call: its stack of exports holds two calls from
   JavaScript.
 - Under Asyncify, a `dynCall_*` export that JavaScript other than the `invoke_*` imports calls
   above the outermost call (embind's, a program's): the `dynCall_*` exports are not counted, so
   that exception handling's `invoke_*` can unwind through them, and the call is taken for the
   outermost call's stack.
 - Under both, the microtask after a promising export (JSPI) or a counted `ccall` (Asyncify) that
   suspended and resumed returned, whose activation leaves the bookkeeping only when its promise
   settles (`src/browser/suspension.js`).
*/
#ifndef WEBCPP_CRYPTO_DETAIL_BROWSER_SUSPENSION_HPP
#define WEBCPP_CRYPTO_DETAIL_BROWSER_SUSPENSION_HPP

#ifndef __EMSCRIPTEN__
#error \
    "webcpp::crypto: backends::browser is WebCrypto in a browser or node, on Emscripten only; on this target use the family's default backend"
#else

#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

#include <cstdint>

extern "C" {
/** 1 where the current WebAssembly activation can suspend, else 0 (suspension.js). */
int webcpp_crypto_can_suspend() noexcept;
/**
 Waits for the pending promise `promise_handle` of webcrypto.js's table by suspending the stack and
 returns the handle of its envelope; the promise never rejects (webcrypto.js).
*/
int webcpp_crypto_wait(int promise_handle) noexcept;
}

namespace webcpp::crypto::detail::browser {

/**
 Whether the stack can suspend here: success on `main`'s stack after the static initializers and in
 an export listed for suspension, `error::cannot_suspend` in a static initializer, a plain export
 called from a JavaScript event, an export called while `main` or another export is suspended, a
 `main_thread_context` handler or a worker thread, and an export called from JavaScript that a
 running `main` called: under JSPI a listed one only, a plain one there being out of sight (above),
 under Asyncify any.

 Tip: the module's calls share one C stack in linear memory, which neither JSPI nor Asyncify
 switches, so an export that suspended above a suspended `main` would have its frames overwritten
 once `main` resumed first and unwound, and one called from JavaScript that `main` called would
 let `main` go on over them (ruling R16).

 @return Nothing, or `error::cannot_suspend`.
*/
[[nodiscard]] inline boost::system::result<void> require_suspension() noexcept {
    if (webcpp_crypto_can_suspend() == 0) {
        return error::cannot_suspend;
    }
    return {};
}

/**
 Waits for the pending promise `promise_handle` by suspending the stack, after
 `require_suspension` succeeded.

 @param promise_handle A handle of webcrypto.js's table of pending promises.
 @return The handle of the promise's envelope.
*/
[[nodiscard]] inline std::uint32_t wait(std::uint32_t promise_handle) noexcept {
    // 0 is no promise: webcrypto.js's glue failed to start one (final review A, M4); its
    // envelope, read from no table, is a failed one.
    if (promise_handle == 0) {
        return 0;
    }
    return static_cast<std::uint32_t>(webcpp_crypto_wait(static_cast<int>(promise_handle)));
}

}  // namespace webcpp::crypto::detail::browser

#endif

#endif
