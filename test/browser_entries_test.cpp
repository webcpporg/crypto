// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The spike's table of entries (design D5) as a test of crypto's own operations, under JSPI and
// Asyncify, with browser_entries.mjs, its post-js, as the JavaScript events. At each entry the
// synchronous forms of the four families (AES-GCM's from_key, Ed25519's, X25519's and P-256's
// from_secret, then a seal, two signatures and an agreement with what they made) either all work
// or all refuse with cannot_suspend and no WebCrypto call:
// - a static initializer before main: refused;
// - main's stack, before and after an io_context's run, and a handler of that run: they work, and
//   so do the asynchronous forms on that run;
// - a plain export called from a JavaScript event while main waits in run, and after main
//   returned: refused (the export returns cannot_suspend's value);
// - the export listed for suspension (JSPI_EXPORTS under JSPI, ccall and cwrap with {async: true}
//   under Asyncify): refused while main waits under JSPI, since main, resumed first, would unwind
//   over the export's frames on the one C stack; they work (the export returns 7) after main
//   under both;
// - with pthreads (WEBCPP_TEST_CRYPTO_BROWSER_THREADS): a main_thread_context handler, which a
//   worker posts: refused; a worker thread: refused, and the asynchronous forms work there on an
//   io_context it runs, with keys it made.
// The driver ends the test with the status of both halves.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/secret.hpp>

#include <webcpp/asio/io_context.hpp>

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
#include <webcpp/asio/browser/main_thread_context.hpp>
#include <webcpp/asio/post.hpp>

#include <atomic>
#include <thread>
#endif

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <utility>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace ed25519 = crypto::curves::ed25519;
namespace x25519 = crypto::curves::x25519;
namespace p256 = crypto::curves::p256;
namespace browser = webcpp::test::crypto_browser;
using backend = crypto::backends::browser;

using gcm256 = crypto::ciphers::gcm<crypto::ciphers::aes256<backend>>;
using tag_type = gcm256::result_type;
using ed25519_keypair = ed25519::basic_keypair<backend>;
using x25519_keypair = x25519::basic_keypair<backend>;
using p256_keypair = p256::basic_keypair<backend>;
using shared_secret = webcpp::secure::secret<32>;
constexpr auto eddsa = crypto::signing_schemes::eddsa;
constexpr auto ecdsa = crypto::signing_schemes::ecdsa_sha256;

constexpr std::array<std::uint8_t, 32> secret_bytes{
    1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
};
constexpr std::array<std::uint8_t, 12> nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
constexpr std::array<std::uint8_t, 5> message{'e', 'n', 't', 'r', 'y'};

/** What the synchronous forms gave at an entry. */
enum class verdict : unsigned char {
    /** Every one worked. */
    worked,
    /** Every one refused with cannot_suspend, and no WebCrypto call was made. */
    refused,
    /** Anything else. */
    mixed,
};

/** The value an export returns for a verdict: 7, cannot_suspend's, or -1. */
int export_value(verdict seen) {
    switch (seen) {
        case verdict::worked: return 7;
        case verdict::refused: return static_cast<int>(crypto::error::cannot_suspend);
        default: return -1;
    }
}

/** The synchronous forms of the four families, each refused or each working. */
verdict synchronous_forms() {
    int const calls_before = browser::calls();
    std::array<boost::system::error_code, 7> codes{};
    auto const code_of = [](auto const& done) {
        return done ? boost::system::error_code{} : done.error();
    };
    auto keyed = gcm256::from_key(secret_bytes);
    auto ed25519_pair = ed25519_keypair::from_secret(secret_bytes);
    auto const x25519_pair = x25519_keypair::from_secret(secret_bytes);
    auto p256_pair = p256_keypair::from_secret(secret_bytes);
    codes[0] = code_of(keyed);
    codes[1] = code_of(ed25519_pair);
    codes[2] = code_of(x25519_pair);
    codes[3] = code_of(p256_pair);
    if (keyed && ed25519_pair && x25519_pair && p256_pair) {
        auto data = message;
        codes[4] = code_of(keyed->seal(nonce, {}, data));
        codes[5] = code_of(ed25519_pair->sign(eddsa, message));
        auto const peer = p256_pair->public_key();
        codes[6] = peer ? code_of(p256_pair->agree(*peer)) : peer.error();
        BOOST_TEST(code_of(p256_pair->sign(ecdsa, message)) == codes[6]);
    }
    if (std::ranges::all_of(codes, [](auto const& code) { return !code; })) {
        return verdict::worked;
    }
    bool const refused =
        std::ranges::all_of(codes.begin(), codes.begin() + 4,
                            [](auto const& code) { return code == crypto::error::cannot_suspend; });
    return refused && browser::calls() == calls_before ? verdict::refused : verdict::mixed;
}

/** Whether the asynchronous forms of the four families work on `context`, run by the caller. */
bool asynchronous_forms(asio::io_context& context) {
    auto keyed = browser::complete<gcm256>(context, [](auto const& executor, auto handler) {
        gcm256::async_from_key(executor, secret_bytes, std::move(handler));
    });
    auto const ed25519_made =
        browser::complete<ed25519_keypair>(context, [](auto const& executor, auto handler) {
            ed25519_keypair::async_from_secret(executor, secret_bytes, std::move(handler));
        });
    auto const x25519_made =
        browser::complete<x25519_keypair>(context, [](auto const& executor, auto handler) {
            x25519_keypair::async_from_secret(executor, secret_bytes, std::move(handler));
        });
    auto const p256_made =
        browser::complete<p256_keypair>(context, [](auto const& executor, auto handler) {
            p256_keypair::async_from_secret(executor, secret_bytes, std::move(handler));
        });
    if (keyed.code || ed25519_made.code || x25519_made.code || p256_made.code) {
        return false;
    }
    auto data = message;
    auto const sealed =
        browser::complete<tag_type>(context, [&](auto const& executor, auto handler) {
            keyed.value->async_seal(executor, nonce, {}, data, std::move(handler));
        });
    auto const signed_message =
        browser::complete<ed25519::signature>(context, [&](auto const& executor, auto handler) {
            ed25519_made.value->async_sign(executor, eddsa, message, std::move(handler));
        });
    auto const peer = x25519_made.value->public_key();
    if (!peer) {
        return false;
    }
    auto const agreed =
        browser::complete<shared_secret>(context, [&](auto const& executor, auto handler) {
            x25519_made.value->async_agree(executor, *peer, std::move(handler));
        });
    auto const p256_signed =
        browser::complete<p256::ecdsa_signature>(context, [&](auto const& executor, auto handler) {
            p256_made.value->async_sign(executor, ecdsa, message, std::move(handler));
        });
    return !sealed.code && !signed_message.code && !agreed.code && !p256_signed.code;
}

/** The static initializer's entry, before main. */
struct early_entry {
    verdict seen = synchronous_forms();
};

// The case is a static initializer: an exception there ends the test, which then fails.
// NOLINTNEXTLINE(bugprone-throwing-static-initialization,cert-err58-cpp)
early_entry const early;

/** What the exports saw while main waited in run, -2 until called. */
struct observations {
    int refused_during_run = -2;
    int allowed_during_run = -2;
};

observations& observed() noexcept {
    static observations record;
    return record;
}

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
/**
 A main_thread_context handler, posted by a worker, and the worker itself: the handler's
 synchronous forms refused; the worker's refused, its asynchronous forms working on its own
 io_context. main waits in run, its stack suspended, so that the browser runs the handler.
*/
void threads(asio::io_context& context) {
    asio::browser::main_thread_context main_thread;
    std::atomic<int> handler_verdict{-1};
    std::atomic<int> worker_verdict{-1};
    std::atomic<bool> worker_asynchronous{false};
    std::atomic<bool> worker_done{false};
    std::thread worker([&] {
        asio::post(main_thread.get_executor(),
                   [&handler_verdict] { handler_verdict = static_cast<int>(synchronous_forms()); });
        worker_verdict = static_cast<int>(synchronous_forms());
        asio::io_context there;
        worker_asynchronous = asynchronous_forms(there);
        worker_done = true;
    });
    browser::run_until(context, [&] { return worker_done.load() && handler_verdict.load() >= 0; });
    worker.join();
    BOOST_TEST_EQ(handler_verdict.load(), static_cast<int>(verdict::refused));
    BOOST_TEST_EQ(worker_verdict.load(), static_cast<int>(verdict::refused));
    BOOST_TEST(worker_asynchronous.load());
}
#endif

}  // namespace

extern "C" {

/** A plain export, called by the driver from a JavaScript event. */
EMSCRIPTEN_KEEPALIVE int refused_from_event() {
    int const result = export_value(synchronous_forms());
    if (observed().refused_during_run == -2) {
        observed().refused_during_run = result;
    }
    return result;
}

/** An export listed for suspension: JSPI_EXPORTS, or ccall's {async: true} under Asyncify. */
EMSCRIPTEN_KEEPALIVE int allowed_from_event() {
    int const result = export_value(synchronous_forms());
    if (observed().allowed_during_run == -2) {
        observed().allowed_during_run = result;
    }
    return result;
}
}

int main() {
    BOOST_TEST(early.seen == verdict::refused);
    BOOST_TEST(synchronous_forms() == verdict::worked);

    // The driver calls the exports from a JavaScript event while main waits in run, its stack
    // suspended: main runs until each has been called.
    // clang-format off
    bool const jspi = EM_ASM_INT({ return Module['webcppCryptoEntries'].jspi ? 1 : 0; }) != 0;
    EM_ASM({ Module['webcppCryptoEntries'].duringRun(); });
    // clang-format on
    asio::io_context context;
    bool handled = false;
    asio::post(context, [&] {
        BOOST_TEST(synchronous_forms() == verdict::worked);
        handled = true;
    });
    BOOST_TEST(browser::run_until(context, [&] {
        return handled && observed().refused_during_run != -2 &&
               (!jspi || observed().allowed_during_run != -2);
    }));
    BOOST_TEST(asynchronous_forms(context));
    BOOST_TEST(synchronous_forms() == verdict::worked);
#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
    threads(context);
#endif

    BOOST_TEST_EQ(observed().refused_during_run, static_cast<int>(crypto::error::cannot_suspend));
    if (jspi) {
        BOOST_TEST_EQ(observed().allowed_during_run,
                      static_cast<int>(crypto::error::cannot_suspend));
    }

    // The driver checks the exports after main returned and ends the test with both halves.
    // clang-format off
    EM_ASM({ Module['webcppCryptoEntries'].afterMain($0); }, boost::report_errors());
    // clang-format on
    return 0;
}
