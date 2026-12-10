// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// crypto's asynchronous calls with Cobalt (design D13; tasks.md 4.1), on every target: on
// Emscripten the browser's backend (WebCrypto) under JSPI and Asyncify, elsewhere P-256's native
// default; with exceptions on and off.
// - values: async_generate, async_sign and async_verify through cobalt::as_result, each
//   completion's error and value checked: a key pair with its public key, a 64-byte signature,
//   and a verification that succeeds.
// - error path: the verification of a changed message is invalid_signature, through as_result and,
//   with exceptions, as a boost::system::system_error from cobalt::use_op.
// - exceptions: the same calls awaited with cobalt::use_op alone, where the build has exceptions.
// - cancellation (the browser): cobalt::race of an async_sign against a timer of no duration,
//   WebCrypto's settlements held back until the race ended: the timer wins and the sign, cancelled,
//   completes with operation_aborted (checked where the build has exceptions, the sign in a
//   promise); and in every build a sign whose handler's slot is emitted, the settlement held back,
//   completes once with operation_aborted. Nothing is left in flight once the settlements go
//   through, and no key or envelope once the key is gone.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>
#ifdef __EMSCRIPTEN__
#include <webcpp/crypto/backends/browser.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"
#endif

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/steady_timer.hpp>
#include <webcpp/cobalt/main.hpp>
#include <webcpp/cobalt/op.hpp>
#include <webcpp/cobalt/promise.hpp>
#include <webcpp/cobalt/race.hpp>
#include <webcpp/cobalt/result.hpp>
#include <webcpp/cobalt/this_coro.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>
#include <boost/system/system_error.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace {

namespace cobalt = webcpp::cobalt;
namespace crypto = webcpp::crypto;

#ifdef __EMSCRIPTEN__
using backend = crypto::backends::browser;
#else
using backend = crypto::default_backend_t<crypto::families::p256>;
#endif
using keypair = crypto::curves::p256::basic_keypair<backend>;

constexpr std::array<std::uint8_t, 5> message{'h', 'e', 'l', 'l', 'o'};
constexpr std::array<std::uint8_t, 5> changed{'h', 'e', 'l', 'l', 'p'};

// GCC 14 warns that each promise below, a coroutine, frees its frame with an operator delete that
// does not pair with the operator new that made it (-Wmismatched-new-delete); the pair is
// Boost.Cobalt's own, from its promise_memory_resource_base, and GCC 15 does not warn
// (boostorg/cobalt#7).
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 14
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
#endif

/** The values: every completion's error and value, through as_result. */
cobalt::promise<void> values(cobalt::executor executor) {
    auto key =
        co_await cobalt::as_result(crypto::async_generate<keypair>(executor, cobalt::use_op));
    if (!BOOST_TEST(key.has_value())) {
        co_return;
    }
    auto const public_key = key->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        co_return;
    }
    auto signature = co_await cobalt::as_result(
        key->async_sign(executor, crypto::signing_schemes::ecdsa_sha256, message, cobalt::use_op));
    if (!BOOST_TEST(signature.has_value())) {
        co_return;
    }
    BOOST_TEST_EQ(signature->bytes().size(), 64U);
    auto const verified = co_await cobalt::as_result(crypto::async_verify(
        executor, crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::low_s_only,
        *signature, message, *public_key, cobalt::use_op));
    BOOST_TEST(verified.has_value());
    // The error path: a changed message.
    auto const refused = co_await cobalt::as_result(crypto::async_verify(
        executor, crypto::signing_schemes::ecdsa_sha256, crypto::verification_policies::low_s_only,
        *signature, changed, *public_key, cobalt::use_op));
    BOOST_TEST(!refused.has_value() && refused.error() == crypto::error::invalid_signature);
}

#ifdef __cpp_exceptions
/** The same calls with cobalt::use_op alone: values, and the error as a system_error. */
cobalt::promise<void> exceptions(cobalt::executor executor) {
    auto const key = co_await crypto::async_generate<keypair>(executor, cobalt::use_op);
    auto const signature = co_await key.async_sign(executor, crypto::signing_schemes::ecdsa_sha256,
                                                   message, cobalt::use_op);
    co_await crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, signature, message,
                                  key.public_key().value(), cobalt::use_op);
    bool thrown = false;
    try {
        co_await crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256,
                                      crypto::verification_policies::low_s_only, signature, changed,
                                      key.public_key().value(), cobalt::use_op);
    } catch (boost::system::system_error const& failure) {
        thrown = failure.code() == crypto::error::invalid_signature;
    }
    BOOST_TEST(thrown);
}
#endif

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 14
#pragma GCC diagnostic pop
#endif

#ifdef __EMSCRIPTEN__
namespace asio = webcpp::asio;

#ifdef __cpp_exceptions
/** A sign that records its completion's error. */
cobalt::promise<void> recorded_sign(cobalt::executor executor, keypair const& key,
                                    boost::system::error_code& seen) {
    auto const signature = co_await cobalt::as_result(
        key.async_sign(executor, crypto::signing_schemes::ecdsa_sha256, message, cobalt::use_op));
    seen = signature ? boost::system::error_code{} : signature.error();
}
#endif

/**
 A sign whose handler's slot, `signal`'s, is emitted while WebCrypto's settlement is held back. The
 operation keeps its state in the signal's slot until it completes: the caller keeps `signal` until
 the completion has run.
*/
void slotted_sign(cobalt::executor const& executor, keypair const& key,
                  asio::cancellation_signal& signal, std::size_t& calls,
                  boost::system::error_code& seen) {
    namespace browser = webcpp::test::crypto_browser;
    browser::hold_settlements();
    key.async_sign(
        executor, crypto::signing_schemes::ecdsa_sha256, message,
        asio::bind_cancellation_slot(signal.slot(), [&calls, &seen](boost::system::error_code code,
                                                                    auto const& /*signature*/) {
            ++calls;
            seen = code;
        }));
    signal.emit(asio::cancellation_type::terminal);
    browser::release_settlements();
}

/** Turns the loop until nothing is in flight and `done` holds. */
template <class Done>
cobalt::promise<void> settled(cobalt::executor executor, Done done) {
    namespace browser = webcpp::test::crypto_browser;
    for (int turn = 0; turn < 10000 && !(done() && browser::nothing_in_flight()); ++turn) {
        asio::steady_timer tick(executor, std::chrono::milliseconds(1));
        co_await tick.async_wait(cobalt::use_op);
    }
}

/**
 The cancellation: a sign cancelled through its handler's slot, and a sign that loses a race to a
 timer of no duration. With exceptions the racing sign runs in a promise that records its
 error; without them the race takes the sign's operation itself, since Cobalt's pinned race makes an
 exception_ptr of an interrupted promise even then (see Cobalt's core_contracts test), and the
 slotted sign alone shows its operation_aborted. Every key and envelope is dropped at the end.
*/
cobalt::promise<void> cancelled(cobalt::executor executor) {
    namespace browser = webcpp::test::crypto_browser;
    {
        auto key =
            co_await cobalt::as_result(crypto::async_generate<keypair>(executor, cobalt::use_op));
        if (!BOOST_TEST(key.has_value())) {
            co_return;
        }
        std::size_t calls = 0;
        boost::system::error_code slotted = crypto::error::invalid_state;
        {
            // The signal outlives the operation: its scope ends once the completion has run.
            asio::cancellation_signal signal;
            slotted_sign(executor, *key, signal, calls, slotted);
            co_await settled(executor, [&calls] { return calls != 0; });
        }
        BOOST_TEST_EQ(calls, 1U);
        BOOST_TEST(browser::nothing_in_flight());
        // The race needs a sign that honours its cancellation: Cobalt's race waits for the loser,
        // which a held settlement never completes. Without one the test fails here, at once.
        if (!BOOST_TEST(slotted == asio::error::operation_aborted)) {
            co_return;
        }
        browser::hold_settlements();
        asio::steady_timer timer(executor, std::chrono::milliseconds(0));
#ifdef __cpp_exceptions
        boost::system::error_code seen = crypto::error::invalid_state;
        auto const winner = co_await cobalt::race(recorded_sign(executor, *key, seen),
                                                  timer.async_wait(cobalt::use_op));
        BOOST_TEST_EQ(winner, 1U);
#else
        auto const winner =
            co_await cobalt::race(key->async_sign(executor, crypto::signing_schemes::ecdsa_sha256,
                                                  message, cobalt::use_op),
                                  timer.async_wait(cobalt::use_op));
        BOOST_TEST_EQ(winner.index(), 1U);
#endif
        browser::release_settlements();
        // The abandoned promise settles and is dropped; the loop turns until it has.
        co_await settled(executor, [] { return true; });
        BOOST_TEST(browser::nothing_in_flight());
#ifdef __cpp_exceptions
        BOOST_TEST(seen == asio::error::operation_aborted);
#endif
    }

    browser::check_tables_empty();
    browser::clear_fault();
}
#endif

}  // namespace

cobalt::main co_main([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
    // NOLINTNEXTLINE(readability-static-accessed-through-instance)
    auto const executor = co_await cobalt::this_coro::executor;
    co_await values(executor);
#ifdef __cpp_exceptions
    co_await exceptions(executor);
#endif
#ifdef __EMSCRIPTEN__
    co_await cancelled(executor);
#endif
    co_return webcpp::test::exit_status(boost::report_errors());
}
