// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// backends::browser before any algorithm (design D1, D3, D6, D8, D9): its tag and its traits, and
// the test's own operation `echo` (test/support/browser.hpp), started through webcrypto.js's
// settle, through both waits: the synchronous wait on main's stack, and async_settle on an
// io_context. Each gives the value, backend_failure for a rejection and for a synchronous throw
// (every C++ frame unwound normally), and for webcrypto.js's defects it survives (a promise that
// rejects in spite of settle, a handle without one), errc::not_supported without crypto.subtle;
// async_settle completes never inline, and a cancellation of each type completes at once with
// operation_aborted and the empty value, its envelope dropped when the promise settles. A key of
// the table is deleted by its reset; a moved-from key is invalid_state. Handles of 2^31 and above
// work, and the counter wraps from 2^32 - 1 to 1. With pthreads: a key used on another thread is
// key_on_another_thread, and an io_context another thread made and a type-erased executor over a
// thread_pool are refused with errc::invalid_argument, posted, before any WebCrypto call.

#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/browser/envelope.hpp>
#include <webcpp/crypto/detail/browser/suspension.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/supports.hpp>

#include <webcpp/asio/any_io_executor.hpp>
#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/bind_executor.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/execution/outstanding_work.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/post.hpp>
#include <webcpp/asio/prefer.hpp>
#include <webcpp/asio/strand.hpp>

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
#include <webcpp/asio/bind_allocator.hpp>
#include <webcpp/asio/executor_work_guard.hpp>
#include <webcpp/asio/thread_pool.hpp>

#include <atomic>
#include <latch>
#include <thread>
#endif

#include <boost/core/lightweight_test.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace settled = webcpp::crypto::detail::browser;
namespace browser = webcpp::test::crypto_browser;

namespace {

/** The echo's value from its envelope: its four bytes, little-endian, or the mapped error. */
boost::system::result<void> finish_echo(settled::envelope const& envelope, std::uint32_t& value) {
    if (!envelope.ok()) {
        return settled::map_error(settled::operation_kind::sign, envelope.error_name());
    }
    std::array<std::uint8_t, 4> bytes{};
    if (envelope.copy_bytes(bytes) != bytes.size()) {
        return crypto::error::backend_failure;
    }
    value = static_cast<std::uint32_t>(bytes[0]) | (static_cast<std::uint32_t>(bytes[1]) << 8U) |
            (static_cast<std::uint32_t>(bytes[2]) << 16U) |
            (static_cast<std::uint32_t>(bytes[3]) << 24U);
    return {};
}

/** The synchronous form of the echo: the one implementation, waited for on the stack. */
boost::system::result<std::uint32_t> echo_now(int value, browser::echo_mode mode) {
    if (auto const allowed = settled::require_suspension(); !allowed) {
        return allowed.error();
    }
    settled::envelope const envelope(settled::wait(browser::echo(value, mode)));
    std::uint32_t result = 0;
    if (auto const finished = finish_echo(envelope, result); !finished) {
        return finished.error();
    }
    return result;
}

/** Counts its destructions: a frame unwound normally runs it. */
struct counted {
    explicit counted(int& count) noexcept : destroyed_(&count) {}

    ~counted() { ++*destroyed_; }

    counted(counted const&) = delete;
    counted& operator=(counted const&) = delete;
    counted(counted&&) = delete;
    counted& operator=(counted&&) = delete;

private:
    int* destroyed_;
};

/** A frame with a local whose destructor counts, around the synchronous echo. */
boost::system::result<std::uint32_t> echo_in_frame(int value, browser::echo_mode mode,
                                                   int& destroyed) {
    counted const local(destroyed);
    return echo_now(value, mode);
}

/**
 The tables empty: no key, no pending promise, no envelope, no abandoned envelope, no promise
 settling.
*/
void check_tables_empty() {
    BOOST_TEST_EQ(browser::held(browser::table::keys), 0);
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
    BOOST_TEST_EQ(browser::held(browser::table::envelopes), 0);
    BOOST_TEST_EQ(browser::held(browser::table::abandoned), 0);
    BOOST_TEST_EQ(browser::held(browser::table::settling), 0);
}

/** The tag, its name, and the trait every header reads. */
void tag() {
    static_assert(crypto::backends::browser::name == "browser");
    static_assert(crypto::detail::asynchronous_backend_v<crypto::backends::browser>);
    // Secret keys enter WebCrypto (from_secret, the private decodes) and never leave it.
    static_assert(!crypto::exports_secret_keys_v<crypto::backends::browser>);
    static_assert(crypto::imports_secret_keys_v<crypto::backends::browser>);
    BOOST_TEST_EQ(crypto::backends::browser::name, "browser");
}

/** The synchronous wait: the value, a rejection, a synchronous throw, no crypto.subtle. */
void synchronous_wait() {
    // Each echo goes through settle, which counts it.
    int const before = browser::calls();
    auto const fulfilled = echo_now(0x01020304, browser::echo_mode::fulfil);
    BOOST_TEST_EQ(browser::calls(), before + 1);
    BOOST_TEST(fulfilled.has_value());
    BOOST_TEST_EQ(fulfilled.has_value() ? *fulfilled : 0U, 0x01020304U);

    int destroyed = 0;
    auto const rejected = echo_in_frame(1, browser::echo_mode::reject, destroyed);
    BOOST_TEST(rejected.error() == crypto::error::backend_failure);
    BOOST_TEST_EQ(destroyed, 1);
    auto const thrown = echo_in_frame(1, browser::echo_mode::throw_now, destroyed);
    BOOST_TEST(thrown.error() == crypto::error::backend_failure);
    BOOST_TEST_EQ(destroyed, 2);

    // A promise that rejects in spite of settle, and a handle without a promise, fail the wait;
    // no JavaScript exception crosses the C++ frames.
    for (auto const mode : {
             browser::echo_mode::raw_reject,
             browser::echo_mode::unconvertible,
             browser::echo_mode::unknown,
         }) {
        auto const failed = echo_in_frame(1, mode, destroyed);
        BOOST_TEST(failed.error() == crypto::error::backend_failure);
    }
    BOOST_TEST_EQ(destroyed, 5);

    browser::hide_subtle(true);
    auto const missing = echo_now(1, browser::echo_mode::subtle);
    browser::hide_subtle(false);
    BOOST_TEST(missing.error() == boost::system::errc::not_supported);
    // SHA-256 of one zero byte, 6e340b9c..., its first four bytes read little-endian.
    auto const present = echo_now(1, browser::echo_mode::subtle);
    BOOST_TEST(present.has_value());
    BOOST_TEST_EQ(present.has_value() ? *present : 0U, 0x9c0b346eU);
    check_tables_empty();
}

/** What an asynchronous echo completed with. */
struct completion {
    int calls = 0;
    bool after_initiation = false;
    boost::system::error_code code;
    std::uint32_t value = 0;
    // The envelopes abandoned when the handler ran: a cancelled wait's promise has not settled.
    int abandoned_at_completion = -1;
};

/**
 Starts the asynchronous echo on context's executor; `initiated` is set once the call returned, a
 bool, or an atomic where the handler runs on another thread.
*/
template <class Flag, class Token>
void start_echo(asio::io_context& context, int value, browser::echo_mode mode, completion& seen,
                Flag const& initiated, Token token) {
    settled::async_settle<std::uint32_t>(
        context.get_executor(), [value, mode] { return browser::echo(value, mode, 20); },
        finish_echo,
        asio::bind_cancellation_slot(
            token, [&seen, &initiated](boost::system::error_code code, std::uint32_t result) {
                ++seen.calls;
                seen.after_initiation = static_cast<bool>(initiated);
                seen.code = code;
                seen.value = result;
                seen.abandoned_at_completion = browser::held(browser::table::abandoned);
            }));
}

/**
 async_settle: the value, a rejection, a throw, a defect of webcrypto.js, never inline, every
 cancellation type.
*/
void asynchronous_wait() {
    asio::io_context context;
    asio::cancellation_signal unused;
    std::array<completion, 6> seen{};
    bool initiated = false;
    start_echo(context, 77, browser::echo_mode::fulfil, seen[0], initiated, unused.slot());
    start_echo(context, 1, browser::echo_mode::reject, seen[1], initiated, unused.slot());
    start_echo(context, 1, browser::echo_mode::throw_now, seen[2], initiated, unused.slot());
    start_echo(context, 1, browser::echo_mode::raw_reject, seen[3], initiated, unused.slot());
    start_echo(context, 1, browser::echo_mode::unconvertible, seen[4], initiated, unused.slot());
    start_echo(context, 1, browser::echo_mode::unknown, seen[5], initiated, unused.slot());
    initiated = true;
    context.run();  // lint-run: the test's event loop, which returns when every echo completed
    for (auto const& each : seen) {
        BOOST_TEST_EQ(each.calls, 1);
        BOOST_TEST(each.after_initiation);
    }
    BOOST_TEST(!seen[0].code);
    BOOST_TEST_EQ(seen[0].value, 77U);
    BOOST_TEST(seen[1].code == crypto::error::backend_failure);
    BOOST_TEST_EQ(seen[1].value, 0U);
    // A rejection, a throw, and the defects of webcrypto.js the waits survive.
    for (std::size_t index = 1; index < seen.size(); ++index) {
        BOOST_TEST(seen[index].code == crypto::error::backend_failure);
        BOOST_TEST_EQ(seen[index].value, 0U);
    }
    check_tables_empty();

    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context cancelled;
        asio::cancellation_signal signal;
        completion aborted;
        bool started = false;
        start_echo(cancelled, 5, browser::echo_mode::fulfil, aborted, started, signal.slot());
        started = true;
        signal.emit(type);
        // The echo's promise settles later: the loop runs until it has, so that its abandoned
        // envelope is dropped before the tables are read.
        browser::run_until(cancelled, [] { return browser::nothing_in_flight(); });
        BOOST_TEST_EQ(aborted.calls, 1);
        BOOST_TEST(aborted.code == asio::error::operation_aborted);
        BOOST_TEST_EQ(aborted.value, 0U);
        // At once (review 2 m7): the handler ran while the echo's promise was still pending.
        BOOST_TEST_EQ(aborted.abandoned_at_completion, 1);
        check_tables_empty();
    }
}

/**
 A release of a handle that names no envelope and no promise in flight (a double release) marks
 nothing abandoned, and a release of a promise no wait took drops its envelope when it settles
 (review 2 m4).
*/
void stray_releases() {
    auto const handle = settled::wait(browser::echo(5, browser::echo_mode::fulfil));
    {
        settled::envelope const once(handle);
    }
    BOOST_TEST(browser::last_value_zeroed());
    webcpp_crypto_envelope_release(static_cast<int>(handle));
    webcpp_crypto_envelope_release(0x7ffffff0);
    BOOST_TEST_EQ(browser::held(browser::table::abandoned), 0);

    int const echoes_before = browser::echoes();
    auto const untaken = browser::echo(6, browser::echo_mode::fulfil, 5);
    webcpp_crypto_envelope_release(static_cast<int>(untaken));
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
    asio::io_context later;
    browser::run_until(later, [echoes_before] {
        return browser::echoes() > echoes_before && browser::last_value_zeroed();
    });
    // The untaken handle's value settled after its release, and was dropped zeroed (review 2
    // re-review NF3).
    BOOST_TEST(browser::last_value_zeroed());
    check_tables_empty();
}

/** A key of the table: deleted by its reset; a state without a key is invalid_state. */
void key_table() {
    auto key = settled::adopt_key(browser::keep_key());
    BOOST_TEST_NE(key.handle, 0U);
    BOOST_TEST_EQ(browser::held(browser::table::keys), 1);
    BOOST_TEST(settled::require_key(key).has_value());
    settled::reset_key(key);
    BOOST_TEST_EQ(key.handle, 0U);
    BOOST_TEST_EQ(browser::held(browser::table::keys), 0);
    BOOST_TEST(settled::require_key(key).error() == crypto::error::invalid_state);
}

/**
 Handles of 2^31 and above, which C++ passes as negative ints, and the counter's wrap from
 2^32 - 1 back to 1: both waits, a key, and the tables empty after.
*/
void high_handles() {
    for (std::uint32_t const first : {0x7fffffffU, 0xffffffffU}) {
        browser::set_next_handle(first);
        auto const fulfilled = echo_now(0x0a0b0c0d, browser::echo_mode::fulfil);
        BOOST_TEST(fulfilled.has_value());
        BOOST_TEST_EQ(fulfilled.has_value() ? *fulfilled : 0U, 0x0a0b0c0dU);

        browser::set_next_handle(first);
        asio::io_context context;
        asio::cancellation_signal unused;
        completion seen;
        bool initiated = false;
        start_echo(context, 99, browser::echo_mode::fulfil, seen, initiated, unused.slot());
        initiated = true;
        context.run();  // lint-run: the test's event loop, which returns when the echo completed
        BOOST_TEST(!seen.code);
        BOOST_TEST_EQ(seen.value, 99U);

        browser::set_next_handle(first);
        auto key = settled::adopt_key(browser::keep_key());
        BOOST_TEST_EQ(key.handle, first);
        BOOST_TEST(settled::require_key(key).has_value());
        settled::reset_key(key);
        check_tables_empty();
    }
    // The wrap skips every handle a table still holds (design D6, review 2 I2): a key kept at 1
    // and alive across the wrap is never overwritten; the handle after 2^32 - 1 is 2.
    browser::set_next_handle(1);
    auto first_key = settled::adopt_key(browser::keep_key());
    BOOST_TEST_EQ(first_key.handle, 1U);
    browser::set_next_handle(0xffffffffU);
    auto last_key = settled::adopt_key(browser::keep_key());
    BOOST_TEST_EQ(last_key.handle, 0xffffffffU);
    auto wrapped_key = settled::adopt_key(browser::keep_key());
    BOOST_TEST_EQ(wrapped_key.handle, 2U);
    BOOST_TEST_EQ(browser::held(browser::table::keys), 3);
    settled::reset_key(wrapped_key);
    settled::reset_key(last_key);
    BOOST_TEST_EQ(browser::held(browser::table::keys), 1);
    settled::reset_key(first_key);
    check_tables_empty();
    browser::set_next_handle(1);
}

/**
 An operation's object result, {bytes}, is taken without a copy, as its plain bytes are: releasing
 its envelope zeroes the operation's own bytes (review 2 re-review NF4).
*/
void object_bytes_are_viewed() {
    auto const handle = settled::wait(browser::echo(9, browser::echo_mode::object_bytes));
    {
        settled::envelope const once(handle);
        BOOST_TEST(!browser::last_value_zeroed());
    }
    BOOST_TEST(browser::last_value_zeroed());
    check_tables_empty();
}

/**
 An operation whose io_context is destroyed before its promise settles (review 2 I3): the context
 destroys the handler without calling it, and the operation abandons its envelope, which is dropped,
 its bytes zeroed, when the promise settles.
*/
void context_destroyed_in_flight() {
    completion never;
    bool initiated = false;
    asio::cancellation_signal unused;
    int const echoes_before = browser::echoes();
    {
        asio::io_context doomed;
        start_echo(doomed, 3, browser::echo_mode::fulfil, never, initiated, unused.slot());
        initiated = true;
    }
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
    // Another context runs until the echo's promise has settled and its value was dropped.
    asio::io_context later;
    browser::run_until(later, [echoes_before] {
        return browser::echoes() > echoes_before && browser::last_value_zeroed();
    });
    BOOST_TEST_EQ(never.calls, 0);
    // The echo's value settled after its context was gone, and was dropped zeroed (review 2
    // re-review NF3).
    BOOST_TEST(browser::last_value_zeroed());
    check_tables_empty();
}

/** The echo through async_settle on `completion_executor`, which `context` runs: what it gave. */
template <class Executor>
completion echo_on(asio::io_context& context, Executor const& completion_executor, int value) {
    completion seen;
    settled::async_settle<std::uint32_t>(
        completion_executor,
        [value] { return browser::echo(value, browser::echo_mode::fulfil, 1); }, finish_echo,
        [&seen](boost::system::error_code code, std::uint32_t result) {
            ++seen.calls;
            seen.code = code;
            seen.value = result;
        });
    // Until the completion: an executor that tracks work keeps run from returning.
    while (seen.calls == 0) {
        context.run_one();  // lint-run: the test's event loop, one handler at a time
    }
    context.restart();
    return seen;
}

/**
 The executors async_settle accepts (review 2 I4): a concrete io_context's and a strand over it,
 and type-erased ones that hold an io_context's executor, with work tracked (another property
 bit), a strand over one, and strands nested in type-erased executors.
*/
void accepted_executors() {
    asio::io_context context;
    asio::any_io_executor const erased = context.get_executor();
    asio::any_io_executor const tracked =
        asio::prefer(context.get_executor(), asio::execution::outstanding_work_t::tracked);
    auto const erased_strand = asio::make_strand(erased);
    asio::any_io_executor const erased_over_strand = erased_strand;
    asio::any_io_executor const nested = asio::make_strand(
        asio::any_io_executor(asio::make_strand(asio::any_io_executor(asio::make_strand(erased)))));
    std::array const outcomes{
        echo_on(context, context.get_executor(), 1),
        echo_on(context, asio::make_strand(context), 2),
        echo_on(context, erased, 3),
        echo_on(context, tracked, 4),
        echo_on(context, erased_strand, 5),
        echo_on(context, erased_over_strand, 6),
        echo_on(context, nested, 7),
    };
    std::uint32_t expected = 1;
    for (auto const& seen : outcomes) {
        BOOST_TEST_EQ(seen.calls, 1);
        BOOST_TEST(!seen.code);
        BOOST_TEST_EQ(seen.value, expected);
        ++expected;
    }
    check_tables_empty();
}

/**
 The completion runs on the handler's associated executor (review 2 I4): a handler bound to a
 strand runs in it.
*/
void associated_executor() {
    asio::io_context context;
    auto const strand = asio::make_strand(context);
    int calls = 0;
    bool in_strand = false;
    settled::async_settle<std::uint32_t>(
        context.get_executor(), [] { return browser::echo(8, browser::echo_mode::fulfil, 1); },
        finish_echo,
        asio::bind_executor(strand, [&](boost::system::error_code code, std::uint32_t result) {
            ++calls;
            in_strand = strand.running_in_this_thread();
            BOOST_TEST(!code);
            BOOST_TEST_EQ(result, 8U);
        }));
    context.run();  // lint-run: the test's event loop, which returns when the echo completed
    BOOST_TEST_EQ(calls, 1);
    BOOST_TEST(in_strand);
    check_tables_empty();
}

/** Design D8's table, every operation by every error (review 2 I4). */
void error_table() {
    using kind = settled::operation_kind;
    using dom = settled::dom_error;
    boost::system::error_code const not_supported =
        make_error_code(boost::system::errc::not_supported);

    struct row {
        kind operation{};
        boost::system::error_code operation_error;
        boost::system::error_code data_error;
        // InvalidAccessError's, where it is not DataError's: verify's (a key used for what it was
        // not imported for, the library's own defect, never a signature's verdict).
        std::optional<boost::system::error_code> access_error{};
    };

    std::array const rows{
        row{
            .operation = kind::seal,
            .operation_error = crypto::error::backend_failure,
            .data_error = crypto::error::invalid_input_size,
        },
        row{
            .operation = kind::open,
            .operation_error = crypto::error::authentication_failed,
            .data_error = crypto::error::invalid_input_size,
        },
        row{
            .operation = kind::sign,
            .operation_error = crypto::error::backend_failure,
            .data_error = crypto::error::backend_failure,
        },
        row{
            .operation = kind::verify,
            .operation_error = crypto::error::invalid_signature,
            .data_error = crypto::error::invalid_signature,
            .access_error = crypto::error::backend_failure,
        },
        row{
            .operation = kind::agree_x25519,
            .operation_error = crypto::error::weak_public_key,
            .data_error = crypto::error::invalid_public_key,
        },
        row{
            .operation = kind::agree_p256,
            .operation_error = crypto::error::backend_failure,
            .data_error = crypto::error::invalid_public_key,
        },
        row{
            .operation = kind::import_key,
            .operation_error = not_supported,
            .data_error = crypto::error::invalid_key_size,
        },
        row{
            .operation = kind::import_secret,
            .operation_error = not_supported,
            .data_error = crypto::error::invalid_secret_key,
        },
        row{
            .operation = kind::generate,
            .operation_error = not_supported,
            .data_error = crypto::error::backend_failure,
        },
    };
    for (auto const& each : rows) {
        BOOST_TEST(settled::map_error(each.operation, dom::operation) == each.operation_error);
        BOOST_TEST(settled::map_error(each.operation, dom::data) == each.data_error);
        BOOST_TEST(settled::map_error(each.operation, dom::invalid_access) ==
                   each.access_error.value_or(each.data_error));
        BOOST_TEST(settled::map_error(each.operation, dom::not_supported) == not_supported);
        BOOST_TEST(settled::map_error(each.operation, dom::no_subtle) == not_supported);
        BOOST_TEST(settled::map_error(each.operation, dom::other) ==
                   crypto::error::backend_failure);
    }
}

/**
 A throw of webcrypto.js's own glue, as an allocation's RangeError (final review A, M4): settle's
 draw of a handle and its set of the pending table, in both waits; the asynchronous wait's
 Emval.toHandle; an envelope's copy into the heap, in both waits. Each fails the operation with
 backend_failure, no JavaScript exception crosses the C++ frames (ruling R2), and the tables are
 empty once the promises settled: an envelope the glue could not hand over is dropped.
*/
void glue_failures() {
    for (auto const which : {
             browser::glue::handle,
             browser::glue::pending_set,
             browser::glue::heap_set,
         }) {
        browser::glue_fault(which);
        auto const failed = echo_now(1, browser::echo_mode::fulfil);
        BOOST_TEST(!failed.has_value() && failed.error() == crypto::error::backend_failure);
    }
    for (auto const which : {
             browser::glue::handle,
             browser::glue::pending_set,
             browser::glue::to_handle,
             browser::glue::heap_set,
         }) {
        asio::io_context context;
        asio::cancellation_signal unused;
        completion seen;
        bool initiated = false;
        browser::glue_fault(which);
        start_echo(context, 9, browser::echo_mode::fulfil, seen, initiated, unused.slot());
        initiated = true;
        context.run();  // lint-run: the test's event loop, until the echo completed
        BOOST_TEST_EQ(seen.calls, 1);
        BOOST_TEST(seen.after_initiation);
        BOOST_TEST(seen.code == crypto::error::backend_failure);
        BOOST_TEST_EQ(seen.value, 0U);
        asio::io_context later;
        BOOST_TEST(browser::run_until(later, [] { return browser::nothing_in_flight(); }));
    }
    // A settled envelope the glue fails to store (fix-wave re-review, m1): a failure, and its
    // bytes, which may be a secret, zeroed at once rather than left to the collector.
    browser::glue_fault(browser::glue::envelope_set);
    auto const unstored = echo_now(5, browser::echo_mode::fulfil);
    BOOST_TEST(!unstored.has_value() && unstored.error() == crypto::error::backend_failure);
    BOOST_TEST(browser::last_value_zeroed());
    {
        asio::io_context context;
        asio::cancellation_signal unused;
        completion seen;
        bool initiated = false;
        browser::glue_fault(browser::glue::envelope_set);
        start_echo(context, 6, browser::echo_mode::fulfil, seen, initiated, unused.slot());
        initiated = true;
        context.run();  // lint-run: the test's event loop, until the echo completed
        BOOST_TEST_EQ(seen.calls, 1);
        BOOST_TEST(seen.code == crypto::error::backend_failure);
        BOOST_TEST(browser::last_value_zeroed());
    }
    check_tables_empty();
}

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
/** A key used on another thread than the one that made it; it is still usable at home. */
void key_on_another_thread() {
    auto key = settled::adopt_key(browser::keep_key());
    boost::system::error_code seen_there;
    std::thread other([&] {
        auto const there = settled::require_key(key);
        seen_there = there ? boost::system::error_code{} : there.error();
    });
    other.join();
    BOOST_TEST(seen_there == crypto::error::key_on_another_thread);
    BOOST_TEST(settled::require_key(key).has_value());
    settled::reset_key(key);
    BOOST_TEST_EQ(browser::held(browser::table::keys), 0);
}

/**
 A key whose thread was joined, used on a thread made after it (review 2 I1): the later thread can
 reuse the first one's pthread_t, but never its identity, and is refused.
*/
void key_of_a_joined_thread() {
    crypto::detail::browser_key_state key{};
    std::thread maker([&key] { key = settled::adopt_key(browser::keep_key()); });
    maker.join();
    for (int attempt = 0; attempt < 4; ++attempt) {
        boost::system::error_code seen_later;
        std::thread later([&key, &seen_later] {
            auto const there = settled::require_key(key);
            seen_later = there ? boost::system::error_code{} : there.error();
        });
        later.join();
        BOOST_TEST(seen_later == crypto::error::key_on_another_thread);
    }
}

/**
 An io_context another thread made (final review A, M3): webcpp::asio runs it only there, and the
 promise would start in this thread's realm. Refused at the initiation with invalid_argument,
 posted to that context and completed there, before any WebCrypto call: no promise, nothing copied
 into a realm the completion cannot reach, the tables empty.
*/
void context_of_another_thread() {
    std::atomic<asio::io_context*> there{nullptr};
    std::atomic<bool> completed{false};
    std::atomic<bool> released{false};
    completion seen;
    // Read by the handler on the runner, which runs its context only once the call has returned
    // and set it, so that the refusal, queued by then, cannot complete before it (an atomic, as
    // erased_pool_executor's; without the wait the order depended on when this thread yields).
    std::atomic<bool> initiated{false};
    std::thread runner([&] {
        asio::io_context context;
        auto const work = asio::make_work_guard(context);
        there = &context;
        while (!initiated) {
            std::this_thread::yield();
        }
        context.run_one_for(std::chrono::seconds(10));  // lint-run: the refusal, on this thread
        completed = true;
        while (!released) {
            std::this_thread::yield();
        }
    });
    asio::io_context home;
    BOOST_TEST(browser::run_until(home, [&there] { return there.load() != nullptr; }));
    int const calls_before = browser::calls();
    asio::cancellation_signal unused;
    start_echo(*there.load(), 77, browser::echo_mode::fulfil, seen, initiated, unused.slot());
    initiated = true;
    BOOST_TEST(browser::run_until(home, [&completed] { return completed.load(); }));
    released = true;
    runner.join();
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST_EQ(seen.calls, 1);
    BOOST_TEST(seen.after_initiation);
    BOOST_TEST(seen.code == make_error_code(boost::system::errc::invalid_argument));
    BOOST_TEST_EQ(seen.value, 0U);
    check_tables_empty();
}

/** The allocations of every counting_allocator, from any thread. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the allocators' shared count
std::atomic<int> counted_allocations{0};

/** An allocator that counts its allocations, the handler's associated allocator. */
template <class T>
struct counting_allocator {
    using value_type = T;
    counting_allocator() noexcept = default;

    template <class U>
    // NOLINTNEXTLINE(google-explicit-constructor,misc-explicit-constructor): an allocator converts
    counting_allocator(counting_allocator<U> const& /*other*/) noexcept {}

    T* allocate(std::size_t count) {
        ++counted_allocations;
        return std::allocator<T>{}.allocate(count);
    }

    void deallocate(T* pointer, std::size_t count) noexcept {
        std::allocator<T>{}.deallocate(pointer, count);
    }

    template <class U>
    bool operator==(counting_allocator<U> const& /*other*/) const noexcept {
        return true;
    }
};

/**
 The refusal of an io_context another thread made (fix-wave re-review, m5) is posted with the
 handler's associated allocator, as every other posted completion of the operation is.
*/
void refusal_keeps_the_allocator() {
    std::atomic<asio::io_context*> there{nullptr};
    std::atomic<bool> initiated{false};
    std::atomic<bool> completed{false};
    std::atomic<bool> released{false};
    std::thread runner([&] {
        asio::io_context context;
        auto const work = asio::make_work_guard(context);
        there = &context;
        while (!initiated) {
            std::this_thread::yield();
        }
        context.run_one_for(std::chrono::seconds(10));  // lint-run: the refusal, on this thread
        completed = true;
        while (!released) {
            std::this_thread::yield();
        }
    });
    asio::io_context home;
    BOOST_TEST(browser::run_until(home, [&there] { return there.load() != nullptr; }));
    completion seen;
    int const before = counted_allocations.load();
    settled::async_settle<std::uint32_t>(
        there.load()->get_executor(),
        [] { return browser::echo(1, browser::echo_mode::fulfil, 1); }, finish_echo,
        asio::bind_allocator(counting_allocator<void>{},
                             [&seen](boost::system::error_code code, std::uint32_t result) {
                                 ++seen.calls;
                                 seen.code = code;
                                 seen.value = result;
                             }));
    initiated = true;
    BOOST_TEST(browser::run_until(home, [&completed] { return completed.load(); }));
    released = true;
    runner.join();
    BOOST_TEST_EQ(seen.calls, 1);
    BOOST_TEST(seen.code == make_error_code(boost::system::errc::invalid_argument));
    BOOST_TEST_GT(counted_allocations.load(), before);
    check_tables_empty();
}

/**
 A type-erased executor over another context than an io_context (an any_io_executor over a
 thread_pool's executor): refused at run time, posted to that executor, no promise started.
 (A main_thread_context's executor is of the older model, which no type-erased executor of the
 standard model holds: it is refused at compile time, the message test
 browser_async_main_thread_context.)
*/
void erased_pool_executor() {
    // The pool's one thread waits at the gate until the call has returned, so that the refusal,
    // queued behind, cannot run before it.
    asio::thread_pool pool(1);
    std::latch gate(1);
    asio::post(pool, [&gate] { gate.wait(); });
    asio::any_io_executor const erased = pool.get_executor();
    completion seen;
    std::atomic<bool> initiated{false};
    std::atomic<bool> done{false};
    int const calls_before = browser::calls();
    settled::async_settle<std::uint32_t>(
        erased, [] { return browser::echo(1, browser::echo_mode::fulfil, 1); }, finish_echo,
        [&](boost::system::error_code code, std::uint32_t result) {
            ++seen.calls;
            seen.after_initiation = initiated.load();
            seen.code = code;
            seen.value = result;
            done = true;
        });
    initiated = true;
    gate.count_down();
    pool.join();
    BOOST_TEST(done.load());
    BOOST_TEST_EQ(seen.calls, 1);
    BOOST_TEST(seen.after_initiation);
    BOOST_TEST(seen.code == boost::system::errc::invalid_argument);
    BOOST_TEST_EQ(seen.value, 0U);
    // No promise was started (review 2 m6).
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
}
#endif

}  // namespace

int main() {
    tag();
    synchronous_wait();
    asynchronous_wait();
    key_table();
    stray_releases();
    object_bytes_are_viewed();
    high_handles();
    accepted_executors();
    associated_executor();
    error_table();
    context_destroyed_in_flight();
    glue_failures();
#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
    key_on_another_thread();
    key_of_a_joined_thread();
    context_of_another_thread();
    refusal_keeps_the_allocator();
    erased_pool_executor();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
