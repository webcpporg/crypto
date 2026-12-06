// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The cancellation and the lifetime of backends::browser's keys (design D6, D9), on every
// asynchronous operation of AES-GCM, Ed25519, X25519 and P-256:
// - cancelled: each operation cancelled, by each cancellation type, completes once with
//   operation_aborted while its promise is still in flight, its outputs zero (the data, the tag,
//   the signature, the shared secret); the promise settles into nothing, a key it made dropped.
// - cancelled_then_destroyed: the same with the key's object destroyed at once after the
//   cancellation: the operation's CryptoKey stays in its closure until the promise settles, and
//   the tables end empty.
// - destroyed_in_flight: each operation on a key started, the key's object destroyed before the
//   loop runs: the operation completes with its value.
// - moved: a moved-from object refuses every operation in both waits with invalid_state, no
//   WebCrypto call; the object it was moved to works; a reset deletes the table's entry.
// - With pthreads (WEBCPP_TEST_CRYPTO_BROWSER_THREADS): on a worker, each synchronous form is
//   cannot_suspend (design D5) and each asynchronous form, on an io_context run there,
//   key_on_another_thread, no WebCrypto call; a key pair moved to the worker and back works on
//   the thread that made it.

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
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
#include <atomic>
#include <cstdlib>
#include <thread>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace ed25519 = crypto::curves::ed25519;
namespace x25519 = crypto::curves::x25519;
namespace p256 = crypto::curves::p256;
namespace browser = webcpp::test::crypto_browser;
using browser::check_tables_empty;
using backend = crypto::backends::browser;

using gcm256 = crypto::ciphers::gcm<crypto::ciphers::aes256<backend>>;
using tag_type = gcm256::result_type;
using ed25519_keypair = ed25519::basic_keypair<backend>;
using x25519_keypair = x25519::basic_keypair<backend>;
using p256_keypair = p256::basic_keypair<backend>;
using p256_public = p256::basic_public_key<backend>;
using shared_secret = webcpp::secure::secret<32>;
constexpr auto eddsa = crypto::signing_schemes::eddsa;
constexpr auto canonical = crypto::verification_policies::canonical;
constexpr auto ecdsa = crypto::signing_schemes::ecdsa_sha256;
constexpr auto any_s = crypto::verification_policies::any_s;

constexpr std::array cancellation_types{
    asio::cancellation_type::terminal,
    asio::cancellation_type::partial,
    asio::cancellation_type::total,
};

bool all_zero(std::span<std::uint8_t const> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

std::vector<std::uint8_t> counting(std::size_t size, std::uint8_t step) {
    std::vector<std::uint8_t> bytes(size);
    std::uint8_t value = step;
    for (auto& byte : bytes) {
        byte = value;
        value = static_cast<std::uint8_t>(value + step);
    }
    return bytes;
}

/** The public key of the X25519 peer the agreements use. */
auto x25519_peer_key() {
    auto const peer = x25519_keypair::from_secret(counting(32, 13));
    return peer->public_key().value();
}

/** The public key of the P-256 peer the agreements use. */
auto p256_peer_key() {
    auto const peer = p256_keypair::from_secret(counting(32, 19));
    return peer->public_key().value();
}

/** Whether a promise is in flight: pending, settling or abandoned. */
bool in_flight() {
    return !browser::nothing_in_flight();
}

/**
 Whether `Value` holds a WebCrypto key and no bytes of its own (a key pair, an AEAD): what an
 aborted operation made of it is checked through the tables once its promise settled
 (`check_tables_empty`), not through the value.
*/
template <class Value>
struct holds_only_a_key : std::false_type {};

template <class Backend>
struct holds_only_a_key<crypto::curves::ed25519::basic_keypair<Backend>> : std::true_type {};

template <class Backend>
struct holds_only_a_key<crypto::curves::x25519::basic_keypair<Backend>> : std::true_type {};

template <class Backend>
struct holds_only_a_key<crypto::curves::p256::basic_keypair<Backend>> : std::true_type {};

template <class Cipher>
struct holds_only_a_key<crypto::ciphers::gcm<Cipher>> : std::true_type {};

/**
 Whether a completion's value is zero: none, or every byte of it 0; a value that holds only a key
 is left to the tables. A value of any other type without `bytes()` does not compile.
*/
template <class Value>
bool value_zero(std::optional<Value> const& value) {
    if constexpr (std::is_same_v<Value, tag_type>) {
        return !value || all_zero({value->data(), value->size()});
    } else if constexpr (holds_only_a_key<Value>::value) {
        return true;
    } else {
        static_assert(requires { value->bytes(); }, "value_zero reads a value's bytes()");
        if (!value) {
            return true;
        }
        auto const bytes = value->bytes();
        return all_zero({bytes.data(), bytes.size()});
    }
}

/** What a cancelled operation's completion saw. */
struct aborted_completion {
    int calls = 0;
    boost::system::error_code code;
    bool in_flight_at_completion = false;
    bool value_zeroed = true;
};

/**
 `start(executor, handler)`, its handler bound to a cancellation slot, cancelled at once by
 `type`; `after_cancel` runs right after the emit (a key's object destroyed). WebCrypto's
 settlements are held back while the loop runs until the cancelled completion ran, which records
 whether a promise was in flight, then released while it runs until nothing is in flight, so
 that whether the completion came before the settlement does not hang on how many microtasks the
 runtime runs.
*/
template <class Value, class Start, class AfterCancel>
aborted_completion cancel_one(asio::cancellation_type type, Start start, AfterCancel after_cancel) {
    asio::io_context context;
    asio::cancellation_signal signal;
    aborted_completion seen;
    browser::hold_settlements();
    if constexpr (std::is_void_v<Value>) {
        start(context.get_executor(),
              asio::bind_cancellation_slot(signal.slot(), [&seen](boost::system::error_code code) {
                  ++seen.calls;
                  seen.code = code;
                  seen.in_flight_at_completion = in_flight();
              }));
    } else {
        start(context.get_executor(),
              asio::bind_cancellation_slot(
                  signal.slot(), [&seen](boost::system::error_code code, Value value) {
                      ++seen.calls;
                      seen.code = code;
                      seen.in_flight_at_completion = in_flight();
                      seen.value_zeroed = value_zero(std::optional<Value>(std::move(value)));
                  }));
    }
    signal.emit(type);
    after_cancel();
    browser::run_until(context, [&seen] { return seen.calls == 1; });
    // The promise settles once released: the loop runs until it has, so that its abandoned
    // envelope is dropped before the tables are read.
    browser::release_settlements();
    browser::run_until(context, [] { return browser::nothing_in_flight(); });
    browser::clear_fault();
    return seen;
}

/** Checks a cancellation's completion: once, operation_aborted, before the promise settled. */
bool aborted_once(std::string_view what, asio::cancellation_type type,
                  aborted_completion const& seen) {
    bool const right = seen.calls == 1 && seen.code == asio::error::operation_aborted &&
                       seen.in_flight_at_completion && seen.value_zeroed;
    if (!BOOST_TEST(right)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM
            << "  " << what << ", cancellation " << static_cast<unsigned>(type) << ": "
            << seen.calls << " calls, " << seen.code.message() << ", in flight "
            << seen.in_flight_at_completion << ", zeroed " << seen.value_zeroed << "\n";
    }
    return right;
}

/**
 An operation that makes a key (a from_key, a from_secret, a generate) cancelled by each type:
 aborted once, and the key it made dropped once its promise settled.
*/
template <class Made, class Start>
void cancelled_making(std::string_view what, Start start) {
    for (auto const type : cancellation_types) {
        aborted_completion const seen = cancel_one<Made>(type, start, [] {});
        aborted_once(what, type, seen);
        check_tables_empty();
    }
}

/**
 An operation on a key, made by `make`, cancelled by each type: aborted once with its outputs
 zero (`outputs_zero` after the run), and, `destroying`, the key's object destroyed right after
 the cancellation; the tables empty once the key is gone.
*/
template <class Value, class Make, class Start, class OutputsZero>
void cancelled_using(std::string_view what, Make make, Start start, OutputsZero outputs_zero) {
    for (bool const destroying : {false, true}) {
        for (auto const type : cancellation_types) {
            auto key = make();
            if (!BOOST_TEST(key.has_value())) {
                return;
            }
            aborted_completion const seen = cancel_one<Value>(
                type,
                [&](auto const& executor, auto handler) {
                    start(*key, executor, std::move(handler));
                },
                [&] {
                    if (destroying) {
                        key.reset();
                    }
                });
            aborted_once(what, type, seen);
            BOOST_TEST(outputs_zero());
            key.reset();
            check_tables_empty();
        }
    }
}

/**
 An operation on a key started, the key's object destroyed before the loop runs: it completes
 without an error (`succeeded` reads its outputs), the tables empty after.
*/
template <class Value, class Make, class Start, class Succeeded>
void destroyed_in_flight(std::string_view what, Make make, Start start, Succeeded succeeded) {
    asio::io_context context;
    auto key = make();
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    int calls = 0;
    boost::system::error_code seen;
    if constexpr (std::is_void_v<Value>) {
        start(*key, context.get_executor(), [&](boost::system::error_code code) {
            ++calls;
            seen = code;
        });
    } else {
        start(*key, context.get_executor(), [&](boost::system::error_code code, Value /*value*/) {
            ++calls;
            seen = code;
        });
    }
    key.reset();
    context.run();  // lint-run: the test's event loop, until the completion
    if (!BOOST_TEST_EQ(calls, 1) || !BOOST_TEST(!seen) || !BOOST_TEST(succeeded())) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM << "  " << what << " destroyed in flight: " << seen.message()
                                       << "\n";
    }
    check_tables_empty();
}

/** The inputs every test uses. */
struct inputs {
    std::vector<std::uint8_t> key = counting(32, 7);
    std::vector<std::uint8_t> nonce = counting(12, 1);
    std::vector<std::uint8_t> message = counting(40, 3);
    std::vector<std::uint8_t> ed25519_seed = counting(32, 5);
    std::vector<std::uint8_t> x25519_seed = counting(32, 11);
    std::vector<std::uint8_t> p256_scalar = counting(32, 17);
};

void cancelled() {
    inputs const in;
    // The key-making operations.
    cancelled_making<gcm256>("AES-GCM async_from_key", [&](auto const& executor, auto handler) {
        gcm256::async_from_key(executor, in.key, std::move(handler));
    });
    cancelled_making<ed25519_keypair>(
        "Ed25519 async_from_secret", [&](auto const& executor, auto handler) {
            ed25519_keypair::async_from_secret(executor, in.ed25519_seed, std::move(handler));
        });
    cancelled_making<ed25519_keypair>(
        "Ed25519 async_generate", [](auto const& executor, auto handler) {
            ed25519_keypair::async_generate(executor, std::move(handler));
        });
    cancelled_making<x25519_keypair>(
        "X25519 async_from_secret", [&](auto const& executor, auto handler) {
            x25519_keypair::async_from_secret(executor, in.x25519_seed, std::move(handler));
        });
    cancelled_making<x25519_keypair>(
        "X25519 async_generate", [](auto const& executor, auto handler) {
            x25519_keypair::async_generate(executor, std::move(handler));
        });
    cancelled_making<p256_keypair>(
        "P-256 async_from_secret", [&](auto const& executor, auto handler) {
            p256_keypair::async_from_secret(executor, in.p256_scalar, std::move(handler));
        });
    cancelled_making<p256_keypair>("P-256 async_generate", [](auto const& executor, auto handler) {
        p256_keypair::async_generate(executor, std::move(handler));
    });

    // AES-GCM's seal and open: the data and the tag zero.
    auto const make_gcm = [&] { return std::optional<gcm256>(gcm256::from_key(in.key).value()); };
    std::vector<std::uint8_t> data;
    cancelled_using<tag_type>(
        "AES-GCM async_seal", make_gcm,
        [&](gcm256& keyed, auto const& executor, auto handler) {
            data = in.message;
            keyed.async_seal(executor, in.nonce, {}, data, std::move(handler));
        },
        [&] { return all_zero(data); });
    tag_type tag{};
    std::vector<std::uint8_t> sealed = in.message;
    {
        auto keyed = gcm256::from_key(in.key);
        tag = keyed->seal(in.nonce, {}, sealed).value();
    }
    cancelled_using<void>(
        "AES-GCM async_open", make_gcm,
        [&](gcm256& keyed, auto const& executor, auto handler) {
            data = sealed;
            keyed.async_open(executor, in.nonce, {}, data, tag, std::move(handler));
        },
        [&] { return all_zero(data); });

    // Ed25519's sign and verify.
    auto const make_ed25519 = [&] {
        return std::optional<ed25519_keypair>(
            ed25519_keypair::from_secret(in.ed25519_seed).value());
    };
    auto const nothing = [] { return true; };
    cancelled_using<ed25519::signature>(
        "Ed25519 async_sign", make_ed25519,
        [&](ed25519_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_sign(executor, eddsa, in.message, std::move(handler));
        },
        nothing);
    auto const ed25519_public = make_ed25519()->public_key().value();
    auto const ed25519_signature = make_ed25519()->sign(eddsa, in.message).value();
    cancelled_using<void>(
        "Ed25519 async_verify", [&] { return std::optional<ed25519::public_key>(ed25519_public); },
        [&](ed25519::public_key const& public_key, auto const& executor, auto handler) {
            public_key.async_verify<backend>(executor, eddsa, canonical, ed25519_signature,
                                             in.message, std::move(handler));
        },
        nothing);

    // X25519's agree: the shared secret zero.
    auto const make_x25519 = [&] {
        return std::optional<x25519_keypair>(x25519_keypair::from_secret(in.x25519_seed).value());
    };
    auto const x25519_peer = x25519_peer_key();
    cancelled_using<shared_secret>(
        "X25519 async_agree", make_x25519,
        [&](x25519_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_agree(executor, x25519_peer, std::move(handler));
        },
        nothing);

    // P-256's sign, verify and agree.
    auto const make_p256 = [&] {
        return std::optional<p256_keypair>(p256_keypair::from_secret(in.p256_scalar).value());
    };
    cancelled_using<p256::ecdsa_signature>(
        "P-256 async_sign", make_p256,
        [&](p256_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_sign(executor, ecdsa, in.message, std::move(handler));
        },
        nothing);
    auto const p256_key = make_p256()->public_key().value();
    auto const p256_signature = make_p256()->sign(ecdsa, in.message).value();
    cancelled_using<void>(
        "P-256 async_verify", [&] { return std::optional<p256_public>(p256_key); },
        [&](p256_public const& public_key, auto const& executor, auto handler) {
            public_key.async_verify(executor, ecdsa, any_s, p256_signature, in.message,
                                    std::move(handler));
        },
        nothing);
    auto const p256_peer = p256_peer_key();
    cancelled_using<shared_secret>(
        "P-256 async_agree", make_p256,
        [&](p256_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_agree(executor, p256_peer, std::move(handler));
        },
        nothing);
}

void destroyed() {
    inputs const in;
    auto const make_gcm = [&] { return std::optional<gcm256>(gcm256::from_key(in.key).value()); };
    auto const make_ed25519 = [&] {
        return std::optional<ed25519_keypair>(
            ed25519_keypair::from_secret(in.ed25519_seed).value());
    };
    auto const make_x25519 = [&] {
        return std::optional<x25519_keypair>(x25519_keypair::from_secret(in.x25519_seed).value());
    };
    auto const make_p256 = [&] {
        return std::optional<p256_keypair>(p256_keypair::from_secret(in.p256_scalar).value());
    };

    // The expected outputs, from the same keys not destroyed.
    auto expected_data = in.message;
    auto const expected_tag = make_gcm()->seal(in.nonce, {}, expected_data).value();
    std::vector<std::uint8_t> data;
    destroyed_in_flight<tag_type>(
        "AES-GCM async_seal", make_gcm,
        [&](gcm256& keyed, auto const& executor, auto handler) {
            data = in.message;
            keyed.async_seal(executor, in.nonce, {}, data, std::move(handler));
        },
        [&] { return data == expected_data; });
    destroyed_in_flight<void>(
        "AES-GCM async_open", make_gcm,
        [&](gcm256& keyed, auto const& executor, auto handler) {
            data = expected_data;
            keyed.async_open(executor, in.nonce, {}, data, expected_tag, std::move(handler));
        },
        [&] { return data == in.message; });
    auto const nothing = [] { return true; };
    destroyed_in_flight<ed25519::signature>(
        "Ed25519 async_sign", make_ed25519,
        [&](ed25519_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_sign(executor, eddsa, in.message, std::move(handler));
        },
        nothing);
    auto const x25519_peer = x25519_peer_key();
    destroyed_in_flight<shared_secret>(
        "X25519 async_agree", make_x25519,
        [&](x25519_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_agree(executor, x25519_peer, std::move(handler));
        },
        nothing);
    destroyed_in_flight<p256::ecdsa_signature>(
        "P-256 async_sign", make_p256,
        [&](p256_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_sign(executor, ecdsa, in.message, std::move(handler));
        },
        nothing);
    auto const p256_peer = p256_peer_key();
    destroyed_in_flight<shared_secret>(
        "P-256 async_agree", make_p256,
        [&](p256_keypair const& key_pair, auto const& executor, auto handler) {
            key_pair.async_agree(executor, p256_peer, std::move(handler));
        },
        nothing);
}

/** A moved-from object's error in both waits, and no WebCrypto call made. */
template <class Value, class Synchronous, class Start>
void refused_moved(std::string_view what, Synchronous synchronous, Start start) {
    asio::io_context context;
    int const calls_before = browser::calls();
    auto const now = synchronous();
    boost::system::error_code later;
    if constexpr (std::is_void_v<Value>) {
        later = browser::complete_plain(context, start).code;
    } else {
        later = browser::complete<Value>(context, start).code;
    }
    if (!BOOST_TEST(!now && now.error() == crypto::error::invalid_state) ||
        !BOOST_TEST(later == crypto::error::invalid_state) ||
        !BOOST_TEST_EQ(browser::calls(), calls_before)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM << "  " << what << " moved from\n";
    }
}

// NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the moved-from objects
void moved() {
    inputs const in;
    int const keys_before = browser::held(browser::table::keys);

    auto gcm_from = gcm256::from_key(in.key).value();
    gcm256 gcm_to = std::move(gcm_from);
    auto data = in.message;
    refused_moved<tag_type>(
        "AES-GCM seal", [&] { return gcm_from.seal(in.nonce, {}, data); },
        [&](auto const& executor, auto handler) {
            gcm_from.async_seal(executor, in.nonce, {}, data, std::move(handler));
        });
    BOOST_TEST(data == in.message);
    BOOST_TEST(gcm_to.seal(in.nonce, {}, data).has_value());

    auto ed25519_from = ed25519_keypair::from_secret(in.ed25519_seed).value();
    ed25519_keypair const ed25519_to = std::move(ed25519_from);
    refused_moved<ed25519::signature>(
        "Ed25519 sign", [&] { return ed25519_from.sign(eddsa, in.message); },
        [&](auto const& executor, auto handler) {
            ed25519_from.async_sign(executor, eddsa, in.message, std::move(handler));
        });
    BOOST_TEST(ed25519_to.sign(eddsa, in.message).has_value());

    auto const x25519_peer = x25519_peer_key();
    auto x25519_from = x25519_keypair::from_secret(in.x25519_seed).value();
    x25519_keypair const x25519_to = std::move(x25519_from);
    refused_moved<shared_secret>(
        "X25519 agree", [&] { return x25519_from.agree(x25519_peer); },
        [&](auto const& executor, auto handler) {
            x25519_from.async_agree(executor, x25519_peer, std::move(handler));
        });
    BOOST_TEST(x25519_to.agree(x25519_peer).has_value());

    auto const p256_peer = p256_peer_key();
    auto p256_from = p256_keypair::from_secret(in.p256_scalar).value();
    p256_keypair p256_to = std::move(p256_from);
    refused_moved<p256::ecdsa_signature>(
        "P-256 sign", [&] { return p256_from.sign(ecdsa, in.message); },
        [&](auto const& executor, auto handler) {
            p256_from.async_sign(executor, ecdsa, in.message, std::move(handler));
        });
    refused_moved<shared_secret>(
        "P-256 agree", [&] { return p256_from.agree(p256_peer); },
        [&](auto const& executor, auto handler) {
            p256_from.async_agree(executor, p256_peer, std::move(handler));
        });
    BOOST_TEST(p256_to.sign(ecdsa, in.message).has_value());
    BOOST_TEST(p256_to.agree(p256_peer).has_value());

    // Each key one entry of the table; a key's destruction deletes its own.
    BOOST_TEST_EQ(browser::held(browser::table::keys), keys_before + 4);
    {
        gcm256 const gone = std::move(gcm_to);
    }
    BOOST_TEST_EQ(browser::held(browser::table::keys), keys_before + 3);
    {
        p256_keypair const gone = std::move(p256_to);
    }
    BOOST_TEST_EQ(browser::held(browser::table::keys), keys_before + 2);
}

// NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)

#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
/** What a worker saw of a key made on main's thread. */
struct seen_on_worker {
    boost::system::error_code synchronous;
    boost::system::error_code asynchronous;
    int calls_before = 0;
    int calls_after = 0;
};

/**
 Joins `worker` once `done` holds, main's thread running an io_context until then, so that main
 never blocks in join while the worker's waits need main's event loop; a worker that has not
 finished within run_until's bound fails the test at once rather than hanging it.

 @param worker The worker. @param done Set by the worker as its last step.
*/
void join_when_done(std::thread& worker, std::atomic<bool> const& done) {
    asio::io_context context;
    if (!BOOST_TEST(browser::run_until(context, [&done] { return done.load(); }))) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM << "  the worker did not finish\n";
        std::abort();
    }
    worker.join();
}

/**
 `synchronous()` and `start(executor, handler)` on a worker, with an io_context run there: the
 first cannot_suspend, the second key_on_another_thread, no WebCrypto call.
*/
template <class Value, class Synchronous, class Start>
void on_worker(std::string_view what, Synchronous synchronous, Start start) {
    seen_on_worker seen;
    std::atomic<bool> done{false};
    std::thread worker([&] {
        seen.calls_before = browser::calls();
        auto const now = synchronous();
        seen.synchronous = now ? boost::system::error_code{} : now.error();
        asio::io_context context;
        if constexpr (std::is_void_v<Value>) {
            start(context.get_executor(),
                  [&seen](boost::system::error_code code) { seen.asynchronous = code; });
        } else {
            start(context.get_executor(), [&seen](boost::system::error_code code, Value /*value*/) {
                seen.asynchronous = code;
            });
        }
        context.run();  // lint-run: the worker's loop, until the refusal completes
        seen.calls_after = browser::calls();
        done = true;
    });
    join_when_done(worker, done);
    if (!BOOST_TEST(seen.synchronous == crypto::error::cannot_suspend) ||
        !BOOST_TEST(seen.asynchronous == crypto::error::key_on_another_thread) ||
        !BOOST_TEST_EQ(seen.calls_after, seen.calls_before)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM << "  " << what
                                       << " on a worker: " << seen.synchronous.message() << ", "
                                       << seen.asynchronous.message() << "\n";
    }
}

void another_thread() {
    inputs const in;
    auto keyed = gcm256::from_key(in.key).value();
    auto data = in.message;
    on_worker<tag_type>(
        "AES-GCM seal", [&] { return keyed.seal(in.nonce, {}, data); },
        [&](auto const& executor, auto handler) {
            keyed.async_seal(executor, in.nonce, {}, data, std::move(handler));
        });
    BOOST_TEST(data == in.message);

    auto const ed25519_pair = ed25519_keypair::from_secret(in.ed25519_seed).value();
    on_worker<ed25519::signature>(
        "Ed25519 sign", [&] { return ed25519_pair.sign(eddsa, in.message); },
        [&](auto const& executor, auto handler) {
            ed25519_pair.async_sign(executor, eddsa, in.message, std::move(handler));
        });

    auto const x25519_peer = x25519_peer_key();
    auto const x25519_pair = x25519_keypair::from_secret(in.x25519_seed).value();
    on_worker<shared_secret>(
        "X25519 agree", [&] { return x25519_pair.agree(x25519_peer); },
        [&](auto const& executor, auto handler) {
            x25519_pair.async_agree(executor, x25519_peer, std::move(handler));
        });

    auto const p256_peer = p256_peer_key();
    auto p256_pair = p256_keypair::from_secret(in.p256_scalar).value();
    on_worker<p256::ecdsa_signature>(
        "P-256 sign", [&] { return p256_pair.sign(ecdsa, in.message); },
        [&](auto const& executor, auto handler) {
            p256_pair.async_sign(executor, ecdsa, in.message, std::move(handler));
        });
    on_worker<shared_secret>(
        "P-256 agree", [&] { return p256_pair.agree(p256_peer); },
        [&](auto const& executor, auto handler) {
            p256_pair.async_agree(executor, p256_peer, std::move(handler));
        });

    // A key pair moved to the worker and back works on the thread that made it.
    std::optional<p256_keypair> travelled;
    std::atomic<bool> back{false};
    std::thread worker([&] {
        p256_keypair there = std::move(p256_pair);
        travelled.emplace(std::move(there));
        back = true;
    });
    join_when_done(worker, back);
    BOOST_TEST(travelled->sign(ecdsa, in.message).has_value());
    BOOST_TEST(travelled->agree(p256_peer).has_value());
}

/**
 A key pair made on main's thread, moved to a worker and destroyed there: the worker cannot reach
 main's realm, so main's table keeps its entries (two for P-256, R9) until the realm ends, and
 nothing calls WebCrypto on either thread. Returns the entries left behind.
*/
int destroyed_on_another_thread() {
    inputs const in;
    int const keys_before = browser::held(browser::table::keys);
    auto made = p256_keypair::from_secret(in.p256_scalar);
    if (!BOOST_TEST(made.has_value())) {
        return 0;
    }
    int const keys_made = browser::held(browser::table::keys);
    int const calls_before = browser::calls();
    std::atomic<int> worker_calls{-1};
    std::atomic<bool> done{false};
    std::thread worker([&] {
        int const before = browser::calls();
        {
            p256_keypair const there = std::move(*made);
        }
        worker_calls = browser::calls() - before;
        done = true;
    });
    join_when_done(worker, done);
    BOOST_TEST_EQ(worker_calls.load(), 0);
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST_EQ(browser::held(browser::table::keys), keys_made);
    return keys_made - keys_before;
}
#endif

}  // namespace

int main() {
    cancelled();
    destroyed();
    moved();
#ifdef WEBCPP_TEST_CRYPTO_BROWSER_THREADS
    another_thread();
    int const left_behind = destroyed_on_another_thread();
    BOOST_TEST(left_behind > 0);
    BOOST_TEST_EQ(browser::held(browser::table::keys), left_behind);
    BOOST_TEST_EQ(browser::held(browser::table::pending), 0);
    BOOST_TEST_EQ(browser::held(browser::table::envelopes), 0);
    BOOST_TEST_EQ(browser::held(browser::table::abandoned), 0);
    BOOST_TEST_EQ(browser::held(browser::table::settling), 0);
#else
    check_tables_empty();
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
