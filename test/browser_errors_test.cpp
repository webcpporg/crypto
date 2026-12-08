// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Design D8's table on every operation of backends::browser, each WebCrypto call made to fail
// (test/support/browser_faults.hpp) with each name the table maps (OperationError,
// NotSupportedError, DataError, InvalidAccessError) and another (a TypeError), by a rejected
// promise and by a throw before the method returns, in both waits (the synchronous member form on
// main's stack, the asynchronous one on an io_context):
// - AES-GCM: from_key (importKey), seal (encrypt) and open (decrypt), the data zeroed by every
//   failure of seal and open.
// - Ed25519: from_secret (importKey), generate (generateKey, then exportKey of the public key),
//   sign (sign), verify (verify, and the public key's importKey).
// - X25519: from_secret, generate (generateKey, exportKey), agree (deriveBits, and the peer's
//   importKey).
// - P-256: from_secret (importKey, twice), generate (the drawn scalar's importKey), sign, verify
//   (verify, importKey), agree (deriveBits, importKey).
// Each failure made its WebCrypto call, left nothing in flight, and the operation works again
// once the runtime's own SubtleCrypto is back. A runtime without crypto.subtle gives
// errc::not_supported for every operation in both waits, the data of seal and open zeroed; a
// refusal of seal's and open's inputs or key there comes first, the data untouched.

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

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace aead = crypto::secret_key_encryption::aead;
namespace ed25519 = crypto::curves::ed25519;
namespace x25519 = crypto::curves::x25519;
namespace p256 = crypto::curves::p256;
namespace browser = webcpp::test::crypto_browser;
using browser::complete;
using browser::complete_plain;
using browser::fault_kind;
using browser::fault_name;
using browser::subtle_method;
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

/** The waits a failure is checked in. */
enum class wait : unsigned char { synchronous, asynchronous };

/** What an operation gave: its error, none for a success, and whether its outputs are zero. */
struct outcome {
    boost::system::error_code code;
    bool outputs_zeroed = true;
};

/** An operation run in a wait. */
using operation = std::function<outcome(asio::io_context&, wait)>;

/** The error of each fault_name, in its order: design D8's row of an operation. */
using row = std::array<boost::system::error_code, 5>;

boost::system::error_code const not_supported = make_error_code(boost::system::errc::not_supported);
boost::system::error_code const failure = crypto::error::backend_failure;

// Design D8's rows, written out rather than computed from map_error.
row const import_key_row{
    not_supported, not_supported, crypto::error::invalid_key_size, crypto::error::invalid_key_size,
    failure,
};
row const import_secret_row{
    not_supported,
    not_supported,
    crypto::error::invalid_secret_key,
    crypto::error::invalid_secret_key,
    failure,
};
row const generate_row{not_supported, not_supported, failure, failure, failure};
row const seal_row{
    failure, not_supported, crypto::error::invalid_input_size, crypto::error::invalid_input_size,
    failure,
};
row const open_row{
    crypto::error::authentication_failed, not_supported, crypto::error::invalid_input_size,
    crypto::error::invalid_input_size,    failure,
};
row const sign_row{failure, not_supported, failure, failure, failure};
row const verify_row{
    crypto::error::invalid_signature,
    not_supported,
    crypto::error::invalid_signature,
    failure,
    failure,
};
row const agree_x25519_row{
    crypto::error::weak_public_key,    not_supported, crypto::error::invalid_public_key,
    crypto::error::invalid_public_key, failure,
};
row const agree_p256_row{
    failure, not_supported, crypto::error::invalid_public_key, crypto::error::invalid_public_key,
    failure,
};

constexpr std::array<std::string_view, 5> name_texts{
    "OperationError",      // fault_name::operation
    "NotSupportedError",   // fault_name::not_supported
    "DataError",           // fault_name::data
    "InvalidAccessError",  // fault_name::invalid_access
    "TypeError",           // fault_name::other
};

bool all_zero(std::span<std::uint8_t const> bytes) {
    return std::ranges::all_of(bytes, [](std::uint8_t byte) { return byte == 0; });
}

/** Whether a completion's value is zero: none, or every byte of the bytes it holds 0. */
template <class Value>
bool value_zero(std::optional<Value> const& value) {
    if (!value) {
        return true;
    }
    if constexpr (requires { value->bytes(); }) {
        auto const bytes = value->bytes();
        return all_zero({bytes.data(), bytes.size()});
    } else {
        return true;
    }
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

template <class Value>
boost::system::error_code code_of(boost::system::result<Value> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

/** Nothing in flight and no envelope left. */
bool settled_clean() {
    return browser::nothing_in_flight() && browser::held(browser::table::envelopes) == 0;
}

/** One case of each_fault: the operation, the failing method, its name, how it fails, the wait. */
struct fault_case {
    std::string_view what;
    subtle_method method = subtle_method::import_key;
    std::size_t name = 0;
    fault_kind kind = fault_kind::rejects;
    wait waited = wait::synchronous;
};

/**
 `run` in one fault case: the error `expected`, a call of the method, the outputs zeroed where
 `zeroes` says, nothing left in flight.
*/
void one_fault(fault_case const& on, boost::system::error_code expected, operation const& run,
               asio::io_context& context, bool zeroes) {
    browser::forget_publics();
    int const keys_before = browser::held(browser::table::keys);
    browser::set_fault(on.method, static_cast<fault_name>(on.name), on.kind);
    outcome const got = run(context, on.waited);
    int const calls = browser::faulted();
    browser::clear_fault();
    bool const right = got.code == expected;
    if (!BOOST_TEST(right) || !BOOST_TEST(calls >= 1) ||
        !BOOST_TEST(!zeroes || got.outputs_zeroed) || !BOOST_TEST(settled_clean()) ||
        !BOOST_TEST_EQ(browser::held(browser::table::keys), keys_before)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM
            << "  " << on.what << ", " << name_texts[on.name]
            << (on.kind == fault_kind::throws ? " thrown" : " rejected")
            << (on.waited == wait::synchronous ? ", synchronous" : ", asynchronous") << ": "
            << got.code.message() << ", " << calls << " calls\n";
    }
}

/**
 `run` with `method` failing by each name and each kind in each wait (one_fault); then, the
 runtime's own SubtleCrypto back, a success.
*/
void each_fault(std::string_view what, subtle_method method, row const& expected,
                operation const& run, bool zeroes = false) {
    asio::io_context context;
    for (auto const kind : {fault_kind::rejects, fault_kind::throws}) {
        for (std::size_t name = 0; name < expected.size(); ++name) {
            for (auto const waited : {wait::synchronous, wait::asynchronous}) {
                one_fault(
                    {.what = what, .method = method, .name = name, .kind = kind, .waited = waited},
                    expected[name], run, context, zeroes);
            }
        }
    }
    for (auto const waited : {wait::synchronous, wait::asynchronous}) {
        BOOST_TEST(!run(context, waited).code);
    }
}

/** One run of `without_subtle`: how crypto.subtle is missing, and the wait. */
struct missing_subtle {
    /** The operation's name, for the report. */
    std::string_view what;
    /** Whether globalThis.crypto's getter throws, rather than globalThis.crypto undefined. */
    bool throwing = false;
    /** The wait. */
    wait waited = wait::synchronous;
};

/** One run of `without_subtle`. */
void without_subtle_once(asio::io_context& context, missing_subtle const& missing,
                         operation const& run, bool zeroes) {
    browser::forget_publics();
    int const keys_before = browser::held(browser::table::keys);
    if (missing.throwing) {
        browser::throw_at_crypto();
    } else {
        browser::hide_subtle(true);
    }
    outcome const got = run(context, missing.waited);
    browser::hide_subtle(false);
    bool const held = browser::held(browser::table::keys) == keys_before;
    if (!BOOST_TEST(got.code == not_supported && (!zeroes || got.outputs_zeroed) &&
                    settled_clean() && held)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM
            << "  " << missing.what << " without crypto.subtle"
            << (missing.throwing ? " (a throwing getter)" : "")
            << (missing.waited == wait::synchronous ? ", synchronous" : ", asynchronous") << ": "
            << got.code.message() << (got.outputs_zeroed ? "" : ", outputs kept")
            << (held ? "" : ", a key left in the table") << "\n";
    }
}

/**
 `run` without crypto.subtle: not_supported in both waits, the outputs zeroed where they are; with
 globalThis.crypto undefined, and with a globalThis.crypto whose getter throws, which no
 JavaScript exception of reaches the C++ frames (ruling R2; Task 12 fix I1).
*/
void without_subtle(std::string_view what, operation const& run, bool zeroes = false) {
    asio::io_context context;
    for (auto const throwing : {false, true}) {
        for (auto const waited : {wait::synchronous, wait::asynchronous}) {
            without_subtle_once(context, {.what = what, .throwing = throwing, .waited = waited},
                                run, zeroes);
        }
    }
}

/**
 Checks that `run` gives not_supported in an insecure context (getRandomValues present,
 crypto.subtle absent), synchronous and asynchronous, before drawing a byte: a key pair's
 generation refuses before its draw (Task 12 fix m3).
*/
void without_subtle_draws_nothing(std::string_view what, operation const& run) {
    asio::io_context context;
    for (auto const waited : {wait::synchronous, wait::asynchronous}) {
        browser::forget_publics();
        browser::insecure_context();
        outcome const got = run(context, waited);
        int const drawn = browser::draws();
        browser::hide_subtle(false);
        if (!BOOST_TEST(got.code == not_supported) || !BOOST_TEST_EQ(drawn, 0) ||
            !BOOST_TEST(settled_clean())) {
            BOOST_LIGHTWEIGHT_TEST_OSTREAM
                << "  " << what << " in an insecure context"
                << (waited == wait::synchronous ? ", synchronous" : ", asynchronous") << ": "
                << got.code.message() << ", " << drawn << " draws\n";
        }
    }
}

/** An operation that makes a value of `Made`, as its code. */
template <class Made, class Synchronous, class Asynchronous>
operation making(Synchronous synchronous, Asynchronous asynchronous) {
    return [synchronous, asynchronous](asio::io_context& context, wait waited) -> outcome {
        if (waited == wait::synchronous) {
            return {code_of(synchronous())};
        }
        auto const done = complete<Made>(context, asynchronous);
        return {.code = done.code, .outputs_zeroed = value_zero(done.value)};
    };
}

/** An operation with no value, as its code. */
template <class Synchronous, class Asynchronous>
operation checking(Synchronous synchronous, Asynchronous asynchronous) {
    return [synchronous, asynchronous](asio::io_context& context, wait waited) -> outcome {
        if (waited == wait::synchronous) {
            return {code_of(synchronous())};
        }
        return {complete_plain(context, asynchronous).code};
    };
}

/** One refusal of refusals_without_subtle: the object, the nonce, the size, the expected error. */
struct refusal {
    char const* what = "";
    gcm256* aead = nullptr;
    std::vector<std::uint8_t> const* nonce_bytes = nullptr;
    bool too_long = false;
    boost::system::error_code expected;
};

/** How refusals_without_subtle's call is made: missing how, in which wait, which operation. */
struct refusal_call {
    bool throwing = false;
    wait waited = wait::synchronous;
    bool sealing = true;
};

/** Gives back the message past INT_MAX, reserved uninitialized by std::allocator. */
struct reservation_release {
    std::size_t size = 0;

    void operator()(std::uint8_t* bytes) const noexcept {
        std::allocator<std::uint8_t>{}.deallocate(bytes, size);
    }
};

/** The first and last bytes of the message past INT_MAX, which nothing else writes. */
constexpr std::uint8_t first_mark = 0xa5;
/** The last byte's mark. */
constexpr std::uint8_t last_mark = 0x5a;

/**
 One refused seal or open without crypto.subtle: its code is the refusal's and the data is left as
 it was. A message past INT_MAX is `past`, reserved and never touched but its two marked ends: a
 refusal out of order zeroes or reads it, which changes the ends, a failure of the test rather than
 a write past a buffer.
*/
void refused_once(asio::io_context& context, refusal const& refused, refusal_call const& call,
                  std::vector<std::uint8_t> const& message, std::span<std::uint8_t> past,
                  tag_type const& tag) {
    auto data = message;
    std::span<std::uint8_t> const bytes = refused.too_long ? past : std::span<std::uint8_t>(data);
    if (call.throwing) {
        browser::throw_at_crypto();
    } else {
        browser::hide_subtle(true);
    }
    boost::system::error_code code;
    if (call.waited == wait::synchronous) {
        code = call.sealing ? code_of(refused.aead->seal(*refused.nonce_bytes, {}, bytes))
                            : code_of(refused.aead->open(*refused.nonce_bytes, {}, bytes, tag));
    } else if (call.sealing) {
        code = complete<tag_type>(context, [&](auto const& executor, auto handler) {
                   refused.aead->async_seal(executor, *refused.nonce_bytes, {}, bytes,
                                            std::move(handler));
               }).code;
    } else {
        code = complete_plain(context, [&](auto const& executor, auto handler) {
                   refused.aead->async_open(executor, *refused.nonce_bytes, {}, bytes, tag,
                                            std::move(handler));
               }).code;
    }
    browser::hide_subtle(false);
    bool const untouched =
        refused.too_long ? past.front() == first_mark && past.back() == last_mark : data == message;
    past.front() = first_mark;
    past.back() = last_mark;
    if (!BOOST_TEST(code == refused.expected && untouched)) {
        BOOST_LIGHTWEIGHT_TEST_OSTREAM
            << "  AES-GCM " << (call.sealing ? "seal" : "open") << " with " << refused.what
            << " without crypto.subtle" << (call.throwing ? " (a throwing getter)" : "")
            << (call.waited == wait::synchronous ? ", synchronous" : ", asynchronous") << ": "
            << code.message() << (untouched ? "" : ", data changed") << "\n";
    }
}

/**
 A refusal of the inputs or of the key comes before the check of crypto.subtle, in both waits,
 with crypto.subtle hidden and with a getter that throws: a 0-byte nonce is invalid_nonce_size and
 a moved-from object invalid_state, the data untouched; a message whose size with the tag passes
 INT_MAX is message_too_long, its bytes never read nor zeroed (final review A, M2). Without the
 order, the asynchronous forms gave not_supported and zeroed the caller's data. The message past
 INT_MAX is reserved on the heap by std::allocator, uninitialized, its pages never touched but the
 two marked ends (the test links with memory growth to 4 GB).
*/
void refusals_without_subtle(gcm256& keyed, std::vector<std::uint8_t> const& nonce,
                             std::vector<std::uint8_t> const& message, tag_type const& tag) {
    asio::io_context context;
    auto spare = gcm256::from_key(counting(32, 8));
    if (!BOOST_TEST(spare.has_value())) {
        return;
    }
    gcm256 unkeyed = std::move(*spare);
    gcm256 const kept = std::move(unkeyed);
    static_cast<void>(kept);
    std::vector<std::uint8_t> const no_nonce;
    std::size_t const past_int = static_cast<std::size_t>(INT_MAX) - gcm256::tag_size + 1;
    std::unique_ptr<std::uint8_t, reservation_release> const reserved(
        std::allocator<std::uint8_t>{}.allocate(past_int), reservation_release{past_int});
    std::span<std::uint8_t> const past(reserved.get(), past_int);
    past.front() = first_mark;
    past.back() = last_mark;
    auto const refusals = std::to_array<refusal>({
        {
            .what = "a 0-byte nonce",
            .aead = &keyed,
            .nonce_bytes = &no_nonce,
            .expected = crypto::error::invalid_nonce_size,
        },
        {
            .what = "a moved-from object",
            .aead = &unkeyed,  // NOLINT(bugprone-use-after-move): the moved-from case refused
            .nonce_bytes = &nonce,
            .expected = crypto::error::invalid_state,
        },
        {
            .what = "a message past INT_MAX",
            .aead = &keyed,
            .nonce_bytes = &nonce,
            .too_long = true,
            .expected = crypto::error::message_too_long,
        },
    });
    for (auto const throwing : {false, true}) {
        for (auto const waited : {wait::synchronous, wait::asynchronous}) {
            for (refusal const& refused : refusals) {
                for (bool const sealing : {true, false}) {
                    refused_once(context, refused,
                                 {.throwing = throwing, .waited = waited, .sealing = sealing},
                                 message, past, tag);
                }
            }
        }
    }
}

void gcm_errors() {
    auto const key = counting(32, 7);
    auto const nonce = counting(12, 1);
    auto const message = counting(40, 3);
    auto made = gcm256::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    gcm256& keyed = *made;
    auto sealed_data = message;
    auto const sealed = keyed.seal(nonce, {}, sealed_data);
    if (!BOOST_TEST(sealed.has_value())) {
        return;
    }

    auto const from_key =
        making<gcm256>([&] { return gcm256::from_key(key); },
                       [&](auto const& executor, auto handler) {
                           gcm256::async_from_key(executor, key, std::move(handler));
                       });
    auto const seal = [&](asio::io_context& context, wait waited) -> outcome {
        auto data = message;
        if (waited == wait::synchronous) {
            auto const done = keyed.seal(nonce, {}, data);
            return {.code = code_of(done), .outputs_zeroed = all_zero(data)};
        }
        auto const done = complete<tag_type>(context, [&](auto const& executor, auto handler) {
            keyed.async_seal(executor, nonce, {}, data, std::move(handler));
        });
        return {.code = done.code, .outputs_zeroed = all_zero(data)};
    };
    auto const open = [&](asio::io_context& context, wait waited) -> outcome {
        auto data = sealed_data;
        if (waited == wait::synchronous) {
            auto const done = keyed.open(nonce, {}, data, *sealed);
            return {.code = code_of(done), .outputs_zeroed = all_zero(data)};
        }
        auto const done = complete_plain(context, [&](auto const& executor, auto handler) {
            keyed.async_open(executor, nonce, {}, data, *sealed, std::move(handler));
        });
        return {.code = done.code, .outputs_zeroed = all_zero(data)};
    };
    each_fault("AES-GCM from_key", subtle_method::import_key, import_key_row, from_key);
    each_fault("AES-GCM seal", subtle_method::encrypt, seal_row, seal, true);
    each_fault("AES-GCM open", subtle_method::decrypt, open_row, open, true);
    without_subtle("AES-GCM from_key", from_key);
    without_subtle("AES-GCM seal", seal, true);
    without_subtle("AES-GCM open", open, true);
    refusals_without_subtle(keyed, nonce, message, *sealed);
    // The free form of seal, through the same engine, zeroes the data too.
    browser::set_fault(subtle_method::encrypt, fault_name::operation, fault_kind::rejects);
    auto data = message;
    BOOST_TEST(aead::seal(keyed, nonce, {}, data).error() == failure);
    browser::clear_fault();
    BOOST_TEST(all_zero(data));
}

void ed25519_errors() {
    auto const seed = counting(32, 5);
    auto const message = counting(29, 2);
    auto made = ed25519_keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    ed25519_keypair const& key_pair = *made;
    auto const public_made = key_pair.public_key();
    auto const signature = key_pair.sign(eddsa, message);
    if (!BOOST_TEST(public_made.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    ed25519::public_key const& public_key = *public_made;

    auto const from_secret = making<ed25519_keypair>(
        [&] { return ed25519_keypair::from_secret(seed); },
        [&](auto const& executor, auto handler) {
            ed25519_keypair::async_from_secret(executor, seed, std::move(handler));
        });
    auto const generate =
        making<ed25519_keypair>([] { return ed25519_keypair::generate(); },
                                [](auto const& executor, auto handler) {
                                    ed25519_keypair::async_generate(executor, std::move(handler));
                                });
    auto const sign = making<ed25519::signature>([&] { return key_pair.sign(eddsa, message); },
                                                 [&](auto const& executor, auto handler) {
                                                     key_pair.async_sign(executor, eddsa, message,
                                                                         std::move(handler));
                                                 });
    auto const verify =
        checking([&] { return public_key.verify<backend>(eddsa, canonical, *signature, message); },
                 [&](auto const& executor, auto handler) {
                     public_key.async_verify<backend>(executor, eddsa, canonical, *signature,
                                                      message, std::move(handler));
                 });
    each_fault("Ed25519 from_secret", subtle_method::import_key, import_secret_row, from_secret);
    each_fault("Ed25519 generate", subtle_method::generate_key, generate_row, generate);
    each_fault("Ed25519 generate's export", subtle_method::export_key, generate_row, generate);
    each_fault("Ed25519 sign", subtle_method::sign, sign_row, sign, true);
    each_fault("Ed25519 verify", subtle_method::verify, verify_row, verify);
    each_fault("Ed25519 verify's import", subtle_method::import_key, verify_row, verify);
    without_subtle("Ed25519 from_secret", from_secret);
    without_subtle("Ed25519 generate", generate);
    without_subtle_draws_nothing("Ed25519 generate", generate);
    without_subtle("Ed25519 sign", sign, true);
    without_subtle("Ed25519 verify", verify);
}

/** An agreement's operation: its code, and whether the asynchronous form's secret is zero. */
template <class KeyPair, class Peer>
operation agreeing(KeyPair const& key_pair, Peer const& peer) {
    return [&key_pair, &peer](asio::io_context& context, wait waited) -> outcome {
        if (waited == wait::synchronous) {
            return {code_of(key_pair.agree(peer))};
        }
        auto const done = complete<shared_secret>(context, [&](auto const& executor, auto handler) {
            key_pair.async_agree(executor, peer, std::move(handler));
        });
        bool const zeroed = !done.code || (done.value.has_value() && all_zero(done.value->bytes()));
        return {.code = done.code, .outputs_zeroed = zeroed};
    };
}

void x25519_errors() {
    auto const seed = counting(32, 11);
    auto made = x25519_keypair::from_secret(seed);
    auto peer_pair = x25519_keypair::from_secret(counting(32, 13));
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(peer_pair.has_value())) {
        return;
    }
    x25519_keypair const& key_pair = *made;
    auto const peer_made = peer_pair->public_key();
    if (!BOOST_TEST(peer_made.has_value())) {
        return;
    }
    x25519::public_key const& peer = *peer_made;

    auto const from_secret = making<x25519_keypair>(
        [&] { return x25519_keypair::from_secret(seed); },
        [&](auto const& executor, auto handler) {
            x25519_keypair::async_from_secret(executor, seed, std::move(handler));
        });
    auto const generate =
        making<x25519_keypair>([] { return x25519_keypair::generate(); },
                               [](auto const& executor, auto handler) {
                                   x25519_keypair::async_generate(executor, std::move(handler));
                               });
    auto const agree = agreeing(key_pair, peer);
    each_fault("X25519 from_secret", subtle_method::import_key, import_secret_row, from_secret);
    each_fault("X25519 generate", subtle_method::generate_key, generate_row, generate);
    each_fault("X25519 generate's export", subtle_method::export_key, generate_row, generate);
    each_fault("X25519 agree", subtle_method::derive_bits, agree_x25519_row, agree, true);
    each_fault("X25519 agree's import", subtle_method::import_key, agree_x25519_row, agree, true);
    without_subtle("X25519 from_secret", from_secret);
    without_subtle("X25519 generate", generate);
    without_subtle_draws_nothing("X25519 generate", generate);
    without_subtle("X25519 agree", agree, true);
}

void p256_errors() {
    auto const scalar = counting(32, 17);
    auto const message = counting(23, 4);
    auto made = p256_keypair::from_secret(scalar);
    auto peer_pair = p256_keypair::from_secret(counting(32, 19));
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(peer_pair.has_value())) {
        return;
    }
    p256_keypair const& key_pair = *made;
    auto const public_key = key_pair.public_key();
    auto const peer = peer_pair->public_key();
    auto const signature = key_pair.sign(ecdsa, message);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(peer.has_value()) ||
        !BOOST_TEST(signature.has_value())) {
        return;
    }

    auto const from_secret = making<p256_keypair>([&] { return p256_keypair::from_secret(scalar); },
                                                  [&](auto const& executor, auto handler) {
                                                      p256_keypair::async_from_secret(
                                                          executor, scalar, std::move(handler));
                                                  });
    auto const generate =
        making<p256_keypair>([] { return p256_keypair::generate(); },
                             [](auto const& executor, auto handler) {
                                 p256_keypair::async_generate(executor, std::move(handler));
                             });
    auto const sign = making<p256::ecdsa_signature>(
        [&] { return key_pair.sign(ecdsa, message); },
        [&](auto const& executor, auto handler) {
            key_pair.async_sign(executor, ecdsa, message, std::move(handler));
        });
    auto const verify =
        checking([&] { return public_key->verify(ecdsa, any_s, *signature, message); },
                 [&](auto const& executor, auto handler) {
                     public_key->async_verify(executor, ecdsa, any_s, *signature, message,
                                              std::move(handler));
                 });
    auto const agree = agreeing(key_pair, *peer);
    each_fault("P-256 from_secret", subtle_method::import_key, import_secret_row, from_secret);
    each_fault("P-256 generate", subtle_method::import_key, import_secret_row, generate);
    each_fault("P-256 sign", subtle_method::sign, sign_row, sign, true);
    each_fault("P-256 verify", subtle_method::verify, verify_row, verify);
    each_fault("P-256 verify's import", subtle_method::import_key, verify_row, verify);
    each_fault("P-256 agree", subtle_method::derive_bits, agree_p256_row, agree, true);
    each_fault("P-256 agree's import", subtle_method::import_key, agree_p256_row, agree, true);
    without_subtle("P-256 from_secret", from_secret);
    without_subtle("P-256 generate", generate);
    without_subtle_draws_nothing("P-256 generate", generate);
    without_subtle("P-256 sign", sign, true);
    without_subtle("P-256 verify", verify);
    without_subtle("P-256 agree", agree, true);
}

/** Counts its destruction: a frame of the caller's, which an exception crossing it would skip. */
struct counted {
    int* destroyed;

    explicit counted(int* count) : destroyed(count) {}

    counted(counted const&) = delete;
    counted& operator=(counted const&) = delete;
    counted(counted&&) = delete;
    counted& operator=(counted&&) = delete;

    ~counted() { ++*destroyed; }
};

/** `run` in a frame of its own, with `method` made to throw before it returns a promise. */
template <class Run>
boost::system::error_code thrown_in_frame(subtle_method method, int& destroyed, Run run) {
    browser::set_fault(method, fault_name::operation, fault_kind::throws);
    boost::system::error_code code;
    {
        counted const guard(&destroyed);
        code = code_of(run());
    }
    browser::clear_fault();
    return code;
}

/**
 Review Focus 2 on real operations (final review B, m7): AES-GCM's seal, Ed25519's sign, X25519's
 agree and P-256's sign, each with its WebCrypto call throwing synchronously an OperationError,
 return their row's error (design D8) through the caller's frames, every destructor of those frames
 run (a counting guard), nothing left in flight.
*/
void destructors_on_a_throw() {
    int destroyed = 0;
    auto aead = gcm256::from_key(counting(32, 7));
    auto ed_pair = ed25519_keypair::from_secret(counting(32, 5));
    auto x_pair = x25519_keypair::from_secret(counting(32, 11));
    auto x_peer_pair = x25519_keypair::from_secret(counting(32, 13));
    auto p_pair = p256_keypair::from_secret(counting(32, 17));
    if (!BOOST_TEST(aead && ed_pair && x_pair && x_peer_pair && p_pair)) {
        return;
    }
    auto const x_peer = x_peer_pair->public_key();
    if (!BOOST_TEST(x_peer.has_value())) {
        return;
    }
    auto const nonce = counting(12, 1);
    auto const message = counting(29, 2);
    auto data = counting(40, 3);
    BOOST_TEST(thrown_in_frame(subtle_method::encrypt, destroyed,
                               [&] { return aead->seal(nonce, {}, data); }) == seal_row[0]);
    BOOST_TEST(thrown_in_frame(subtle_method::sign, destroyed,
                               [&] { return ed_pair->sign(eddsa, message); }) == sign_row[0]);
    BOOST_TEST(thrown_in_frame(subtle_method::derive_bits, destroyed,
                               [&] { return x_pair->agree(*x_peer); }) == agree_x25519_row[0]);
    BOOST_TEST(thrown_in_frame(subtle_method::sign, destroyed,
                               [&] { return p_pair->sign(ecdsa, message); }) == sign_row[0]);
    BOOST_TEST_EQ(destroyed, 4);
    BOOST_TEST(settled_clean());
}

}  // namespace

int main() {
    gcm_errors();
    ed25519_errors();
    x25519_errors();
    p256_errors();
    destructors_on_a_throw();
    return webcpp::test::exit_status(boost::report_errors());
}
