// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// HPKE's asynchronous forms (design D8) on synchronous backends: X25519 with ChaCha20-Poly1305 on
// libsodium, and P-256 with AES-128-GCM on BearSSL. Each runs the synchronous call when the
// operation is initiated and completes through a post, never inside the call.
// - In a coroutine (the specification's case): hpke::async_begin_sending, then the sender's
//   async_seal, then hpke::async_begin_receiving and the recipient's async_open, member and free;
//   the single-shot async_seal and async_open, member and free, in every mode; and
//   async_derive_from_seed, member and free, gives derive_from_seed's key pair.
// - The asynchronous seal on a context set up through the test seam with an ephemeral seed gives
//   the ciphertext the synchronous seal gives on a second context with the same seed.
// - never_inline: a callback's flag is unset when the asynchronous call returns and set after the
//   context runs, for a setup, a context's seal and a single-shot open.
// - Errors: a short seed completes with invalid_input_size and an empty key pair; a changed
//   ciphertext with authentication_failed; a setup with a short pre-shared key with
//   invalid_key_size and an empty context, which refuses with invalid_state.
// - Composed (design D11) on the opaque backend that completes by itself, for the key pairs, with
//   ChaCha20-Poly1305 on libsodium and AES-128-GCM on BearSSL: the recipient made by
//   async_generate, then the setups, contexts and single-shot calls in every mode round trip, and
//   a cancellation of a setup completes once with operation_aborted and an empty context.

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/test/exit_status.hpp>

#include "backends/opaque.hpp"

#include <webcpp/asio/as_tuple.hpp>
#include <webcpp/asio/awaitable.hpp>
#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/co_spawn.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/this_coro.hpp>
#include <webcpp/asio/use_awaitable.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace hpke = crypto::public_key_encryption::hpke;
using access = crypto::detail::hpke_access;

/** X25519 with ChaCha20-Poly1305, wholly on libsodium. */
using sodium_suite =
    hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                hpke::cipher::chacha20_poly1305, crypto::backends::sodium>;
/** P-256 with AES-128-GCM, wholly on BearSSL. */
using bearssl_suite =
    hpke::suite<hpke::key_encapsulation::p256_hkdf_sha256, hpke::key_derivation::hkdf_sha512,
                hpke::cipher::aes128_gcm, crypto::backends::bearssl>;

/** X25519 on the opaque backend that completes by itself, ChaCha20-Poly1305 on libsodium. */
using opaque_x25519_suite = hpke::suite<
    hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
    hpke::cipher::chacha20_poly1305,
    hpke::backends<webcpp::test::opaque_backend::opaque_async, crypto::backends::sodium>>;
/** P-256 on the opaque backend that completes by itself, AES-128-GCM on BearSSL. */
using opaque_p256_suite = hpke::suite<
    hpke::key_encapsulation::p256_hkdf_sha256, hpke::key_derivation::hkdf_sha512,
    hpke::cipher::aes128_gcm,
    hpke::backends<webcpp::test::opaque_backend::opaque_async, crypto::backends::bearssl>>;

/**
 * The bytes of a text, at compile time.
 *
 * @param text A string literal.
 * @return Its bytes without the terminating zero.
 */
template <std::size_t N>
// NOLINTNEXTLINE(modernize-avoid-c-arrays): a string literal's array keeps its length in its type
consteval std::array<std::uint8_t, N - 1> text_bytes(char const (&text)[N]) {
    std::array<std::uint8_t, N - 1> bytes{};
    for (std::size_t index = 0; index + 1 < N; ++index) {
        bytes[index] = static_cast<std::uint8_t>(text[index]);
    }
    return bytes;
}

/** 32 bytes of one value, at compile time. */
consteval std::array<std::uint8_t, 32> filled(std::uint8_t value) {
    std::array<std::uint8_t, 32> bytes{};
    bytes.fill(value);
    return bytes;
}

constexpr auto test_info = text_bytes("asynchronous HPKE");
constexpr auto test_associated_data = text_bytes("associated");
constexpr auto test_plaintext = text_bytes("a message sealed asynchronously");
constexpr auto test_psk_key = filled(0x24);
constexpr auto test_psk_id = text_bytes("id");
constexpr auto test_recipient_seed = filled(0x11);
constexpr auto test_sender_seed = filled(0x22);

/** The contexts, set up, sealed and opened in a coroutine, member and free. */
template <class Suite>
asio::awaitable<void> contexts_round_trip() {
    auto const executor = co_await asio::this_coro::executor;
    auto const recipient = co_await hpke::async_derive_from_seed<Suite>(
        executor, test_recipient_seed, asio::use_awaitable);
    auto const derived = Suite::derive_from_seed(test_recipient_seed);
    BOOST_TEST(derived.has_value() && *recipient.public_key() == *derived->public_key());
    auto const member_derived =
        co_await Suite::async_derive_from_seed(executor, test_recipient_seed, asio::use_awaitable);
    BOOST_TEST(*member_derived.public_key() == *derived->public_key());
    auto const recipient_public_key = *recipient.public_key();

    auto sender = co_await hpke::async_begin_sending<Suite>(executor, recipient_public_key,
                                                            test_info, asio::use_awaitable);
    std::vector<std::uint8_t> ciphertext(test_plaintext.size() + Suite::tag_size);
    co_await sender.async_seal(executor, test_associated_data, test_plaintext, ciphertext,
                               asio::use_awaitable);
    std::vector<std::uint8_t> second(test_plaintext.size() + Suite::tag_size);
    co_await hpke::async_seal(executor, sender, test_associated_data, test_plaintext, second,
                              asio::use_awaitable);
    auto receiver = co_await Suite::async_begin_receiving(
        executor, sender.encapsulated_key(), recipient, test_info, asio::use_awaitable);
    std::vector<std::uint8_t> opened(test_plaintext.size());
    co_await receiver.async_open(executor, test_associated_data, ciphertext, opened,
                                 asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));
    co_await hpke::async_open(executor, receiver, test_associated_data, second, opened,
                              asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));
    auto const sent_secret = sender.template export_secret<32>(test_info);
    auto const received_secret = receiver.template export_secret<32>(test_info);
    BOOST_TEST(sent_secret.has_value() && received_secret.has_value() &&
               std::ranges::equal(sent_secret->bytes(), received_secret->bytes()));
}

/** The single-shot calls in every mode, member and free. */
template <class Suite>
asio::awaitable<void> single_shot_round_trip() {
    auto const executor = co_await asio::this_coro::executor;
    auto const recipient = Suite::derive_from_seed(test_recipient_seed);
    auto const sender = Suite::derive_from_seed(test_sender_seed);
    if (!BOOST_TEST(recipient.has_value() && sender.has_value())) {
        co_return;
    }
    auto const recipient_public_key = *recipient->public_key();
    auto const sender_public_key = *sender->public_key();
    hpke::pre_shared_key const pre_shared_key{.key = test_psk_key, .id = test_psk_id};
    std::vector<std::uint8_t> ciphertext(test_plaintext.size() + Suite::tag_size);
    std::vector<std::uint8_t> opened(test_plaintext.size());

    auto key = co_await hpke::async_seal<Suite>(executor, recipient_public_key, test_info,
                                                test_associated_data, test_plaintext, ciphertext,
                                                asio::use_awaitable);
    co_await hpke::async_open<Suite>(executor, key, *recipient, test_info, test_associated_data,
                                     ciphertext, opened, asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));

    key =
        co_await Suite::async_seal(executor, recipient_public_key, test_info, test_associated_data,
                                   test_plaintext, ciphertext, pre_shared_key, asio::use_awaitable);
    co_await Suite::async_open(executor, key, *recipient, test_info, test_associated_data,
                               ciphertext, opened, pre_shared_key, asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));

    key =
        co_await Suite::async_seal(executor, recipient_public_key, test_info, test_associated_data,
                                   test_plaintext, ciphertext, *sender, asio::use_awaitable);
    co_await Suite::async_open(executor, key, *recipient, test_info, test_associated_data,
                               ciphertext, opened, sender_public_key, asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));

    key = co_await hpke::async_seal<Suite>(executor, recipient_public_key, test_info,
                                           test_associated_data, test_plaintext, ciphertext,
                                           pre_shared_key, *sender, asio::use_awaitable);
    co_await hpke::async_open<Suite>(executor, key, *recipient, test_info, test_associated_data,
                                     ciphertext, opened, pre_shared_key, sender_public_key,
                                     asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));

    // The receiving setup in auth_psk mode, then a changed ciphertext refused.
    auto receiver = co_await hpke::async_begin_receiving<Suite>(
        executor, key, *recipient, test_info, pre_shared_key, sender_public_key,
        asio::use_awaitable);
    ciphertext.back() ^= 0x01U;
    auto const [code] = co_await receiver.async_open(executor, test_associated_data, ciphertext,
                                                     opened, asio::as_tuple(asio::use_awaitable));
    BOOST_TEST(code == crypto::error::authentication_failed);
}

/**
 * The composed operations on a suite whose key pairs complete by themselves: the recipient and the
 * sender made by async_generate, then every mode's setups, contexts and single-shot calls.
 */
template <class Suite>
asio::awaitable<void> composed_round_trip() {
    using keypair = Suite::recipient_keypair_type;
    auto const executor = co_await asio::this_coro::executor;
    auto const recipient = co_await crypto::async_generate<keypair>(executor, asio::use_awaitable);
    auto const sender_keys =
        co_await crypto::async_generate<keypair>(executor, asio::use_awaitable);
    auto const recipient_public_key = *recipient.public_key();
    auto const sender_public_key = *sender_keys.public_key();
    hpke::pre_shared_key const pre_shared_key{.key = test_psk_key, .id = test_psk_id};

    auto sender = co_await hpke::async_begin_sending<Suite>(executor, recipient_public_key,
                                                            test_info, asio::use_awaitable);
    std::vector<std::uint8_t> ciphertext(test_plaintext.size() + Suite::tag_size);
    co_await sender.async_seal(executor, test_associated_data, test_plaintext, ciphertext,
                               asio::use_awaitable);
    auto receiver = co_await Suite::async_begin_receiving(
        executor, sender.encapsulated_key(), recipient, test_info, asio::use_awaitable);
    std::vector<std::uint8_t> opened(test_plaintext.size());
    co_await receiver.async_open(executor, test_associated_data, ciphertext, opened,
                                 asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));
    auto const sent_secret = sender.template export_secret<32>(test_info);
    auto const received_secret = receiver.template export_secret<32>(test_info);
    BOOST_TEST(sent_secret.has_value() && received_secret.has_value() &&
               std::ranges::equal(sent_secret->bytes(), received_secret->bytes()));

    auto key = co_await hpke::async_seal<Suite>(executor, recipient_public_key, test_info,
                                                test_associated_data, test_plaintext, ciphertext,
                                                pre_shared_key, sender_keys, asio::use_awaitable);
    std::ranges::fill(opened, std::uint8_t{0});
    co_await hpke::async_open<Suite>(executor, key, recipient, test_info, test_associated_data,
                                     ciphertext, opened, pre_shared_key, sender_public_key,
                                     asio::use_awaitable);
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));

    key =
        co_await Suite::async_seal(executor, recipient_public_key, test_info, test_associated_data,
                                   test_plaintext, ciphertext, sender_keys, asio::use_awaitable);
    ciphertext.back() ^= 0x01U;
    auto const [code] = co_await Suite::async_open(
        executor, key, recipient, test_info, test_associated_data, ciphertext, opened,
        sender_public_key, asio::as_tuple(asio::use_awaitable));
    BOOST_TEST(code == crypto::error::authentication_failed);
    BOOST_TEST(std::ranges::all_of(opened, [](std::uint8_t byte) { return byte == 0; }));
}

/**
 * A composed setup cancelled at once completes once with operation_aborted and an empty context,
 * for each cancellation type.
 */
template <class Suite>
void composed_cancelled(asio::io_context& context) {
    using keypair = Suite::recipient_keypair_type;
    std::optional<keypair> recipient;
    crypto::async_generate<keypair>(context.get_executor(),
                                    [&recipient](boost::system::error_code code, keypair made) {
                                        BOOST_TEST(!code);
                                        recipient.emplace(std::move(made));
                                    });
    context.restart();
    context.run();  // lint-run: the test's event loop
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::cancellation_signal signal;
        int calls = 0;
        boost::system::error_code seen;
        bool empty = false;
        hpke::async_begin_sending<Suite>(
            context.get_executor(), *recipient->public_key(), std::span(test_info),
            asio::bind_cancellation_slot(signal.slot(), [&](boost::system::error_code code,
                                                            Suite::sender_context_type made) {
                ++calls;
                seen = code;
                std::vector<std::uint8_t> output(1 + Suite::tag_size);
                empty =
                    made.seal({}, std::span<std::uint8_t const>(test_plaintext).first(1), output)
                        .error() == crypto::error::invalid_state;
            }));
        signal.emit(type);
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(calls, 1);
        BOOST_TEST(seen == asio::error::operation_aborted);
        BOOST_TEST(empty);
    }
}

/** Runs a coroutine to its end on the context, which it must reach without an exception. */
void run_coroutine(asio::io_context& context, asio::awaitable<void> coroutine) {
    bool finished = false;
    asio::co_spawn(context, std::move(coroutine), [&finished](std::exception_ptr const& failure) {
        BOOST_TEST(!failure);
        finished = true;
    });
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(finished);
}

/** The asynchronous seal gives the synchronous seal's ciphertext for the same ephemeral seed. */
template <class Suite>
void same_as_synchronous(asio::io_context& context) {
    auto const recipient = Suite::derive_from_seed(test_recipient_seed);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    std::vector<std::uint8_t> const ephemeral_seed(32, 0x33);
    auto asynchronous_sender = access::begin_sending_with_ephemeral_seed<Suite>(
        ephemeral_seed, *recipient->public_key(), test_info, nullptr, nullptr);
    auto synchronous_sender = access::begin_sending_with_ephemeral_seed<Suite>(
        ephemeral_seed, *recipient->public_key(), test_info, nullptr, nullptr);
    if (!BOOST_TEST(asynchronous_sender.has_value() && synchronous_sender.has_value())) {
        return;
    }
    std::vector<std::uint8_t> asynchronous_ciphertext(test_plaintext.size() + Suite::tag_size);
    std::vector<std::uint8_t> synchronous_ciphertext(test_plaintext.size() + Suite::tag_size);
    boost::system::error_code completed = crypto::error::invalid_state;
    asynchronous_sender->async_seal(
        context.get_executor(), test_associated_data, test_plaintext, asynchronous_ciphertext,
        [&completed](boost::system::error_code code) { completed = code; });
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(!completed);
    BOOST_TEST(
        synchronous_sender->seal(test_associated_data, test_plaintext, synchronous_ciphertext)
            .has_value());
    BOOST_TEST(asynchronous_ciphertext == synchronous_ciphertext);
}

/** A flag a callback sets: unset when the initiating call returns, set once the context runs. */
template <class Start>
void check_never_inline(asio::io_context& context, Start start) {
    bool called = false;
    start([&called](auto&&...) { called = true; });
    BOOST_TEST(!called);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(called);
}

template <class Suite>
void never_inline(asio::io_context& context) {
    auto const executor = context.get_executor();
    auto const recipient = Suite::derive_from_seed(test_recipient_seed);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    auto const recipient_public_key = *recipient->public_key();
    check_never_inline(context, [&](auto handler) {
        Suite::async_begin_sending(executor, recipient_public_key, test_info, handler);
    });
    auto sender = Suite::begin_sending(recipient_public_key, test_info);
    if (!BOOST_TEST(sender.has_value())) {
        return;
    }
    std::vector<std::uint8_t> ciphertext(test_plaintext.size() + Suite::tag_size);
    check_never_inline(context, [&](auto handler) {
        sender->async_seal(executor, test_associated_data, test_plaintext, ciphertext, handler);
    });
    std::vector<std::uint8_t> opened(test_plaintext.size());
    check_never_inline(context, [&](auto handler) {
        hpke::async_open<Suite>(executor, sender->encapsulated_key(), *recipient, test_info,
                                test_associated_data, ciphertext, opened, handler);
    });
    BOOST_TEST(std::ranges::equal(opened, test_plaintext));
}

/** Errors complete with their code and the empty value. */
template <class Suite>
void errors(asio::io_context& context) {
    auto const executor = context.get_executor();
    std::vector<std::uint8_t> const short_seed(31);
    boost::system::error_code seed_code;
    Suite::async_derive_from_seed(
        executor, short_seed,
        [&seed_code](boost::system::error_code code, Suite::recipient_keypair_type key_pair) {
            seed_code = code;
            BOOST_TEST(key_pair.public_key().error() == crypto::error::invalid_state);
        });
    auto const recipient = Suite::derive_from_seed(test_recipient_seed);
    if (!BOOST_TEST(recipient.has_value())) {
        return;
    }
    std::vector<std::uint8_t> const short_key(31);
    boost::system::error_code setup_code;
    hpke::async_begin_sending<Suite>(
        executor, *recipient->public_key(), test_info,
        hpke::pre_shared_key{.key = short_key, .id = test_psk_id},
        [&setup_code](boost::system::error_code code, Suite::sender_context_type sender) {
            setup_code = code;
            BOOST_TEST(sender.template export_secret<32>({}).error() ==
                       crypto::error::invalid_state);
        });
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(seed_code == crypto::error::invalid_input_size);
    BOOST_TEST(setup_code == crypto::error::invalid_key_size);
}

template <class Suite>
void suite_cases(asio::io_context& context) {
    run_coroutine(context, contexts_round_trip<Suite>());
    run_coroutine(context, single_shot_round_trip<Suite>());
    same_as_synchronous<Suite>(context);
    never_inline<Suite>(context);
    errors<Suite>(context);
}

}  // namespace

int main() {
    asio::io_context context;
    suite_cases<sodium_suite>(context);
    suite_cases<bearssl_suite>(context);
    run_coroutine(context, composed_round_trip<opaque_x25519_suite>());
    run_coroutine(context, composed_round_trip<opaque_p256_suite>());
    composed_cancelled<opaque_x25519_suite>(context);
    composed_cancelled<opaque_p256_suite>(context);
    return webcpp::test::exit_status(boost::report_errors());
}
