// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// ChaCha20's asynchronous forms (design D6): crypto::async_from_key and the static
// basic_chacha20::async_from_key, the member async_apply_keystream and the free
// unauthenticated_encryption::async_apply_keystream, on libsodium, on BearSSL and, where linked,
// on OpenSSL, synchronous backends: each runs the synchronous call when the operation is
// initiated and completes through a post, never inside the call.
// - from_key_async: async_from_key, free and member, gives an object whose keystream is RFC 8439
//   section 2.4.2's; a short key completes with invalid_key_size and an empty object, which
//   refuses with invalid_state, the data untouched.
// - apply_async: in a coroutine (use_awaitable), the member and the free form give the
//   synchronous call's bytes, and a second call restores the plaintext; with deferred, launched
//   later, the same bytes.
// - deferred_from_key: with deferred, async_from_key, free and member, completes nothing before it
//   is launched; then its object gives RFC 8439 section 2.4.2's keystream.
// - never_inline: a callback's flag is unset when each form returns and set after the context
//   runs.
// - refusals: counter_overflow and invalid_nonce_size complete with the data untouched, member and
//   free.
// - At compile time, on a stand-in backend that completes by itself: basic_chacha20 is still a
//   stream_cipher by its shape (its members refuse when instantiated, the message tests pin it).

#include "support/hex.hpp"

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/unauthenticated_encryption/stream_cipher.hpp>
#include <webcpp/test/exit_status.hpp>
#ifdef WEBCPP_TEST_ASYNC_STREAM_CIPHER_OPENSSL
#include <webcpp/crypto/backends/openssl.hpp>
#endif

#include <webcpp/asio/awaitable.hpp>
#include <webcpp/asio/co_spawn.hpp>
#include <webcpp/asio/deferred.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/this_coro.hpp>
#include <webcpp/asio/use_awaitable.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstdint>
#include <exception>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

// A backend that completes by itself, as part B's browser backend will: its types are named, never
// made.
namespace {

struct stand_in_browser {};

}  // namespace

template <>
inline constexpr bool webcpp::crypto::detail::asynchronous_backend_v<stand_in_browser> = true;

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace unauthenticated_encryption = crypto::unauthenticated_encryption;

// The concept reads the shape alone: on the stand-in, the type still has it, and each member
// stops the build only where it is instantiated; crypto::async_from_key refuses it, and none on a
// synchronous backend, whatever the qualifiers.
static_assert(
    unauthenticated_encryption::stream_cipher<crypto::ciphers::chacha20<stand_in_browser>>);
static_assert(
    crypto::detail::refuses_async_stream_cipher_v<crypto::ciphers::chacha20<stand_in_browser>>);
static_assert(crypto::detail::refuses_async_stream_cipher_v<
              crypto::ciphers::chacha20<stand_in_browser> const&>);
static_assert(!crypto::detail::refuses_async_stream_cipher_v<
              crypto::ciphers::chacha20<crypto::backends::sodium>>);

namespace {

/** RFC 8439 section 2.4.2: the key, the nonce, the counter and the ciphertext of the sunscreen. */
constexpr std::string_view sunscreen_key =
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
constexpr std::string_view sunscreen_nonce = "000000000000004a00000000";
constexpr std::uint32_t sunscreen_counter = 1;
constexpr std::string_view sunscreen_plaintext =
    "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20"
    "4966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f722074686520"
    "6675747572652c2073756e73637265656e20776f756c642062652069742e";
constexpr std::string_view sunscreen_ciphertext =
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65"
    "c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d"
    "6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b4"
    "0b8eedf2785e42874d";

using webcpp::test::from_hex;
using webcpp::test::to_hex;

/** A keyed object under the sunscreen's key. */
template <class Cipher>
Cipher keyed() {
    return Cipher::from_key(from_hex(sunscreen_key)).value();
}

// What one completion of async_from_key handed over.
template <class Cipher>
struct made_completion {
    int calls = 0;
    boost::system::error_code code;
    std::optional<Cipher> value;
};

// async_from_key, free and static member: the object made gives the sunscreen's ciphertext; a
// short key completes with invalid_key_size and an empty object that refuses with invalid_state.
template <class Cipher>
void from_key_case(asio::io_context& context) {
    auto const key = from_hex(sunscreen_key);
    made_completion<Cipher> free_made;
    made_completion<Cipher> member_made;
    made_completion<Cipher> short_made;
    auto const keep = [](made_completion<Cipher>& done) {
        return [&done](boost::system::error_code code, Cipher value) {
            ++done.calls;
            done.code = code;
            done.value.emplace(std::move(value));
        };
    };
    crypto::async_from_key<Cipher>(context.get_executor(), key, keep(free_made));
    Cipher::async_from_key(context.get_executor(), key, keep(member_made));
    crypto::async_from_key<Cipher>(context.get_executor(), std::span(key).first(31),
                                   keep(short_made));
    BOOST_TEST_EQ(free_made.calls + member_made.calls + short_made.calls, 0);
    context.restart();
    context.run();  // lint-run: the test's event loop
    auto const nonce = from_hex(sunscreen_nonce);
    for (made_completion<Cipher>* done : {&free_made, &member_made}) {
        BOOST_TEST_EQ(done->calls, 1);
        BOOST_TEST(!done->code);
        if (BOOST_TEST(done->value.has_value())) {
            auto data = from_hex(sunscreen_plaintext);
            BOOST_TEST(done->value->apply_keystream(nonce, data, sunscreen_counter).has_value());
            BOOST_TEST_EQ(to_hex(data), sunscreen_ciphertext);
        }
    }
    BOOST_TEST_EQ(short_made.calls, 1);
    BOOST_TEST(short_made.code == crypto::error::invalid_key_size);
    if (BOOST_TEST(short_made.value.has_value())) {
        auto data = from_hex(sunscreen_plaintext);
        auto const untouched = data;
        BOOST_TEST(short_made.value->apply_keystream(nonce, data, sunscreen_counter).error() ==
                   crypto::error::invalid_state);
        BOOST_TEST(data == untouched);
    }
}

// The member and the free form in a coroutine, each the synchronous call's bytes, a second call
// restoring the plaintext.
template <class Cipher>
asio::awaitable<void> apply_round_trip() {
    auto const executor = co_await asio::this_coro::executor;
    auto cipher = keyed<Cipher>();
    auto const nonce = from_hex(sunscreen_nonce);
    auto const plaintext = from_hex(sunscreen_plaintext);

    auto data = plaintext;
    co_await unauthenticated_encryption::async_apply_keystream(
        executor, cipher, nonce, data, sunscreen_counter, asio::use_awaitable);
    BOOST_TEST_EQ(to_hex(data), sunscreen_ciphertext);
    co_await cipher.async_apply_keystream(executor, nonce, data, sunscreen_counter,
                                          asio::use_awaitable);
    BOOST_TEST(data == plaintext);

    co_await cipher.async_apply_keystream(executor, nonce, data, sunscreen_counter,
                                          asio::use_awaitable);
    BOOST_TEST_EQ(to_hex(data), sunscreen_ciphertext);
    co_await unauthenticated_encryption::async_apply_keystream(
        executor, cipher, nonce, data, sunscreen_counter, asio::use_awaitable);
    BOOST_TEST(data == plaintext);
}

// Runs a coroutine to its end on the context, which it must reach without an exception.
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

// deferred: the operation runs when it is launched, not when it is made, and gives the same
// bytes, member and free.
template <class Cipher>
void deferred_case(asio::io_context& context) {
    auto cipher = keyed<Cipher>();
    auto const nonce = from_hex(sunscreen_nonce);
    auto const plaintext = from_hex(sunscreen_plaintext);
    for (bool const member : {false, true}) {
        auto data = plaintext;
        boost::system::error_code code = crypto::error::backend_failure;
        auto const keep = [&code](boost::system::error_code done) { code = done; };
        if (member) {
            auto operation = cipher.async_apply_keystream(context.get_executor(), nonce, data,
                                                          sunscreen_counter, asio::deferred);
            BOOST_TEST(data == plaintext);
            std::move(operation)(keep);
        } else {
            auto operation = unauthenticated_encryption::async_apply_keystream(
                context.get_executor(), cipher, nonce, data, sunscreen_counter, asio::deferred);
            BOOST_TEST(data == plaintext);
            std::move(operation)(keep);
        }
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST(!code);
        BOOST_TEST_EQ(to_hex(data), sunscreen_ciphertext);
    }
}

// deferred: async_from_key, free and static member, completes nothing before it is launched, and
// the object it then gives is the sunscreen's.
template <class Cipher>
void deferred_from_key_case(asio::io_context& context) {
    auto const key = from_hex(sunscreen_key);
    auto const nonce = from_hex(sunscreen_nonce);
    for (bool const member : {false, true}) {
        made_completion<Cipher> made;
        auto const keep = [&made](boost::system::error_code code, Cipher value) {
            ++made.calls;
            made.code = code;
            made.value.emplace(std::move(value));
        };
        if (member) {
            auto operation = Cipher::async_from_key(context.get_executor(), key, asio::deferred);
            context.restart();
            context.run();  // lint-run: the test's event loop
            BOOST_TEST_EQ(made.calls, 0);
            std::move(operation)(keep);
        } else {
            auto operation =
                crypto::async_from_key<Cipher>(context.get_executor(), key, asio::deferred);
            context.restart();
            context.run();  // lint-run: the test's event loop
            BOOST_TEST_EQ(made.calls, 0);
            std::move(operation)(keep);
        }
        BOOST_TEST_EQ(made.calls, 0);
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(made.calls, 1);
        BOOST_TEST(!made.code);
        if (BOOST_TEST(made.value.has_value())) {
            auto data = from_hex(sunscreen_plaintext);
            BOOST_TEST(made.value->apply_keystream(nonce, data, sunscreen_counter).has_value());
            BOOST_TEST_EQ(to_hex(data), sunscreen_ciphertext);
        }
    }
}

// A flag a callback sets: unset when the initiating call returns, set once the context runs.
template <class Start>
void check_never_inline(asio::io_context& context, Start start) {
    bool called = false;
    start([&called](auto&&...) { called = true; });
    BOOST_TEST(!called);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST(called);
}

template <class Cipher>
void never_inline_case(asio::io_context& context) {
    auto cipher = keyed<Cipher>();
    auto const executor = context.get_executor();
    auto const key = from_hex(sunscreen_key);
    auto const nonce = from_hex(sunscreen_nonce);
    auto data = from_hex(sunscreen_plaintext);
    check_never_inline(
        context, [&](auto handler) { crypto::async_from_key<Cipher>(executor, key, handler); });
    check_never_inline(context,
                       [&](auto handler) { Cipher::async_from_key(executor, key, handler); });
    check_never_inline(context, [&](auto handler) {
        unauthenticated_encryption::async_apply_keystream(executor, cipher, nonce, data,
                                                          sunscreen_counter, handler);
    });
    check_never_inline(context, [&](auto handler) {
        cipher.async_apply_keystream(executor, nonce, data, sunscreen_counter, handler);
    });
    BOOST_TEST_EQ(to_hex(data), sunscreen_plaintext);
}

// counter_overflow and invalid_nonce_size complete with the data untouched, member and free.
template <class Cipher>
void refusals_case(asio::io_context& context) {
    auto cipher = keyed<Cipher>();
    auto const executor = context.get_executor();
    auto const nonce = from_hex(sunscreen_nonce);
    std::vector<std::uint8_t> data(65, 0x6c);
    auto const untouched = data;
    std::array<std::uint8_t, 24> const long_nonce{};
    std::uint32_t const last = 0xffffffffU;
    for (bool const member : {false, true}) {
        boost::system::error_code overflow_code;
        boost::system::error_code nonce_code;
        auto const keep = [](boost::system::error_code& code) {
            return [&code](boost::system::error_code done) { code = done; };
        };
        if (member) {
            cipher.async_apply_keystream(executor, nonce, data, last, keep(overflow_code));
            cipher.async_apply_keystream(executor, long_nonce, data, 0, keep(nonce_code));
        } else {
            unauthenticated_encryption::async_apply_keystream(executor, cipher, nonce, data, last,
                                                              keep(overflow_code));
            unauthenticated_encryption::async_apply_keystream(executor, cipher, long_nonce, data, 0,
                                                              keep(nonce_code));
        }
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST(overflow_code == crypto::error::counter_overflow);
        BOOST_TEST(nonce_code == crypto::error::invalid_nonce_size);
        BOOST_TEST(data == untouched);
    }
}

template <class Cipher>
void every_case(asio::io_context& context) {
    from_key_case<Cipher>(context);
    run_coroutine(context, apply_round_trip<Cipher>());
    deferred_case<Cipher>(context);
    deferred_from_key_case<Cipher>(context);
    never_inline_case<Cipher>(context);
    refusals_case<Cipher>(context);
}

}  // namespace

int main() {
    asio::io_context context;
    every_case<crypto::ciphers::chacha20<crypto::backends::sodium>>(context);
    every_case<crypto::ciphers::chacha20<crypto::backends::bearssl>>(context);
#ifdef WEBCPP_TEST_ASYNC_STREAM_CIPHER_OPENSSL
    every_case<crypto::ciphers::chacha20<crypto::backends::openssl>>(context);
#endif
    return webcpp::test::exit_status(boost::report_errors());
}
