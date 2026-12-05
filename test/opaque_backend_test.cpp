// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The opaque key (backend-concepts design D3, R3, R6, R9) on the test-only opaque backend
// (backends/opaque.hpp), P-256 and X25519, whose keys never leave it:
//
// - its engines satisfy `*_generate`, `*_public` and the uses, and neither `*_import` nor
//   `*_export`; its asynchronous engine satisfies `async_generate`, `async_sign`, `async_verify`
//   and `async_agree` on P-256 and X25519, and not `async_import_secret`;
// - it is outside the table: `supports_v` answers no for it (R6);
// - generate() makes a key through the backend's own generation (R3): the backend's table draws
//   it and the key pair holds a handle; the key is real, its signature verifying on BearSSL and its
//   agreement agreeing with BearSSL's and libsodium's key pairs;
// - a move takes the handle, the destructor frees the key, a full table is `backend_failure`;
// - on the form that completes by itself, async_generate, async_sign, async_verify and
//   async_agree reach its engine and complete through the executor, never inline, with the same
//   answers, and a changed signature completes with `invalid_signature`.

#include "backends/opaque.hpp"

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/backend/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/backend/x25519.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace backend = webcpp::crypto::detail::backend;
namespace opaque_backend = webcpp::test::opaque_backend;
using opaque_backend::opaque;
using opaque_backend::opaque_async;

using p256_keypair = crypto::curves::p256::basic_keypair<opaque>;
using p256_async_keypair = crypto::curves::p256::basic_keypair<opaque_async>;
using x25519_keypair = crypto::curves::x25519::basic_keypair<opaque>;
using x25519_async_keypair = crypto::curves::x25519::basic_keypair<opaque_async>;
using signature_type = crypto::curves::p256::ecdsa_signature;

// The engines: the opaque split of design D3, on both forms.
template <class Backend>
using p256_engine = crypto::detail::p_curve_engine<crypto::families::p256, Backend>;
template <class Backend>
using x25519_engine = crypto::detail::x25519_engine<crypto::families::x25519, Backend>;

template <class Backend>
constexpr bool opaque_p256 =
    backend::p256_generate<p256_engine<Backend>> && backend::p256_public<p256_engine<Backend>> &&
    backend::p256_ecdsa_signing<p256_engine<Backend>> &&
    backend::p256_ecdsa_verifying<p256_engine<Backend>> &&
    backend::p256_ecdh<p256_engine<Backend>> && backend::p256_point<p256_engine<Backend>> &&
    backend::ecdsa_der<p256_engine<Backend>> && !backend::p256_import<p256_engine<Backend>> &&
    !backend::p256_export<p256_engine<Backend>>;
template <class Backend>
constexpr bool opaque_x25519 = backend::x25519_generate<x25519_engine<Backend>> &&
                               backend::x25519_public<x25519_engine<Backend>> &&
                               backend::x25519_agreement<x25519_engine<Backend>> &&
                               !backend::x25519_import<x25519_engine<Backend>> &&
                               !backend::x25519_export<x25519_engine<Backend>>;
static_assert(opaque_p256<opaque> && opaque_p256<opaque_async>);
static_assert(opaque_x25519<opaque> && opaque_x25519<opaque_async>);

// The asynchronous engine, with an executor and a callback as a program passes them.
using async_engine = crypto::detail::async_engine<opaque_async>;
using executor_type = asio::io_context::executor_type;
using keypair_callback_p256 = void (*)(boost::system::error_code, p256_async_keypair);
using keypair_callback_x25519 = void (*)(boost::system::error_code, x25519_async_keypair);
using signature_callback = void (*)(boost::system::error_code, signature_type);
using code_callback = void (*)(boost::system::error_code);
using secret_callback = void (*)(boost::system::error_code, webcpp::secure::secret<32>);
static_assert(backend::async_generate<async_engine, p256_async_keypair, executor_type,
                                      keypair_callback_p256>);
static_assert(backend::async_generate<async_engine, x25519_async_keypair, executor_type,
                                      keypair_callback_x25519>);
static_assert(
    backend::async_sign<async_engine, p256_async_keypair, crypto::signing_schemes::ecdsa_sha256_t,
                        executor_type, signature_callback>);
static_assert(backend::async_verify<async_engine, crypto::signing_schemes::ecdsa_sha256_t,
                                    crypto::verification_policies::any_s_t, signature_type,
                                    crypto::curves::p256::basic_public_key<opaque_async>,
                                    executor_type, code_callback>);
static_assert(backend::async_agree<async_engine, p256_async_keypair,
                                   crypto::curves::p256::basic_public_key<opaque_async>,
                                   executor_type, secret_callback>);
static_assert(
    backend::async_agree<async_engine, x25519_async_keypair, crypto::curves::x25519::public_key,
                         executor_type, secret_callback>);
static_assert(!backend::async_import_secret<async_engine, p256_async_keypair, executor_type,
                                            keypair_callback_p256>);

// Outside the table (R6): supports_v knows the shipped backends alone.
static_assert(!crypto::supports_v<p256_keypair, opaque>);
static_assert(!crypto::supports_v<x25519_keypair, opaque_async>);

std::vector<std::uint8_t> bytes_of(std::string_view text) {
    return {text.begin(), text.end()};
}

/** The P-256 public key on BearSSL of the same point. */
crypto::curves::p256::basic_public_key<crypto::backends::bearssl> on_bearssl(
    std::span<std::uint8_t const> point_bytes) {
    return crypto::curves::p256::basic_public_key<crypto::backends::bearssl>::from_bytes(
               point_bytes)
        .value();
}

void p256_generated_by_the_backend() {
    auto const& keys = opaque_backend::p256_table();
    auto const drawn_before = keys.drawn();
    {
        auto const key_pair = p256_keypair::generate();
        BOOST_TEST(key_pair.has_value());
        if (!key_pair) {
            return;
        }
        // The backend drew it: one more key in its table, none drawn by the public layer.
        BOOST_TEST_EQ(keys.drawn(), drawn_before + 1);
        BOOST_TEST_EQ(keys.held(), 1U);

        auto const message = bytes_of("the opaque key signs");
        auto const signature = key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message);
        BOOST_TEST(signature.has_value());
        auto const public_key = key_pair->public_key();
        BOOST_TEST(public_key.has_value());
        if (!signature || !public_key) {
            return;
        }
        BOOST_TEST(signature->low_s());
        // Verified on the opaque backend and on BearSSL: the key is a real P-256 key.
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, *signature, message,
                                  *public_key)
                       .has_value());
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, *signature, message,
                                  on_bearssl(public_key->uncompressed()))
                       .has_value());
        auto changed = bytes_of("the opaque key signs");
        changed[0] ^= 1U;
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, *signature, changed,
                                  *public_key) == crypto::error::invalid_signature);

        // ECDH with a BearSSL key pair: both sides give the same x.
        auto const peer =
            crypto::curves::p256::basic_keypair<crypto::backends::bearssl>::generate();
        BOOST_TEST(peer.has_value());
        if (!peer) {
            return;
        }
        auto const peer_on_opaque = crypto::curves::p256::basic_public_key<opaque>::from_bytes(
            peer->public_key()->uncompressed());
        BOOST_TEST(peer_on_opaque.has_value());
        auto const ours = key_pair->agree(*peer_on_opaque);
        auto const theirs = peer->agree(on_bearssl(public_key->uncompressed()));
        BOOST_TEST(ours.has_value());
        BOOST_TEST(theirs.has_value());
        if (ours && theirs) {
            BOOST_TEST(std::ranges::equal(ours->bytes(), theirs->bytes()));
        }
    }
    // The destructor freed the key.
    BOOST_TEST_EQ(keys.held(), 0U);
}

void p256_moved_and_full() {
    auto const& keys = opaque_backend::p256_table();
    {
        auto first = p256_keypair::generate();
        BOOST_TEST(first.has_value());
        if (!first) {
            return;
        }
        // A move takes the handle: the source refuses, the table holds the one key.
        p256_keypair const moved = std::move(*first);
        BOOST_TEST(first->public_key().error() == crypto::error::invalid_state);
        BOOST_TEST(moved.public_key().has_value());
        BOOST_TEST_EQ(keys.held(), 1U);

        std::vector<p256_keypair> held;
        for (std::size_t index = 1; index < opaque_backend::table_capacity; ++index) {
            auto made = p256_keypair::generate();
            BOOST_TEST(made.has_value());
            if (made) {
                held.push_back(std::move(*made));
            }
        }
        BOOST_TEST_EQ(keys.held(), opaque_backend::table_capacity);
        // A full table refuses the next key.
        auto const refused = p256_keypair::generate();
        BOOST_TEST(refused.error() == crypto::error::backend_failure);
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

void x25519_generated_by_the_backend() {
    auto const& keys = opaque_backend::x25519_table();
    auto const drawn_before = keys.drawn();
    {
        auto const key_pair = x25519_keypair::generate();
        BOOST_TEST(key_pair.has_value());
        if (!key_pair) {
            return;
        }
        BOOST_TEST_EQ(keys.drawn(), drawn_before + 1);
        BOOST_TEST_EQ(keys.held(), 1U);

        // The agreement with a libsodium key pair: both sides give the same secret.
        auto const peer =
            crypto::curves::x25519::basic_keypair<crypto::backends::sodium>::generate();
        BOOST_TEST(peer.has_value());
        if (!peer) {
            return;
        }
        auto const ours = key_pair->agree(*peer->public_key());
        auto const theirs = peer->agree(*key_pair->public_key());
        BOOST_TEST(ours.has_value());
        BOOST_TEST(theirs.has_value());
        if (ours && theirs) {
            BOOST_TEST(std::ranges::equal(ours->bytes(), theirs->bytes()));
        }

        // A move takes the handle.
        auto second = x25519_keypair::generate();
        BOOST_TEST(second.has_value());
        if (second) {
            x25519_keypair const moved = std::move(*second);
            BOOST_TEST(second->public_key().error() == crypto::error::invalid_state);
            BOOST_TEST(moved.agree(*peer->public_key()).has_value());
            BOOST_TEST_EQ(keys.held(), 2U);
        }
        BOOST_TEST_EQ(keys.held(), 1U);
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

// What a completion saw: its calls, whether the initiating call had returned, its error code and
// its value, if it has one.
template <class... Value>
struct completed {
    int calls = 0;
    bool after_return = false;
    boost::system::error_code code;
    std::optional<std::tuple<Value...>> value;
};

// Starts `start(executor, token)` with a callback, runs the context and returns what the callback
// saw: one completion, after the initiating call returned.
template <class... Value, class Start>
completed<Value...> complete(asio::io_context& context, Start start) {
    completed<Value...> done;
    bool returned = false;
    start(context.get_executor(),
          [&done, &returned](boost::system::error_code code, Value... value) {
              ++done.calls;
              done.after_return = returned;
              done.code = code;
              done.value = std::tuple<Value...>(std::move(value)...);
          });
    returned = true;
    BOOST_TEST_EQ(done.calls, 0);
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(done.calls, 1);
    BOOST_TEST(done.after_return);
    return done;
}

template <class Keypair>
std::optional<Keypair> generated_async(asio::io_context& context) {
    auto made = complete<Keypair>(context, [](auto const& executor, auto&& token) {
        return crypto::async_generate<Keypair>(executor, std::forward<decltype(token)>(token));
    });
    BOOST_TEST(!made.code);
    if (made.code || !made.value.has_value()) {
        return std::nullopt;
    }
    return std::move(std::get<0>(*made.value));
}

void p256_asynchronous() {
    asio::io_context context;
    auto const& keys = opaque_backend::p256_table();
    auto const drawn_before = keys.drawn();
    {
        auto key_pair = generated_async<p256_async_keypair>(context);
        BOOST_TEST(key_pair.has_value());
        if (!key_pair) {
            return;
        }
        BOOST_TEST_EQ(keys.drawn(), drawn_before + 1);
        auto const public_key = key_pair->public_key();
        BOOST_TEST(public_key.has_value());
        if (!public_key) {
            return;
        }

        auto const message = bytes_of("the opaque key signs asynchronously");
        auto const signed_message = complete<signature_type>(context, [&](auto const& executor,
                                                                          auto&& token) {
            return crypto::async_sign(executor, *key_pair, crypto::signing_schemes::ecdsa_sha256,
                                      message, std::forward<decltype(token)>(token));
        });
        BOOST_TEST(!signed_message.code);
        if (signed_message.code || !signed_message.value) {
            return;
        }
        auto const& signature = std::get<0>(*signed_message.value);
        BOOST_TEST(signature.low_s());
        // The key is real: BearSSL verifies its signature.
        BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                  crypto::verification_policies::low_s_only, signature, message,
                                  on_bearssl(public_key->uncompressed()))
                       .has_value());

        auto const verified = complete<>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256,
                                        crypto::verification_policies::low_s_only, signature,
                                        message, *public_key, std::forward<decltype(token)>(token));
        });
        BOOST_TEST(!verified.code);
        auto changed = bytes_of("the opaque key signs asynchronously");
        changed[0] ^= 1U;
        auto const refused = complete<>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_verify(executor, crypto::signing_schemes::ecdsa_sha256,
                                        crypto::verification_policies::any_s, signature, changed,
                                        *public_key, std::forward<decltype(token)>(token));
        });
        BOOST_TEST(refused.code == crypto::error::invalid_signature);

        // Two keys of the backend agree.
        auto peer = generated_async<p256_async_keypair>(context);
        BOOST_TEST(peer.has_value());
        if (!peer) {
            return;
        }
        using secret_type = webcpp::secure::secret<32>;
        auto const ours = complete<secret_type>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_agree(executor, *key_pair, *peer->public_key(),
                                       std::forward<decltype(token)>(token));
        });
        auto const theirs = complete<secret_type>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_agree(executor, *peer, *public_key,
                                       std::forward<decltype(token)>(token));
        });
        BOOST_TEST(!ours.code);
        BOOST_TEST(!theirs.code);
        if (ours.value && theirs.value) {
            BOOST_TEST(std::ranges::equal(std::get<0>(*ours.value).bytes(),
                                          std::get<0>(*theirs.value).bytes()));
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

void x25519_asynchronous() {
    asio::io_context context;
    auto const& keys = opaque_backend::x25519_table();
    {
        auto key_pair = generated_async<x25519_async_keypair>(context);
        BOOST_TEST(key_pair.has_value());
        if (!key_pair) {
            return;
        }
        BOOST_TEST_EQ(keys.held(), 1U);
        auto const peer =
            crypto::curves::x25519::basic_keypair<crypto::backends::sodium>::generate();
        BOOST_TEST(peer.has_value());
        if (!peer) {
            return;
        }
        using secret_type = webcpp::secure::secret<32>;
        auto const ours = complete<secret_type>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_agree(executor, *key_pair, *peer->public_key(),
                                       std::forward<decltype(token)>(token));
        });
        auto const theirs = peer->agree(*key_pair->public_key());
        BOOST_TEST(!ours.code);
        BOOST_TEST(theirs.has_value());
        if (ours.value && theirs) {
            BOOST_TEST(std::ranges::equal(std::get<0>(*ours.value).bytes(), theirs->bytes()));
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

}  // namespace

int main() {
    p256_generated_by_the_backend();
    p256_moved_and_full();
    x25519_generated_by_the_backend();
    p256_asynchronous();
    x25519_asynchronous();
    return webcpp::test::exit_status(boost::report_errors());
}
