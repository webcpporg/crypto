// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The opaque key (backend-concepts design D3, R3, R6, R9) on the test-only opaque backend
// (backends/opaque.hpp), P-256 and X25519, whose keys never leave it:
//
// - its engines satisfy `*_generate`, `*_public` and the uses, and neither `*_import` nor
//   `*_export`; P-256's signs and verifies a digest, never a message; its asynchronous engine
//   satisfies `async_generate`, `async_sign`, `async_verify` and `async_agree` on P-256 and
//   X25519, and not `async_import_secret`;
// - it is outside the table: `supports_v` answers no for it (R6);
// - generate() makes a key through the backend's own generation (R3): the backend's table draws
//   it and the key pair holds a handle; the key is real, its signature verifying on BearSSL and its
//   agreement agreeing with BearSSL's and libsodium's key pairs; a low-order X25519 peer is
//   `weak_public_key`;
// - a public key on it decompresses a point, refuses one off the curve, and writes and reads a
//   signature's DER, through its engine's operations on public data;
// - a move takes the handle (the source's public_key, sign and agree are `invalid_state`), the
//   destructor frees the key, a full table is `backend_failure` on both curves;
// - on the form that completes by itself, async_generate, async_sign, async_verify and
//   async_agree reach its engine and complete through the executor, never inline, with the same
//   answers; a changed signature completes with `invalid_signature`, a full table with
//   `backend_failure` and a key pair holding no key; with `asio::deferred` the engine runs when
//   the operation is launched, not when it is made; the completion runs on the executor passed,
//   not on another context's;
// - async_generate on the synchronous form draws through the backend's generate() and posts its
//   completion;
// - Ed25519's generate() takes the engine's own generation when the engine has one (R3): a
//   stand-in backend, libsodium's engine with a `generate` that draws its seed, signs with the key
//   pair it makes, whose public key is libsodium's of that seed, and its engine's error is
//   generate's.
//
// The synchronous calls on the form that completes by itself (generate, sign, agree) are refused
// by name: message test `opaque_async_synchronous`. The refusals of the public types that an
// opaque key cannot have, by the secret-key traits before any capability, are message tests on
// this backend: `opaque_keys_kept` (`from_secret`, `secret()`, PKCS#8, a key pair's raw form) and
// `opaque_async_from_secret`; their reasons are checked here too, at compile time.

#include "backends/opaque.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/detail/backend/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/ed25519.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/backend/x25519.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/secret_keys.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/random_device.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/crypto/supports.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/deferred.hpp>
#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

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

/**
 * A backend whose Ed25519 engine draws its own key: libsodium's engine, with a `generate` that
 * draws a seed and imports it, so that a key pair's generate() takes the engine's branch (R3).
 */
struct ed25519_drawing {};

/** What the stand-in's generate did, and whether it refuses its next draw. */
struct ed25519_draws {
    /** How many seeds it drew. */
    std::size_t count = 0;
    /** The last seed it drew, which the test makes a libsodium key pair of. */
    std::array<std::uint8_t, 32> last_seed{};
    /** When set, the next draw is `backend_failure`, and the flag is cleared. */
    bool refuse_next = false;
};

/** The stand-in's draws, for the whole program. */
ed25519_draws& ed25519_drawn() noexcept {
    static ed25519_draws draws;
    return draws;
}

}  // namespace

namespace webcpp::crypto::detail {

/** The stand-in's Ed25519 state: libsodium's. */
template <>
struct ed25519_state<families::ed25519, ed25519_drawing>
    : ed25519_state<families::ed25519, backends::sodium> {};

/** The stand-in's Ed25519 engine: libsodium's, and a generate that draws the seed itself. */
template <>
struct ed25519_engine<families::ed25519, ed25519_drawing>
    : ed25519_engine<families::ed25519, backends::sodium> {
    /** The key pair's state. */
    using state = ed25519_state<families::ed25519, ed25519_drawing>;

    /**
     * Draws a seed from the system's generator, keeps a copy for the test and makes the key of it.
     *
     * @param engine_state The key pair's state, which holds no key.
     * @return Nothing; `entropy_unavailable`; `backend_failure` when the test asked for it.
     */
    [[nodiscard]] static boost::system::result<void> generate(state& engine_state) noexcept {
        auto& draws = ed25519_drawn();
        if (draws.refuse_next) {
            draws.refuse_next = false;
            return error::backend_failure;
        }
        secure::secret<32> seed_bytes;
        if (!random_device().fill(seed_bytes.writable())) {  // lint-world: the stand-in's own key
            return error::entropy_unavailable;
        }
        ++draws.count;
        std::ranges::copy(seed_bytes.bytes(), draws.last_seed.begin());
        return ed25519_engine<families::ed25519, backends::sodium>::import_secret(
            engine_state, seed_bytes.bytes());
    }
};

}  // namespace webcpp::crypto::detail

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
    !backend::p256_export<p256_engine<Backend>> &&
    !backend::p256_ecdsa_message_signing<p256_engine<Backend>> &&
    !backend::p256_ecdsa_message_verifying<p256_engine<Backend>>;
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

// Its engines are marked as its header's own (D9), and its keys are kept (D3's amendment): the
// secret-key traits refuse them, so the private formats of its key pairs are refused for that
// reason, said before WebCrypto's on the form that completes by itself; the message is message
// test `opaque_keys_kept`'s.
static_assert(crypto::detail::specialized_engine_v<p256_engine<opaque>> &&
              crypto::detail::specialized_engine_v<x25519_engine<opaque_async>>);
static_assert(!crypto::detail::secret_keys_leave_v<p256_engine<opaque>, opaque> &&
              !crypto::detail::secret_keys_enter_v<x25519_engine<opaque_async>, opaque_async>);

/**
 * Whether crypto refuses `Format` on `Keypair`, both ways, because its backend keeps its keys, for
 * the reason `Reason`: `raw` has its own, `pkcs8` and `pem(pkcs8)` share one.
 */
template <class Format, class Keypair, crypto::detail::refusal_reason Reason>
constexpr bool refused_as_kept() noexcept {
    using declaration = webcpp::codecs::value_formats<Keypair>;
    return crypto::detail::refusal_reason_v<Format, Keypair> == Reason &&
           declaration::template has_reason<Format, webcpp::codecs::direction::encode> &&
           declaration::template has_reason<Format, webcpp::codecs::direction::decode> &&
           !webcpp::codecs::encodable<Keypair, Format> &&
           !webcpp::codecs::decodable<Keypair, Format>;
}

/** The private formats of `Keypair`, each refused because its backend keeps its keys. */
template <class Keypair>
constexpr bool private_formats_kept =
    refused_as_kept<crypto::formats::raw_t<>, Keypair,
                    crypto::detail::refusal_reason::private_kept_raw>() &&
    refused_as_kept<crypto::formats::pkcs8_t, Keypair,
                    crypto::detail::refusal_reason::private_kept_pkcs8>() &&
    refused_as_kept<crypto::formats::pem_t<crypto::formats::pkcs8_t>, Keypair,
                    crypto::detail::refusal_reason::private_kept_pkcs8>();
static_assert(private_formats_kept<p256_keypair> && private_formats_kept<p256_async_keypair>);
static_assert(private_formats_kept<x25519_keypair> && private_formats_kept<x25519_async_keypair>);

// The Ed25519 stand-in draws its own key, and imports too: generate() takes the engine's branch.
using ed25519_drawing_engine =
    crypto::detail::ed25519_engine<crypto::families::ed25519, ed25519_drawing>;
static_assert(backend::ed25519_generate<ed25519_drawing_engine> &&
              backend::ed25519_public<ed25519_drawing_engine> &&
              backend::ed25519_signing<ed25519_drawing_engine>);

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
        auto const message = bytes_of("moved from");
        BOOST_TEST(first->sign(crypto::signing_schemes::ecdsa_sha256, message).error() ==
                   crypto::error::invalid_state);
        auto const moved_public_key = moved.public_key();
        BOOST_TEST(moved_public_key.has_value());
        if (moved_public_key) {
            BOOST_TEST(first->agree(*moved_public_key).error() == crypto::error::invalid_state);
        }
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
            BOOST_TEST(second->agree(*peer->public_key()).error() == crypto::error::invalid_state);
            BOOST_TEST(moved.agree(*peer->public_key()).has_value());
            BOOST_TEST_EQ(keys.held(), 2U);
        }
        BOOST_TEST_EQ(keys.held(), 1U);

        // A peer key of low order: the shared secret would be all zero, and is refused.
        std::array<std::uint8_t, 32> const zero_point{};
        auto const low_order = crypto::curves::x25519::public_key::from_bytes(zero_point);
        BOOST_TEST(low_order.has_value());
        if (low_order) {
            BOOST_TEST(key_pair->agree(*low_order).error() == crypto::error::weak_public_key);
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

void x25519_full() {
    auto const& keys = opaque_backend::x25519_table();
    {
        std::vector<x25519_keypair> held;
        for (std::size_t index = 0; index < opaque_backend::table_capacity; ++index) {
            auto made = x25519_keypair::generate();
            BOOST_TEST(made.has_value());
            if (made) {
                held.push_back(std::move(*made));
            }
        }
        BOOST_TEST_EQ(keys.held(), opaque_backend::table_capacity);
        auto const refused = x25519_keypair::generate();
        BOOST_TEST(refused.error() == crypto::error::backend_failure);
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

// A public key on the opaque backend reads a compressed point, refuses a point off the curve, and
// writes and reads a signature's DER, each through its engine's operations on public data.
void p256_public_data() {
    auto const key_pair = p256_keypair::generate();
    BOOST_TEST(key_pair.has_value());
    if (!key_pair) {
        return;
    }
    auto const public_key = key_pair->public_key();
    BOOST_TEST(public_key.has_value());
    if (!public_key) {
        return;
    }
    using public_key_type = crypto::curves::p256::basic_public_key<opaque>;
    auto const decompressed = public_key_type::from_bytes(public_key->compressed());
    BOOST_TEST(decompressed.has_value());
    if (decompressed) {
        BOOST_TEST(decompressed->uncompressed() == public_key->uncompressed());
    }
    auto off_curve = public_key->uncompressed();
    off_curve.back() ^= 1U;
    BOOST_TEST(public_key_type::from_bytes(off_curve).error() == crypto::error::invalid_public_key);

    auto const message = bytes_of("the opaque key's DER");
    auto const signature = key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message);
    BOOST_TEST(signature.has_value());
    if (!signature) {
        return;
    }
    using der_codec = webcpp::codecs::value_codec<crypto::formats::der_t, signature_type>;
    std::array<std::uint8_t, der_codec::max_encoded_size> der_bytes{};
    auto const der_size = der_codec::encode<opaque>(crypto::formats::der, *signature, der_bytes);
    BOOST_TEST(der_size.has_value());
    if (!der_size) {
        return;
    }
    // The same DER as BearSSL's, and read back to the same signature.
    std::array<std::uint8_t, der_codec::max_encoded_size> bearssl_der{};
    auto const bearssl_size =
        der_codec::encode<crypto::backends::bearssl>(crypto::formats::der, *signature, bearssl_der);
    BOOST_TEST(bearssl_size.has_value());
    if (bearssl_size) {
        BOOST_TEST(std::ranges::equal(std::span(der_bytes).first(*der_size),
                                      std::span(bearssl_der).first(*bearssl_size)));
    }
    auto const read_back =
        der_codec::decode<opaque>(crypto::formats::der, std::span(der_bytes).first(*der_size));
    BOOST_TEST(read_back.has_value());
    if (read_back) {
        BOOST_TEST(std::ranges::equal(read_back->bytes(), signature->bytes()));
    }
    BOOST_TEST(
        der_codec::decode<opaque>(crypto::formats::der, std::span(der_bytes).first(*der_size - 1))
            .error() == crypto::error::invalid_signature);
}

// Ed25519's generate() on a backend whose engine draws its own key: the engine's key, which signs
// and is libsodium's key of the seed the engine drew, and the engine's error.
void ed25519_generated_by_the_engine() {
    using keypair = crypto::curves::ed25519::basic_keypair<ed25519_drawing>;
    auto& draws = ed25519_drawn();
    auto const count_before = draws.count;
    auto const key_pair = keypair::generate();
    BOOST_TEST(key_pair.has_value());
    if (!key_pair) {
        return;
    }
    BOOST_TEST_EQ(draws.count, count_before + 1);
    auto const public_key = key_pair->public_key();
    BOOST_TEST(public_key.has_value());
    auto const on_sodium =
        crypto::curves::ed25519::basic_keypair<crypto::backends::sodium>::from_secret(
            draws.last_seed);
    BOOST_TEST(on_sodium.has_value());
    if (!public_key || !on_sodium) {
        return;
    }
    BOOST_TEST(public_key->bytes() == on_sodium->public_key()->bytes());

    auto const message = bytes_of("the engine's own Ed25519 key signs");
    auto const signature = key_pair->sign(crypto::signing_schemes::eddsa, message);
    BOOST_TEST(signature.has_value());
    if (!signature) {
        return;
    }
    BOOST_TEST(crypto::verify(crypto::signing_schemes::eddsa,
                              crypto::verification_policies::canonical, *signature, message,
                              *public_key)
                   .has_value());
    auto changed = bytes_of("the engine's own Ed25519 key signs");
    changed[0] ^= 1U;
    BOOST_TEST(crypto::verify(crypto::signing_schemes::eddsa,
                              crypto::verification_policies::canonical, *signature, changed,
                              *public_key) == crypto::error::invalid_signature);

    // The engine's error is generate's, and nothing is drawn.
    draws.refuse_next = true;
    auto const refused = keypair::generate();
    BOOST_TEST(refused.error() == crypto::error::backend_failure);
    BOOST_TEST_EQ(draws.count, count_before + 1);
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

// A full table on the form that completes by itself: the completion is `backend_failure` with a
// key pair that holds no key. The two forms share the table, so the synchronous form fills it.
void p256_asynchronous_full() {
    asio::io_context context;
    auto const& keys = opaque_backend::p256_table();
    {
        std::vector<p256_keypair> held;
        for (std::size_t index = 0; index < opaque_backend::table_capacity; ++index) {
            auto made = p256_keypair::generate();
            BOOST_TEST(made.has_value());
            if (made) {
                held.push_back(std::move(*made));
            }
        }
        auto const refused =
            complete<p256_async_keypair>(context, [](auto const& executor, auto&& token) {
                return crypto::async_generate<p256_async_keypair>(
                    executor, std::forward<decltype(token)>(token));
            });
        BOOST_TEST(refused.code == crypto::error::backend_failure);
        if (refused.value) {
            BOOST_TEST(std::get<0>(*refused.value).public_key().error() ==
                       crypto::error::invalid_state);
        }
        BOOST_TEST_EQ(keys.held(), opaque_backend::table_capacity);
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

// async_generate on the synchronous form: the backend's generate() draws the key, the completion
// is posted.
void p256_async_generate_on_the_synchronous_form() {
    asio::io_context context;
    auto const& keys = opaque_backend::p256_table();
    auto const drawn_before = keys.drawn();
    {
        auto const key_pair = generated_async<p256_keypair>(context);
        BOOST_TEST(key_pair.has_value());
        if (!key_pair) {
            return;
        }
        BOOST_TEST_EQ(keys.drawn(), drawn_before + 1);
        BOOST_TEST_EQ(keys.held(), 1U);
        auto const message = bytes_of("drawn asynchronously, signed synchronously");
        auto const signature = key_pair->sign(crypto::signing_schemes::ecdsa_sha256, message);
        auto const public_key = key_pair->public_key();
        BOOST_TEST(signature.has_value());
        BOOST_TEST(public_key.has_value());
        if (signature && public_key) {
            BOOST_TEST(crypto::verify(crypto::signing_schemes::ecdsa_sha256,
                                      crypto::verification_policies::low_s_only, *signature,
                                      message, on_bearssl(public_key->uncompressed()))
                           .has_value());
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

// With asio::deferred, the engine runs when the operation is launched, not when it is made: the
// table draws nothing until then, and the agreement completes with the same secret.
void deferred_operations() {
    asio::io_context context;
    auto const& keys = opaque_backend::p256_table();
    auto const drawn_before = keys.drawn();
    {
        auto generating =
            crypto::async_generate<p256_async_keypair>(context.get_executor(), asio::deferred);
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(keys.drawn(), drawn_before);

        std::optional<p256_async_keypair> key_pair;
        int calls = 0;
        std::move(generating)(
            [&key_pair, &calls](boost::system::error_code code, p256_async_keypair made) {
                ++calls;
                BOOST_TEST(!code);
                key_pair.emplace(std::move(made));
            });
        // Launched: the engine drew the key; the completion waits for the context.
        BOOST_TEST_EQ(keys.drawn(), drawn_before + 1);
        BOOST_TEST_EQ(calls, 0);
        context.restart();
        context.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(calls, 1);
        if (!key_pair) {
            return;
        }

        auto peer = generated_async<p256_async_keypair>(context);
        BOOST_TEST(peer.has_value());
        if (!peer) {
            return;
        }
        auto const peer_key = peer->public_key();
        auto const own_key = key_pair->public_key();
        BOOST_TEST(peer_key.has_value());
        BOOST_TEST(own_key.has_value());
        if (!peer_key || !own_key) {
            return;
        }
        auto agreeing =
            crypto::async_agree(context.get_executor(), *key_pair, *peer_key, asio::deferred);
        using secret_type = webcpp::secure::secret<32>;
        std::optional<secret_type> ours;
        std::move(agreeing)([&ours](boost::system::error_code code, secret_type shared) {
            BOOST_TEST(!code);
            ours.emplace(std::move(shared));
        });
        BOOST_TEST(!ours.has_value());
        auto const theirs = complete<secret_type>(context, [&](auto const& executor, auto&& token) {
            return crypto::async_agree(executor, *peer, *own_key,
                                       std::forward<decltype(token)>(token));
        });
        BOOST_TEST(ours.has_value());
        BOOST_TEST(!theirs.code);
        if (ours && theirs.value) {
            BOOST_TEST(std::ranges::equal(ours->bytes(), std::get<0>(*theirs.value).bytes()));
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

// The completion runs on the executor passed, not on another context's: running the other context
// completes nothing.
void completion_on_the_executor_passed() {
    asio::io_context initiating;
    asio::io_context completing;
    auto const& keys = opaque_backend::x25519_table();
    {
        std::optional<x25519_async_keypair> key_pair;
        int calls = 0;
        crypto::async_generate<x25519_async_keypair>(
            completing.get_executor(),
            [&key_pair, &calls](boost::system::error_code code, x25519_async_keypair made) {
                ++calls;
                BOOST_TEST(!code);
                key_pair.emplace(std::move(made));
            });
        initiating.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(calls, 0);
        completing.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(calls, 1);
        BOOST_TEST(key_pair.has_value());
        if (key_pair) {
            BOOST_TEST(key_pair->public_key().has_value());
        }
    }
    BOOST_TEST_EQ(keys.held(), 0U);
}

}  // namespace

int main() {
    p256_generated_by_the_backend();
    p256_moved_and_full();
    x25519_generated_by_the_backend();
    x25519_full();
    p256_public_data();
    ed25519_generated_by_the_engine();
    p256_asynchronous();
    x25519_asynchronous();
    p256_asynchronous_full();
    p256_async_generate_on_the_synchronous_form();
    deferred_operations();
    completion_on_the_executor_passed();
    return webcpp::test::exit_status(boost::report_errors());
}
