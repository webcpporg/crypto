// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Every public function that runs libsodium's code enters its own webcpp::secure::timing_guard and
// leaves the thread's DIT as it found it, on every target, also where DIT does not apply, each with
// valid input and with input refused before the backend (support/timing_coverage.hpp). One section
// per part of the library: the ciphers, the boxes and the curves. A check fails, naming
// itself, when its call enters no guard or when the first guard it enters is not the one of the
// function it names (support/timing_seam.hpp), so that a function that forgot its own guard fails
// although it calls another guarded function.
//
// What it covers, by family; a family libsodium gains adds its line and its checks:
// - ChaCha20-Poly1305, its original form and XChaCha20-Poly1305, aead: from_key, seal, open; the
//   free crypto::from_key, secret_key_encryption::aead::seal and secret_key_encryption::aead::open;
//   the asynchronous async_from_key, async_seal and async_open, member and free.
// - ChaCha20, basic_chacha20: from_key, apply_keystream, a short key, a short nonce and an
//   overflowing counter included; the free crypto::from_key and
//   unauthenticated_encryption::apply_keystream; the asynchronous async_from_key and
//   async_apply_keystream, member and free.
// - Poly1305, authenticators::poly1305: authenticate, a short key included, and verify, a matching,
//   a mismatching and a short tag included; the free single_use_key_authentication::authenticate
//   and single_use_key_authentication::verify; the asynchronous async_authenticate and
//   async_verify, static and free, the same calls.
// - Both secret boxes, basic_secretbox: from_key, seal, open; the free crypto::from_key and the
//   box forms secret_key_encryption::seal and secret_key_encryption::open; the asynchronous
//   async_from_key, async_seal and async_open, member and free.
// - Both boxes, basic_box: from_keys, of a moved-from key pair too, seal, open; the box forms
//   secret_key_encryption::seal and secret_key_encryption::open; the asynchronous async_seal and
//   async_open, member and free. The sealed box, basic_sealed_box:
//   seal, open, of a moved-from key pair too.
// - Ed25519, basic_keypair: from_secret, generate, public_key, secret, sign, to_x25519;
//   public_key: verify, to_x25519; the free crypto::verify, and the free synchronous forms of the
//   members, crypto::from_secret, crypto::generate, crypto::sign and crypto::to_x25519 (of a key
//   pair and of a public key), which enter their own guard before the member's, and
//   crypto::from_bytes of a public key, which enters none, as its member does not. Ed25519ph, the
//   scheme eddsa_prehashed: basic_keypair::sign, the free crypto::sign, public_key::verify,
//   crypto::verify, and their asynchronous forms, async_sign and async_verify, member and free;
//   prehashed_signer: begin, update, sign, verify. Its formats, the value codecs: spki's decode,
//   the key pair's raw and pkcs8, encode and decode, codecs::encode and codecs::decode of them
//   (spki's encode and the raw of a public key and of a signature enter none, ruling R4; nor do
//   public_key::from_bytes and bytes). Its signature, signature: from_bytes, member and free, and
//   bytes, which call no backend and enter no guard. The browser's public key of an imported seed,
//   detail::browser::ed25519_public_from_seed on libsodium, which enters none: the browser's
//   from_secret calls it inside its own guard.
// - Ed25519's asynchronous functions: async_from_secret, async_generate, async_sign, async_verify,
//   free and as the members basic_keypair::async_from_secret, async_generate, async_sign and
//   public_key::async_verify, which the free ones call.
// - X25519, basic_keypair: from_secret, generate, agree, each of a moved-from key pair too where
//   it applies; public_key and secret, which copy, and public_key's from_bytes and bytes, which
//   enter none; the free crypto::from_secret, crypto::generate and crypto::agree, and crypto::
//   from_bytes, which enters none; the asynchronous async_from_secret, async_generate and
//   async_agree, member and free. Its formats, the value codecs: spki's decode, the key pair's
//   raw and pkcs8, encode and decode, codecs::encode and codecs::decode of them (spki's encode and
//   the raw of a public key enter none, ruling R4). The browser's public key of an imported secret
//   key, detail::browser::x25519_public_from_secret on libsodium, which enters none: the browser's
//   from_secret calls it inside its own guard.
// - crypto_kx, kx_keypair: from_keypair, derive_from_seed, generate, client_session_keys,
//   server_session_keys, each of a moved-from key pair too where it applies; keypair and
//   public_key, which call no backend and enter none.
// - HPKE on libsodium alone (X25519, HKDF-SHA256, ChaCha20-Poly1305, support/hpke_coverage.hpp):
//   the suite's begin_sending, begin_receiving, seal and open in every mode, derive_from_seed, the
//   key encapsulation's derive_from_seed, the contexts' seal, open and export_secret, the free
//   forms, and the asynchronous forms, member and free.

#include "support/timing_seam.hpp"

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/detail/browser/public_keys.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/algorithms.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hpke_coverage.hpp"
#include "support/timing_coverage.hpp"

#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <utility>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
using crypto::backends::sodium;
using webcpp::test::covered;

// ---------------------------------------------------------------------------------------------
// The ciphers.
// ---------------------------------------------------------------------------------------------

/**
 * The box forms, `secret_key_encryption::seal` and `open`, over a keyed box, each entering its own
 * guard before the member's, a nonce of the wrong size included.
 *
 * @tparam Box An `authenticated_box`: a secret box or a crypto_box.
 * @param made A keyed box.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Box>
void cover_box_forms(Box& made, std::string const& family, std::string const& on) {
    std::array<std::uint8_t, Box::nonce_size> const nonce{};
    std::array<std::uint8_t, 40> data{};
    typename Box::result_type tag{};
    covered(family + " secret_key_encryption::seal" + on, "secret_key_encryption::seal", [&] {
        auto const sealed = crypto::secret_key_encryption::seal(made, nonce, data);
        if (BOOST_TEST(sealed.has_value())) {
            tag = *sealed;
        }
    });
    covered(family + " secret_key_encryption::open" + on, "secret_key_encryption::open", [&] {
        BOOST_TEST(crypto::secret_key_encryption::open(made, nonce, data,
                                                       std::span(tag.data(), tag.size()))
                       .has_value());
    });
    covered(family + " secret_key_encryption::seal with a short nonce" + on,
            "secret_key_encryption::seal", [&] {
                BOOST_TEST(crypto::secret_key_encryption::seal(
                               made, std::span(nonce).first(Box::nonce_size - 1), data)
                               .error() == crypto::error::invalid_nonce_size);
            });
    covered(family + " secret_key_encryption::open with a short nonce" + on,
            "secret_key_encryption::open", [&] {
                BOOST_TEST(crypto::secret_key_encryption::open(
                               made, std::span(nonce).first(Box::nonce_size - 1), data,
                               std::span(tag.data(), tag.size()))
                               .error() == crypto::error::invalid_nonce_size);
            });
}

/**
 * A box's asynchronous `async_seal` and `async_open` (design D6), the box forms
 * (`secret_key_encryption::async_seal` and `async_open`) and the members, each a nonce of the
 * wrong size included, an `io_context` run after each call so that its completion is delivered.
 *
 * @tparam Box An `authenticated_box`: a secret box or a crypto_box.
 * @param made A keyed box.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 * @param members The class that declares the members, `basic_secretbox` or `basic_box`.
 */
template <class Box>
void cover_async_box_forms(Box& made, std::string const& family, std::string const& on,
                           std::string const& members) {
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    std::array<std::uint8_t, Box::nonce_size> const nonce{};
    auto const short_nonce = std::span(nonce).first(Box::nonce_size - 1);
    std::array<std::uint8_t, 40> data{};
    int completions = 0;
    typename Box::result_type kept{};
    webcpp::test::async_completion_counter<typename Box::result_type> const counted{
        .completions = &completions,
    };
    webcpp::test::async_completion_counter<typename Box::result_type> const keeping{
        .completions = &completions,
        .tag = &kept,
    };
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    auto const tag = [&kept] { return std::span<std::uint8_t const>(kept.data(), kept.size()); };
    covered(family + " secret_key_encryption::async_seal" + on, "secret_key_encryption::async_seal",
            [&] {
                crypto::secret_key_encryption::async_seal(executor, made, nonce, data, keeping);
                deliver();
            });
    covered(family + " secret_key_encryption::async_open" + on, "secret_key_encryption::async_open",
            [&] {
                crypto::secret_key_encryption::async_open(executor, made, nonce, data, tag(),
                                                          counted);
                deliver();
            });
    covered(family + " secret_key_encryption::async_seal with a short nonce" + on,
            "secret_key_encryption::async_seal", [&] {
                crypto::secret_key_encryption::async_seal(executor, made, short_nonce, data,
                                                          counted);
                deliver();
            });
    covered(family + " secret_key_encryption::async_open with a short nonce" + on,
            "secret_key_encryption::async_open", [&] {
                crypto::secret_key_encryption::async_open(executor, made, short_nonce, data, tag(),
                                                          counted);
                deliver();
            });
    covered(family + "::async_seal" + on, members + "::async_seal", [&] {
        made.async_seal(executor, nonce, data, keeping);
        deliver();
    });
    covered(family + "::async_open" + on, members + "::async_open", [&] {
        made.async_open(executor, nonce, data, tag(), counted);
        deliver();
    });
    covered(family + "::async_seal with a short nonce" + on, members + "::async_seal", [&] {
        made.async_seal(executor, short_nonce, data, counted);
        deliver();
    });
    covered(family + "::async_open with a short nonce" + on, members + "::async_open", [&] {
        made.async_open(executor, short_nonce, data, tag(), counted);
        deliver();
    });
    BOOST_TEST_EQ(completions, 8);
}

/**
 * A secret box's `async_from_key`, free and member, a key of the wrong size included.
 *
 * @tparam Secretbox `basic_secretbox<Family, sodium>`.
 * @param family The family's name, as the public alias spells it.
 * @param on ` on <backend>`, which ends each name.
 */
template <class Secretbox>
void cover_async_secretbox_from_key(std::string const& family, std::string const& on) {
    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    auto const key = webcpp::test::coverage_key<Secretbox::key_size>();
    auto const short_key = std::span(key).first(Secretbox::key_size - 1);
    int completions = 0;
    webcpp::test::async_completion_counter<> const counted{.completions = &completions};
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered(family + " crypto::async_from_key" + on, "crypto::async_from_key", [&] {
        crypto::async_from_key<Secretbox>(executor, key, counted);
        deliver();
    });
    covered(family + " crypto::async_from_key with a short key" + on, "crypto::async_from_key",
            [&] {
                crypto::async_from_key<Secretbox>(executor, short_key, counted);
                deliver();
            });
    covered(family + "::async_from_key" + on, "basic_secretbox::async_from_key", [&] {
        Secretbox::async_from_key(executor, key, counted);
        deliver();
    });
    covered(family + "::async_from_key with a short key" + on, "basic_secretbox::async_from_key",
            [&] {
                Secretbox::async_from_key(executor, short_key, counted);
                deliver();
            });
    BOOST_TEST_EQ(completions, 4);
}

/**
 * A secret box's guarded functions: `from_key`, a key of the wrong size included, member and
 * free; `seal` and `open`, a nonce of the wrong size included; and the box forms
 * (`cover_box_forms`).
 *
 * @tparam Secretbox `basic_secretbox<Family, sodium>`.
 * @param family The family's name, as the public alias spells it.
 */
template <class Secretbox>
void cover_secretbox(std::string const& family) {
    std::string const on = " on sodium";
    auto const key = webcpp::test::coverage_key<Secretbox::key_size>();
    covered(family + "::from_key" + on, "basic_secretbox::from_key",
            [&key] { BOOST_TEST(Secretbox::from_key(key).has_value()); });
    covered(family + "::from_key with a short key" + on, "basic_secretbox::from_key", [&key] {
        BOOST_TEST(Secretbox::from_key(std::span(key).first(Secretbox::key_size - 1)).error() ==
                   crypto::error::invalid_key_size);
    });
    covered(family + " crypto::from_key" + on, "crypto::from_key",
            [&key] { BOOST_TEST(crypto::from_key<Secretbox>(key).has_value()); });
    auto made = Secretbox::from_key(key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    std::array<std::uint8_t, Secretbox::nonce_size> const nonce{};
    std::array<std::uint8_t, 40> data{};
    typename Secretbox::result_type tag{};
    covered(family + "::seal" + on, "basic_secretbox::seal", [&] {
        auto const sealed = made->seal(nonce, data);
        if (BOOST_TEST(sealed.has_value())) {
            tag = *sealed;
        }
    });
    covered(family + "::open" + on, "basic_secretbox::open", [&] {
        BOOST_TEST(made->open(nonce, data, std::span(tag.data(), tag.size())).has_value());
    });
    covered(family + "::seal with a short nonce" + on, "basic_secretbox::seal", [&] {
        BOOST_TEST(made->seal(std::span(nonce).first(Secretbox::nonce_size - 1), data).error() ==
                   crypto::error::invalid_nonce_size);
    });
    covered(family + "::open with a short nonce" + on, "basic_secretbox::open", [&] {
        BOOST_TEST(made->open(std::span(nonce).first(Secretbox::nonce_size - 1), data,
                              std::span(tag.data(), tag.size()))
                       .error() == crypto::error::invalid_nonce_size);
    });
    cover_box_forms(*made, family, on);
    cover_async_box_forms(*made, family, on, "basic_secretbox");
    cover_async_secretbox_from_key<Secretbox>(family, on);
}

/**
 * ChaCha20-Poly1305, its original form, XChaCha20-Poly1305, both secret boxes, ChaCha20 and
 * Poly1305.
 */
void cover_ciphers() {
    webcpp::test::cover_aead<crypto::ciphers::chacha20_poly1305<sodium>>("chacha20_poly1305",
                                                                         "sodium");
    webcpp::test::cover_aead<crypto::ciphers::chacha20_poly1305_original<sodium>>(
        "chacha20_poly1305_original", "sodium");
    webcpp::test::cover_aead<crypto::ciphers::xchacha20_poly1305<sodium>>("xchacha20_poly1305",
                                                                          "sodium");
    cover_secretbox<crypto::secret_key_encryption::secretbox<sodium>>("secretbox");
    cover_secretbox<crypto::secret_key_encryption::secretbox_xchacha20poly1305<sodium>>(
        "secretbox_xchacha20poly1305");
    webcpp::test::cover_stream_cipher<crypto::ciphers::chacha20<sodium>>("chacha20", "sodium");
    webcpp::test::cover_single_use_key_authenticator<crypto::authenticators::poly1305<sodium>>(
        "poly1305", "sodium");
}

// ---------------------------------------------------------------------------------------------
// The boxes.
// ---------------------------------------------------------------------------------------------

/** An X25519 key pair's bytes, its secret key `fill` repeated, for X25519's own checks. */
struct coverage_keypair {
    /** The secret key. */
    std::array<std::uint8_t, 32> secret_key{};
    /** Its public key. */
    std::array<std::uint8_t, 32> public_key{};
};

/** The key pair of the secret key of 32 bytes `fill`; its public key, derived outside a check. */
coverage_keypair make_keypair(std::uint8_t fill) {
    coverage_keypair made;
    made.secret_key.fill(fill);
    auto const derived =
        crypto::curves::x25519::basic_keypair<sodium>::from_secret(made.secret_key);
    if (BOOST_TEST(derived.has_value())) {
        made.public_key = derived->public_key().value().bytes();
    }
    return made;
}

/**
 * The typed X25519 key pair whose secret key is 32 bytes `fill`, made outside a check, for the
 * boxes and crypto_kx.
 */
crypto::curves::x25519::basic_keypair<sodium> typed_keypair(std::uint8_t fill) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(fill);
    return crypto::curves::x25519::basic_keypair<sodium>::from_secret(secret_key).value();
}

/**
 * A box's guarded functions: `from_keys`, a moved-from key pair included, `seal` and `open`, a
 * nonce of the wrong size included.
 *
 * @tparam Box `basic_box<Family, sodium>`.
 * @param family The family's name, as the public alias spells it.
 */
template <class Box>
void cover_box(std::string const& family) {
    std::string const on = " on sodium";
    auto alice = typed_keypair(0x41);
    auto const bob_public = typed_keypair(0x42).public_key().value();
    covered(family + "::from_keys" + on, "basic_box::from_keys",
            [&] { BOOST_TEST(Box::from_keys(alice, bob_public).has_value()); });
    auto made = Box::from_keys(alice, bob_public);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const kept = std::move(alice);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the refusal
    covered(family + "::from_keys of a moved-from key pair" + on, "basic_box::from_keys", [&] {
        BOOST_TEST(Box::from_keys(alice, bob_public).error() == crypto::error::invalid_state);
    });
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    std::array<std::uint8_t, Box::nonce_size> const nonce{};
    std::array<std::uint8_t, 40> data{};
    typename Box::result_type tag{};
    covered(family + "::seal" + on, "basic_box::seal", [&] {
        auto const sealed = made->seal(nonce, data);
        if (BOOST_TEST(sealed.has_value())) {
            tag = *sealed;
        }
    });
    covered(family + "::open" + on, "basic_box::open", [&] {
        BOOST_TEST(made->open(nonce, data, std::span(tag.data(), tag.size())).has_value());
    });
    covered(family + "::seal with a short nonce" + on, "basic_box::seal", [&] {
        BOOST_TEST(made->seal(std::span(nonce).first(Box::nonce_size - 1), data).error() ==
                   crypto::error::invalid_nonce_size);
    });
    covered(family + "::open with a short nonce" + on, "basic_box::open", [&] {
        BOOST_TEST(made->open(std::span(nonce).first(Box::nonce_size - 1), data,
                              std::span(tag.data(), tag.size()))
                       .error() == crypto::error::invalid_nonce_size);
    });
    cover_box_forms(*made, family, on);
    cover_async_box_forms(*made, family, on, "basic_box");
}

/**
 * The sealed box's `seal` and `open`, an output of the wrong size and a moved-from key pair
 * included.
 */
void cover_sealed_box() {
    using sealed_box = crypto::public_key_encryption::basic_sealed_box<sodium>;
    auto bob = typed_keypair(0x42);
    auto const bob_public = bob.public_key().value();
    std::array<std::uint8_t, 8> const message{1, 2, 3, 4, 5, 6, 7, 8};
    std::array<std::uint8_t, message.size() + sealed_box::overhead> sealed{};
    std::array<std::uint8_t, message.size()> opened{};
    covered("sealed_box::seal on sodium", "basic_sealed_box::seal",
            [&] { BOOST_TEST(sealed_box::seal(bob_public, message, sealed).has_value()); });
    covered("sealed_box::open on sodium", "basic_sealed_box::open",
            [&] { BOOST_TEST(sealed_box::open(bob, sealed, opened).has_value()); });
    covered("sealed_box::seal into a short output on sodium", "basic_sealed_box::seal", [&] {
        BOOST_TEST(sealed_box::seal(bob_public, message, std::span(sealed).first(1)).error() ==
                   crypto::error::invalid_input_size);
    });
    covered("sealed_box::open into a short output on sodium", "basic_sealed_box::open", [&] {
        BOOST_TEST(sealed_box::open(bob, sealed, std::span(opened).first(1)).error() ==
                   crypto::error::invalid_input_size);
    });
    auto const kept = std::move(bob);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the refusal
    covered("sealed_box::open of a moved-from key pair on sodium", "basic_sealed_box::open", [&] {
        BOOST_TEST(sealed_box::open(bob, sealed, opened).error() == crypto::error::invalid_state);
    });
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
}

/** Both boxes and the sealed box. */
void cover_boxes() {
    cover_box<
        crypto::public_key_encryption::basic_box<crypto::families::box_xsalsa20poly1305, sodium>>(
        "box");
    cover_box<
        crypto::public_key_encryption::basic_box<crypto::families::box_xchacha20poly1305, sodium>>(
        "box_xchacha20poly1305");
    cover_sealed_box();
    namespace hpke = crypto::public_key_encryption::hpke;
    webcpp::test::cover_hpke<
        hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256, hpke::key_derivation::hkdf_sha256,
                    hpke::cipher::chacha20_poly1305, sodium>>(" on sodium");
}

// ---------------------------------------------------------------------------------------------
// The curves.
// ---------------------------------------------------------------------------------------------

/**
 * Ed25519's key pair: `from_secret`, a seed of the wrong size included, `generate` (the system's
 * entropy), and `public_key`, `secret`, `sign` and `to_x25519`, each of a moved-from key pair
 * too.
 */
void cover_ed25519_keypair() {
    using keypair = crypto::curves::ed25519::basic_keypair<sodium>;
    auto const seed = webcpp::test::coverage_key<keypair::seed_size>();
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    covered("ed25519::basic_keypair::from_secret on sodium",
            [&] { BOOST_TEST(keypair::from_secret(seed).has_value()); });
    covered("ed25519::basic_keypair::from_secret with a short seed on sodium", [&] {
        BOOST_TEST(keypair::from_secret(std::span(seed).first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
    covered("ed25519::basic_keypair::generate on sodium",
            [] { BOOST_TEST(keypair::generate().has_value()); });
    auto made = keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    covered("ed25519::basic_keypair::public_key on sodium",
            [&] { BOOST_TEST(made->public_key().has_value()); });
    covered("ed25519::basic_keypair::secret on sodium",
            [&] { BOOST_TEST(made->secret().has_value()); });
    covered("ed25519::basic_keypair::sign on sodium",
            [&] { BOOST_TEST(made->sign(crypto::signing_schemes::eddsa, message).has_value()); });
    covered("ed25519::basic_keypair::to_x25519 on sodium",
            [&] { BOOST_TEST(made->to_x25519().has_value()); });
    [[maybe_unused]] keypair const taken(std::move(*made));
    covered("ed25519::basic_keypair::public_key moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->public_key().error() == crypto::error::invalid_state);
    });
    covered("ed25519::basic_keypair::secret moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->secret().error() == crypto::error::invalid_state);
    });
    covered("ed25519::basic_keypair::sign moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->sign(crypto::signing_schemes::eddsa, message).error() ==
                   crypto::error::invalid_state);
    });
    covered("ed25519::basic_keypair::to_x25519 moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->to_x25519().error() == crypto::error::invalid_state);
    });
}

/**
 * Ed25519's free synchronous forms, crypto::from_secret, crypto::generate, crypto::sign and
 * crypto::to_x25519 of a key pair, each entering its own guard before the member's, and refused
 * once before libsodium (a short seed, a moved-from key pair); crypto::from_bytes of a public key
 * enters none, as its member does not.
 */
void cover_ed25519_free_forms() {
    using keypair = crypto::curves::ed25519::basic_keypair<sodium>;
    auto const seed = webcpp::test::coverage_key<keypair::seed_size>();
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    covered("ed25519 crypto::from_secret on sodium", "crypto::from_secret",
            [&] { BOOST_TEST(crypto::from_secret<keypair>(seed).has_value()); });
    covered("ed25519 crypto::from_secret with a short seed on sodium", "crypto::from_secret", [&] {
        BOOST_TEST(crypto::from_secret<keypair>(std::span(seed).first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
    std::array<std::uint8_t, 32> const key_bytes = seed;
    webcpp::test::uncovered("ed25519 crypto::from_bytes of a public key on sodium", [&] {
        BOOST_TEST(crypto::from_bytes<crypto::curves::ed25519::public_key>(key_bytes).has_value());
    });
    webcpp::test::uncovered("ed25519 crypto::from_bytes of a short public key on sodium", [&] {
        BOOST_TEST(
            crypto::from_bytes<crypto::curves::ed25519::public_key>(std::span(key_bytes).first(31))
                .error() == crypto::error::invalid_public_key);
    });
    covered("ed25519 crypto::generate on sodium", "crypto::generate",
            [] { BOOST_TEST(crypto::generate<keypair>().has_value()); });
    auto made = keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    covered("ed25519 crypto::sign on sodium", "crypto::sign", [&] {
        BOOST_TEST(crypto::sign(*made, crypto::signing_schemes::eddsa, message).has_value());
    });
    covered("ed25519 crypto::to_x25519 of a key pair on sodium", "crypto::to_x25519",
            [&] { BOOST_TEST(crypto::to_x25519(*made).has_value()); });
    [[maybe_unused]] keypair const taken(std::move(*made));
    covered("ed25519 crypto::sign moved from on sodium", "crypto::sign", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(crypto::sign(*made, crypto::signing_schemes::eddsa, message).error() ==
                   crypto::error::invalid_state);
    });
    covered("ed25519 crypto::to_x25519 of a key pair moved from on sodium", "crypto::to_x25519",
            [&] {
                // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
                BOOST_TEST(crypto::to_x25519(*made).error() == crypto::error::invalid_state);
            });
}

/**
 * The browser's public key of an imported Ed25519 seed (detail/browser/public_keys.hpp), computed
 * by libsodium beside the browser: it holds no guard of its own, as the browser's from_secret
 * calls it inside its guard, and gives libsodium's public key of the seed.
 */
void cover_ed25519_browser_public() {
    using keypair = crypto::curves::ed25519::basic_keypair<sodium>;
    auto const seed = webcpp::test::coverage_key<keypair::seed_size>();
    auto const made = keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const expected = made->public_key().value().bytes();
    webcpp::test::uncovered("ed25519 detail::browser::ed25519_public_from_seed on sodium", [&] {
        auto const computed = crypto::detail::browser::ed25519_public_from_seed(std::span(seed));
        BOOST_TEST(computed.has_value() && *computed == expected);
    });
}

/**
 * The browser's public key of an imported X25519 secret key (detail/browser/public_keys.hpp),
 * computed by libsodium beside the browser: it holds no guard of its own, as the browser's
 * from_secret calls it inside its guard, and gives libsodium's public key of the secret key.
 */
void cover_x25519_browser_public() {
    using keypair = crypto::curves::x25519::basic_keypair<sodium>;
    auto const secret_key = webcpp::test::coverage_key<keypair::secret_key_size>();
    auto const made = keypair::from_secret(secret_key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const expected = made->public_key().value().bytes();
    webcpp::test::uncovered("x25519 detail::browser::x25519_public_from_secret on sodium", [&] {
        auto const computed =
            crypto::detail::browser::x25519_public_from_secret(std::span(secret_key));
        BOOST_TEST(computed.has_value() && *computed == expected);
    });
}

/**
 * Ed25519's `crypto::verify` and `public_key::verify`, a signature of the wrong size included,
 * and `public_key::to_x25519` and the free `crypto::to_x25519` of a public key, a key of small
 * order included.
 */
void cover_ed25519_free() {
    namespace ed25519 = crypto::curves::ed25519;
    auto const made = ed25519::basic_keypair<sodium>::from_secret(webcpp::test::coverage_key<32>());
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const public_key = made->public_key();
    auto const signature = made->sign(crypto::signing_schemes::eddsa, message);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    covered("ed25519 crypto::verify on sodium", "crypto::verify", [&] {
        BOOST_TEST((crypto::verify<sodium>(crypto::signing_schemes::eddsa,
                                           crypto::verification_policies::canonical, *signature,
                                           message, *public_key)
                        .has_value()));
    });
    // A signature of another size is refused by from_bytes, which calls no backend; one that does
    // not verify is the backend's refusal.
    ed25519::signature const zero_signature{};
    covered("ed25519 crypto::verify with a zero signature on sodium", "crypto::verify", [&] {
        BOOST_TEST((crypto::verify<sodium>(crypto::signing_schemes::eddsa,
                                           crypto::verification_policies::canonical, zero_signature,
                                           message, *public_key)
                        .error() == crypto::error::invalid_signature));
    });
    covered("ed25519::public_key::verify on sodium", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::eddsa,
                                crypto::verification_policies::canonical, *signature, message)
                       .has_value());
    });
    covered("ed25519::public_key::verify with a zero signature on sodium", [&] {
        BOOST_TEST(public_key
                       ->verify(crypto::signing_schemes::eddsa,
                                crypto::verification_policies::canonical, zero_signature, message)
                       .error() == crypto::error::invalid_signature);
    });
    covered("ed25519::public_key::to_x25519 on sodium",
            [&] { BOOST_TEST(public_key->to_x25519<sodium>().has_value()); });
    covered("ed25519 crypto::to_x25519 of a public key on sodium", "crypto::to_x25519",
            [&] { BOOST_TEST(crypto::to_x25519(*public_key).has_value()); });
    // The identity's encoding, 01 then zeros, a point of small order.
    std::array<std::uint8_t, 32> identity{};
    identity[0] = 0x01;
    auto const small_order = ed25519::public_key::from_bytes(identity);
    if (!BOOST_TEST(small_order.has_value())) {
        return;
    }
    covered("ed25519::public_key::to_x25519 with a key of small order on sodium", [&] {
        BOOST_TEST(small_order->to_x25519<sodium>().error() == crypto::error::invalid_public_key);
    });
    covered("ed25519 crypto::to_x25519 of a public key of small order on sodium",
            "crypto::to_x25519", [&] {
                BOOST_TEST(crypto::to_x25519(*small_order).error() ==
                           crypto::error::invalid_public_key);
            });
}

/**
 * Ed25519ph under the scheme `eddsa_prehashed`: the key pair's `sign` and the free `crypto::sign`,
 * the key's `verify` and the free `crypto::verify` (each entering its own overload's guard first),
 * a moved-from key pair and a zero signature refused, and their asynchronous forms, member and
 * free.
 */
void cover_ed25519_prehashed() {
    namespace ed25519 = crypto::curves::ed25519;
    using keypair = ed25519::basic_keypair<sodium>;
    auto made = keypair::from_secret(webcpp::test::coverage_key<32>());
    std::array<std::uint8_t, 64> digest{};
    digest.fill(0x5a);
    crypto::signing_schemes::prehashed const marker{digest};
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const public_key = made->public_key();
    auto const signature = made->sign(crypto::signing_schemes::eddsa_prehashed, marker);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    ed25519::signature const zero_signature{};
    covered("ed25519::basic_keypair::sign under eddsa_prehashed on sodium", [&] {
        BOOST_TEST(made->sign(crypto::signing_schemes::eddsa_prehashed, marker).has_value());
    });
    covered("ed25519 crypto::sign under eddsa_prehashed on sodium", "crypto::sign", [&] {
        BOOST_TEST(
            crypto::sign(*made, crypto::signing_schemes::eddsa_prehashed, marker).has_value());
    });
    covered("ed25519 crypto::verify under eddsa_prehashed on sodium",
            "crypto::verify(eddsa_prehashed_t", [&] {
                BOOST_TEST(crypto::verify<sodium>(crypto::signing_schemes::eddsa_prehashed,
                                                  crypto::verification_policies::canonical,
                                                  *signature, marker, *public_key)
                               .has_value());
            });
    covered("ed25519 crypto::verify under eddsa_prehashed with a zero signature on sodium",
            "crypto::verify(eddsa_prehashed_t", [&] {
                BOOST_TEST(crypto::verify(crypto::signing_schemes::eddsa_prehashed,
                                          crypto::verification_policies::canonical, zero_signature,
                                          marker, *public_key)
                               .error() == crypto::error::invalid_signature);
            });
    covered(
        "ed25519::public_key::verify under eddsa_prehashed on sodium",
        "ed25519::public_key::verify(eddsa_prehashed_t", [&] {
            BOOST_TEST(public_key
                           ->verify(crypto::signing_schemes::eddsa_prehashed,
                                    crypto::verification_policies::canonical, *signature, marker)
                           .has_value());
        });
    covered("ed25519::public_key::verify under eddsa_prehashed with a zero signature on sodium",
            "ed25519::public_key::verify(eddsa_prehashed_t", [&] {
                BOOST_TEST(public_key
                               ->verify(crypto::signing_schemes::eddsa_prehashed,
                                        crypto::verification_policies::canonical, zero_signature,
                                        marker)
                               .error() == crypto::error::invalid_signature);
            });

    webcpp::asio::io_context context;
    auto const executor = context.get_executor();
    int completions = 0;
    webcpp::test::async_completion_counter<ed25519::signature> const counted{
        .completions = &completions,
    };
    auto const deliver = [&context] {
        context.restart();
        context.run();  // lint-run: the test's event loop
    };
    covered("ed25519::basic_keypair::async_sign under eddsa_prehashed on sodium", [&] {
        made->async_sign(executor, crypto::signing_schemes::eddsa_prehashed, marker, counted);
        deliver();
    });
    covered("ed25519 crypto::async_sign under eddsa_prehashed on sodium", "crypto::async_sign",
            [&] {
                crypto::async_sign(executor, *made, crypto::signing_schemes::eddsa_prehashed,
                                   marker, counted);
                deliver();
            });
    covered("ed25519::public_key::async_verify under eddsa_prehashed on sodium", [&] {
        public_key->async_verify<sodium>(executor, crypto::signing_schemes::eddsa_prehashed,
                                         crypto::verification_policies::canonical, *signature,
                                         marker, counted);
        deliver();
    });
    covered("ed25519 crypto::async_verify under eddsa_prehashed on sodium",
            "crypto::async_verify(eddsa_prehashed_t", [&] {
                crypto::async_verify<sodium>(executor, crypto::signing_schemes::eddsa_prehashed,
                                             crypto::verification_policies::canonical, *signature,
                                             marker, *public_key, counted);
                deliver();
            });
    covered("ed25519 crypto::async_verify under eddsa_prehashed with a zero signature on sodium",
            "crypto::async_verify(eddsa_prehashed_t", [&] {
                crypto::async_verify<sodium>(executor, crypto::signing_schemes::eddsa_prehashed,
                                             crypto::verification_policies::canonical,
                                             zero_signature, marker, *public_key, counted);
                deliver();
            });
    BOOST_TEST_EQ(completions, 5);

    [[maybe_unused]] keypair const taken(std::move(*made));
    covered("ed25519::basic_keypair::sign under eddsa_prehashed moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->sign(crypto::signing_schemes::eddsa_prehashed, marker).error() ==
                   crypto::error::invalid_state);
    });
}

/** Ed25519ph's `begin`, `update`, `sign` and `verify` of a message, a valid one. */
void cover_ed25519ph() {
    namespace ed25519 = crypto::curves::ed25519;
    using signer_type = ed25519::prehashed_signer<webcpp::hash::sha2_512, sodium>;
    auto const key = ed25519::basic_keypair<sodium>::from_secret(webcpp::test::coverage_key<32>());
    std::array<std::uint8_t, 3> const piece{1, 2, 3};
    covered("ed25519::prehashed_signer::begin on sodium",
            [] { BOOST_TEST(signer_type::begin().has_value()); });
    auto signer = signer_type::begin();
    auto verifier = signer_type::begin();
    if (!BOOST_TEST(key.has_value()) || !BOOST_TEST(signer.has_value()) ||
        !BOOST_TEST(verifier.has_value()) || !BOOST_TEST(verifier->update(piece).has_value())) {
        return;
    }
    auto const public_key = key->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    covered("ed25519::prehashed_signer::update on sodium",
            [&] { BOOST_TEST(signer->update(piece).has_value()); });
    ed25519::signature signature{};
    covered("ed25519::prehashed_signer::sign on sodium", [&] {
        auto const signed_message = signer->sign(*key);
        if (BOOST_TEST(signed_message.has_value())) {
            signature = *signed_message;
        }
    });
    covered("ed25519::prehashed_signer::verify on sodium", [&] {
        BOOST_TEST(
            verifier->verify(crypto::verification_policies::canonical, signature, *public_key)
                .has_value());
    });
}

/**
 * Ed25519ph's `update`, `sign` and `verify` of an ended message, refused before the backend, and
 * `verify` of a signature that does not verify, refused by the backend.
 */
void cover_ed25519ph_refusals() {
    namespace ed25519 = crypto::curves::ed25519;
    using signer_type = ed25519::prehashed_signer<webcpp::hash::sha2_512, sodium>;
    auto const key = ed25519::basic_keypair<sodium>::from_secret(webcpp::test::coverage_key<32>());
    ed25519::signature const signature{};
    std::array<std::uint8_t, 3> const piece{1, 2, 3};
    auto ended = signer_type::begin();
    auto refused = signer_type::begin();
    if (!BOOST_TEST(key.has_value()) || !BOOST_TEST(ended.has_value()) ||
        !BOOST_TEST(refused.has_value()) || !BOOST_TEST(ended->sign(*key).has_value())) {
        return;
    }
    auto const public_key = key->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    covered("ed25519::prehashed_signer::update of an ended message on sodium",
            [&] { BOOST_TEST(ended->update(piece).error() == crypto::error::invalid_state); });
    covered("ed25519::prehashed_signer::sign of an ended message on sodium",
            [&] { BOOST_TEST(ended->sign(*key).error() == crypto::error::invalid_state); });
    covered("ed25519::prehashed_signer::verify of an ended message on sodium", [&] {
        BOOST_TEST(ended->verify(crypto::verification_policies::canonical, signature, *public_key)
                       .error() == crypto::error::invalid_state);
    });
    covered("ed25519::prehashed_signer::verify with a zero signature on sodium", [&] {
        BOOST_TEST(refused->verify(crypto::verification_policies::canonical, signature, *public_key)
                       .error() == crypto::error::invalid_signature);
    });
}

/**
 * Runs `call` and reports an error when it entered no guard of crypto's: the verbs reach a secret
 * value codec through codecs, whose own guard of a secret operation is entered first.
 */
template <class Call>
void enters_crypto(char const* name, Call&& call) {
    std::size_t const before = webcpp::test::timing_entries;
    std::forward<Call>(call)();
    if (!BOOST_TEST(webcpp::test::timing_entries > before)) {
        static_cast<void>(std::fprintf(stderr, "%s entered no guard of crypto's\n", name));
    }
}

namespace ed25519_formats {

namespace ed25519 = crypto::curves::ed25519;
namespace formats = crypto::formats;
using keypair = ed25519::basic_keypair<sodium>;

/** The key pair the checks encode and decode, its public key, a signature and their encodings. */
struct coverage_values {
    /** The key pair. */
    keypair const& key;
    /** Its public key. */
    ed25519::public_key const& public_key;
    /** A signature it made. */
    ed25519::signature const& signature;
    /** The public key's SPKI. */
    std::span<std::uint8_t const> spki;
    /** The key pair's PKCS#8. */
    std::span<std::uint8_t const> pkcs8;
    /** The key pair's seed, its raw. */
    std::span<std::uint8_t const> seed;
};

/**
 * The value codecs, called as codecs calls them: `spki`'s decode and every function of the key
 * pair's `raw` and `pkcs8`, an input of the wrong size included, each entering its own guard first.
 */
void cover_value_codecs(coverage_values const& values) {
    using raw_codec = codecs::value_codec<formats::raw_t<>, keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, keypair>;
    using spki_codec = codecs::value_codec<formats::spki_t<>, ed25519::public_key>;
    std::array<std::uint8_t, 48> out{};
    covered("ed25519 value_codec::decode of spki on sodium", "value_codec::decode",
            [&] { BOOST_TEST(spki_codec::decode(formats::spki, values.spki).has_value()); });
    covered("ed25519 value_codec::decode of a short spki on sodium", "value_codec::decode", [&] {
        BOOST_TEST(spki_codec::decode(formats::spki, values.spki.first(43)).error() ==
                   crypto::error::invalid_encoding);
    });
    covered("ed25519 value_codec::encode of pkcs8 on sodium", "value_codec::encode",
            [&] { BOOST_TEST(pkcs8_codec::encode(formats::pkcs8, values.key, out).has_value()); });
    covered(
        "ed25519 value_codec::encode of pkcs8 into a short output on sodium", "value_codec::encode",
        [&] {
            BOOST_TEST(
                pkcs8_codec::encode(formats::pkcs8, values.key, std::span(out).first(47)).error() ==
                codecs::error::output_too_small);
        });
    covered("ed25519 value_codec::decode of pkcs8 on sodium", "value_codec::decode",
            [&] { BOOST_TEST(pkcs8_codec::decode(formats::pkcs8, values.pkcs8).has_value()); });
    covered("ed25519 value_codec::decode of a short pkcs8 on sodium", "value_codec::decode", [&] {
        BOOST_TEST(pkcs8_codec::decode(formats::pkcs8, values.pkcs8.first(47)).error() ==
                   crypto::error::invalid_encoding);
    });
    covered("ed25519 value_codec::encode of raw on sodium", "value_codec::encode",
            [&] { BOOST_TEST(raw_codec::encode(formats::raw, values.key, out).has_value()); });
    covered("ed25519 value_codec::decode of raw on sodium", "value_codec::decode",
            [&] { BOOST_TEST(raw_codec::decode(formats::raw, values.seed).has_value()); });
    covered("ed25519 value_codec::decode of a short raw on sodium", "value_codec::decode", [&] {
        BOOST_TEST(raw_codec::decode(formats::raw, values.seed.first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
}

/** `codecs::encode` and `codecs::decode` of the guarded pairs, each entering a guard of crypto's.
 */
void cover_verbs(coverage_values const& values) {
    enters_crypto("ed25519 codecs::encode of pkcs8 on sodium",
                  [&] { BOOST_TEST(codecs::encode(formats::pkcs8, values.key).has_value()); });
    enters_crypto("ed25519 codecs::decode of pkcs8 on sodium", [&] {
        BOOST_TEST(codecs::decode<keypair>(formats::pkcs8, values.pkcs8).has_value());
    });
    enters_crypto("ed25519 codecs::encode of pem(pkcs8) on sodium", [&] {
        BOOST_TEST(codecs::encode(formats::pem(formats::pkcs8), values.key).has_value());
    });
    enters_crypto("ed25519 codecs::decode of spki on sodium", [&] {
        BOOST_TEST(codecs::decode<ed25519::public_key>(formats::spki, values.spki).has_value());
    });
    enters_crypto("ed25519 codecs::decode of pem(pkcs8) on sodium", [&] {
        auto const text = codecs::encode(formats::pem(formats::pkcs8), values.key);
        BOOST_TEST(text.has_value() &&
                   codecs::decode<keypair>(formats::pem(formats::pkcs8), text->view()).has_value());
    });
    enters_crypto("ed25519 codecs::encode of raw of a key pair on sodium",
                  [&] { BOOST_TEST(codecs::encode(formats::raw, values.key).has_value()); });
    enters_crypto("ed25519 codecs::decode of raw of a key pair on sodium", [&] {
        BOOST_TEST(codecs::decode<keypair>(formats::raw, values.seed).has_value());
    });
}

/**
 * `spki`'s encode, and the public key's and the signature's `raw`, which call no backend's secret
 * code and enter no guard (ruling R4).
 */
void cover_unguarded(coverage_values const& values) {
    using spki_codec = codecs::value_codec<formats::spki_t<>, ed25519::public_key>;
    std::array<std::uint8_t, 44> out{};
    webcpp::test::uncovered("ed25519 value_codec::encode of spki on sodium", [&] {
        BOOST_TEST(spki_codec::encode(formats::spki, values.public_key, out).has_value());
    });
    webcpp::test::uncovered("ed25519 codecs::encode of raw of a public key on sodium", [&] {
        auto const raw = codecs::encode(formats::raw, values.public_key);
        BOOST_TEST(raw.has_value() &&
                   codecs::decode<ed25519::public_key>(formats::raw, raw->view()).has_value());
    });
    webcpp::test::uncovered("ed25519 codecs::encode of raw of a signature on sodium", [&] {
        auto const raw = codecs::encode(formats::raw, values.signature);
        BOOST_TEST(raw.has_value() &&
                   codecs::decode<ed25519::signature>(formats::raw, raw->view()).has_value());
    });
}

}  // namespace ed25519_formats

/**
 * Ed25519's value codecs (design R35): `spki`'s decode, and every function of the key pair's
 * `raw` and `pkcs8`, the private formats, each entering its own guard first; `codecs::encode` and
 * `codecs::decode` of them, which enter a guard of crypto's; and the pairs that enter none.
 */
void cover_ed25519_formats() {
    namespace formats = crypto::formats;
    using ed25519_formats::keypair;
    auto const key = keypair::from_secret(webcpp::test::coverage_key<32>());
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    auto const public_key = key->public_key();
    auto const signature = key->sign(crypto::signing_schemes::eddsa, std::span<std::uint8_t>{});
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    auto const spki = codecs::encode(formats::spki, *public_key);
    auto const pkcs8 = codecs::encode(formats::pkcs8, *key);
    auto const seed = codecs::encode(formats::raw, *key);
    if (!BOOST_TEST(spki.has_value()) || !BOOST_TEST(pkcs8.has_value()) ||
        !BOOST_TEST(seed.has_value())) {
        return;
    }
    ed25519_formats::coverage_values const values{
        .key = *key,
        .public_key = *public_key,
        .signature = *signature,
        .spki = spki->view(),
        .pkcs8 = pkcs8->view(),
        .seed = seed->view(),
    };
    ed25519_formats::cover_value_codecs(values);
    ed25519_formats::cover_verbs(values);
    ed25519_formats::cover_unguarded(values);
}

/**
 * X25519's key pair: `from_secret`, a secret key of the wrong size included, `generate` (the
 * system's entropy) and `agree`, each entering its own guard; and `public_key` and `secret`, which
 * copy, and the public key's `from_bytes` and `bytes`, which enter none.
 */
void cover_x25519() {
    namespace x25519 = crypto::curves::x25519;
    using keypair = x25519::basic_keypair<sodium>;
    auto const alice = make_keypair(0x41);
    auto const bob = make_keypair(0x42);
    auto const short_key = std::span(alice.secret_key).first(31);
    covered("x25519::basic_keypair::from_secret on sodium",
            [&] { BOOST_TEST(keypair::from_secret(alice.secret_key).has_value()); });
    covered("x25519::basic_keypair::from_secret with a short key on sodium", [&] {
        BOOST_TEST(keypair::from_secret(short_key).error() == crypto::error::invalid_key_size);
    });
    covered("x25519::basic_keypair::generate on sodium",
            [] { BOOST_TEST(keypair::generate().has_value()); });
    auto made = keypair::from_secret(alice.secret_key);
    auto const peer = x25519::public_key::from_bytes(bob.public_key);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(peer.has_value())) {
        return;
    }
    covered("x25519::basic_keypair::agree on sodium",
            [&] { BOOST_TEST(made->agree(*peer).has_value()); });
    webcpp::test::uncovered("x25519::basic_keypair::public_key on sodium",
                            [&] { BOOST_TEST(made->public_key().has_value()); });
    webcpp::test::uncovered("x25519::basic_keypair::secret on sodium",
                            [&] { BOOST_TEST(made->secret().has_value()); });
    webcpp::test::uncovered("x25519::public_key::from_bytes on sodium", [&] {
        BOOST_TEST(x25519::public_key::from_bytes(bob.public_key).has_value());
    });
    webcpp::test::uncovered("x25519::public_key::from_bytes of a short key on sodium", [&] {
        BOOST_TEST(x25519::public_key::from_bytes(short_key).error() ==
                   crypto::error::invalid_public_key);
    });
    webcpp::test::uncovered("x25519::public_key::bytes on sodium",
                            [&] { BOOST_TEST(peer->bytes() == bob.public_key); });
}

/**
 * X25519's moved-from key pair: `agree` enters its guard and refuses; `public_key` and `secret`
 * refuse with none.
 */
void cover_x25519_moved_from() {
    namespace x25519 = crypto::curves::x25519;
    using keypair = x25519::basic_keypair<sodium>;
    auto const alice = make_keypair(0x41);
    auto const bob = make_keypair(0x42);
    auto made = keypair::from_secret(alice.secret_key);
    auto const peer = x25519::public_key::from_bytes(bob.public_key);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(peer.has_value())) {
        return;
    }
    [[maybe_unused]] keypair const taken(std::move(*made));
    covered("x25519::basic_keypair::agree moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->agree(*peer).error() == crypto::error::invalid_state);
    });
    webcpp::test::uncovered("x25519::basic_keypair::public_key moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->public_key().error() == crypto::error::invalid_state);
    });
    webcpp::test::uncovered("x25519::basic_keypair::secret moved from on sodium", [&] {
        // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair's refusal
        BOOST_TEST(made->secret().error() == crypto::error::invalid_state);
    });
}

/**
 * X25519's free synchronous forms, crypto::from_secret, crypto::generate and crypto::agree, each
 * entering its own guard before the member's, a short secret key included; crypto::from_bytes of a
 * public key enters none, as its member does not.
 */
void cover_x25519_free_forms() {
    namespace x25519 = crypto::curves::x25519;
    using keypair = x25519::basic_keypair<sodium>;
    auto const alice = make_keypair(0x41);
    auto const bob = make_keypair(0x42);
    covered("x25519 crypto::from_secret on sodium", "crypto::from_secret",
            [&] { BOOST_TEST(crypto::from_secret<keypair>(alice.secret_key).has_value()); });
    covered("x25519 crypto::from_secret with a short key on sodium", "crypto::from_secret", [&] {
        BOOST_TEST(crypto::from_secret<keypair>(std::span(alice.secret_key).first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
    covered("x25519 crypto::generate on sodium", "crypto::generate",
            [] { BOOST_TEST(crypto::generate<keypair>().has_value()); });
    webcpp::test::uncovered("x25519 crypto::from_bytes of a public key on sodium", [&] {
        BOOST_TEST(crypto::from_bytes<x25519::public_key>(bob.public_key).has_value());
    });
    auto const made = keypair::from_secret(alice.secret_key);
    auto const peer = x25519::public_key::from_bytes(bob.public_key);
    if (!BOOST_TEST(made.has_value()) || !BOOST_TEST(peer.has_value())) {
        return;
    }
    covered("x25519 crypto::agree on sodium", "crypto::agree",
            [&] { BOOST_TEST(crypto::agree(*made, *peer).has_value()); });
}

namespace x25519_formats {

namespace x25519 = crypto::curves::x25519;
namespace formats = crypto::formats;
using keypair = x25519::basic_keypair<sodium>;

/** The key pair the checks encode and decode, its public key and their encodings. */
struct coverage_values {
    /** The key pair. */
    keypair const& key;
    /** Its public key. */
    x25519::public_key const& public_key;
    /** The public key's SPKI. */
    std::span<std::uint8_t const> spki;
    /** The key pair's PKCS#8. */
    std::span<std::uint8_t const> pkcs8;
    /** The key pair's secret key, its raw. */
    std::span<std::uint8_t const> secret_key;
};

/**
 * The value codecs, called as codecs calls them: `spki`'s decode and every function of the key
 * pair's `raw` and `pkcs8`, an input of the wrong size included, each entering its own guard first.
 */
void cover_value_codecs(coverage_values const& values) {
    using raw_codec = codecs::value_codec<formats::raw_t<>, keypair>;
    using pkcs8_codec = codecs::value_codec<formats::pkcs8_t, keypair>;
    using spki_codec = codecs::value_codec<formats::spki_t<>, x25519::public_key>;
    std::array<std::uint8_t, 48> out{};
    covered("x25519 value_codec::decode of spki on sodium", "value_codec::decode",
            [&] { BOOST_TEST(spki_codec::decode(formats::spki, values.spki).has_value()); });
    covered("x25519 value_codec::decode of a short spki on sodium", "value_codec::decode", [&] {
        BOOST_TEST(spki_codec::decode(formats::spki, values.spki.first(43)).error() ==
                   crypto::error::invalid_encoding);
    });
    covered("x25519 value_codec::encode of pkcs8 on sodium", "value_codec::encode",
            [&] { BOOST_TEST(pkcs8_codec::encode(formats::pkcs8, values.key, out).has_value()); });
    covered(
        "x25519 value_codec::encode of pkcs8 into a short output on sodium", "value_codec::encode",
        [&] {
            BOOST_TEST(
                pkcs8_codec::encode(formats::pkcs8, values.key, std::span(out).first(47)).error() ==
                codecs::error::output_too_small);
        });
    covered("x25519 value_codec::decode of pkcs8 on sodium", "value_codec::decode",
            [&] { BOOST_TEST(pkcs8_codec::decode(formats::pkcs8, values.pkcs8).has_value()); });
    covered("x25519 value_codec::decode of a short pkcs8 on sodium", "value_codec::decode", [&] {
        BOOST_TEST(pkcs8_codec::decode(formats::pkcs8, values.pkcs8.first(47)).error() ==
                   crypto::error::invalid_encoding);
    });
    covered("x25519 value_codec::encode of raw on sodium", "value_codec::encode",
            [&] { BOOST_TEST(raw_codec::encode(formats::raw, values.key, out).has_value()); });
    covered("x25519 value_codec::decode of raw on sodium", "value_codec::decode",
            [&] { BOOST_TEST(raw_codec::decode(formats::raw, values.secret_key).has_value()); });
    covered("x25519 value_codec::decode of a short raw on sodium", "value_codec::decode", [&] {
        BOOST_TEST(raw_codec::decode(formats::raw, values.secret_key.first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
}

/** `codecs::encode` and `codecs::decode` of the guarded pairs, each entering a guard of crypto's.
 */
void cover_verbs(coverage_values const& values) {
    enters_crypto("x25519 codecs::encode of pkcs8 on sodium",
                  [&] { BOOST_TEST(codecs::encode(formats::pkcs8, values.key).has_value()); });
    enters_crypto("x25519 codecs::decode of pkcs8 on sodium", [&] {
        BOOST_TEST(codecs::decode<keypair>(formats::pkcs8, values.pkcs8).has_value());
    });
    enters_crypto("x25519 codecs::encode of pem(pkcs8) on sodium", [&] {
        BOOST_TEST(codecs::encode(formats::pem(formats::pkcs8), values.key).has_value());
    });
    enters_crypto("x25519 codecs::decode of spki on sodium", [&] {
        BOOST_TEST(codecs::decode<x25519::public_key>(formats::spki, values.spki).has_value());
    });
    enters_crypto("x25519 codecs::decode of pem(pkcs8) on sodium", [&] {
        auto const text = codecs::encode(formats::pem(formats::pkcs8), values.key);
        BOOST_TEST(text.has_value() &&
                   codecs::decode<keypair>(formats::pem(formats::pkcs8), text->view()).has_value());
    });
    enters_crypto("x25519 codecs::encode of raw of a key pair on sodium",
                  [&] { BOOST_TEST(codecs::encode(formats::raw, values.key).has_value()); });
    enters_crypto("x25519 codecs::decode of raw of a key pair on sodium", [&] {
        BOOST_TEST(codecs::decode<keypair>(formats::raw, values.secret_key).has_value());
    });
}

/** `spki`'s encode and the public key's `raw`, which enter no guard (ruling R4). */
void cover_unguarded(coverage_values const& values) {
    using spki_codec = codecs::value_codec<formats::spki_t<>, x25519::public_key>;
    std::array<std::uint8_t, 44> out{};
    webcpp::test::uncovered("x25519 value_codec::encode of spki on sodium", [&] {
        BOOST_TEST(spki_codec::encode(formats::spki, values.public_key, out).has_value());
    });
    webcpp::test::uncovered("x25519 codecs::encode of raw of a public key on sodium", [&] {
        auto const raw = codecs::encode(formats::raw, values.public_key);
        BOOST_TEST(raw.has_value() &&
                   codecs::decode<x25519::public_key>(formats::raw, raw->view()).has_value());
    });
}

}  // namespace x25519_formats

/**
 * X25519's value codecs (design R35): `spki`'s decode, and every function of the key pair's `raw`
 * and `pkcs8`, the private formats, each entering its own guard first; `codecs::encode` and
 * `codecs::decode` of them, which enter a guard of crypto's; and the pairs that enter none.
 */
void cover_x25519_formats() {
    namespace formats = crypto::formats;
    using x25519_formats::keypair;
    auto const key = keypair::from_secret(webcpp::test::coverage_key<32>());
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    auto const public_key = key->public_key();
    if (!BOOST_TEST(public_key.has_value())) {
        return;
    }
    auto const spki = codecs::encode(formats::spki, *public_key);
    auto const pkcs8 = codecs::encode(formats::pkcs8, *key);
    auto const secret_key = codecs::encode(formats::raw, *key);
    if (!BOOST_TEST(spki.has_value()) || !BOOST_TEST(pkcs8.has_value()) ||
        !BOOST_TEST(secret_key.has_value())) {
        return;
    }
    x25519_formats::coverage_values const values{
        .key = *key,
        .public_key = *public_key,
        .spki = spki->view(),
        .pkcs8 = pkcs8->view(),
        .secret_key = secret_key->view(),
    };
    x25519_formats::cover_value_codecs(values);
    x25519_formats::cover_verbs(values);
    x25519_formats::cover_unguarded(values);
}

/**
 * crypto_kx's session keys: `client_session_keys` and `server_session_keys`, of a moved-from key
 * pair too. `keypair` and `public_key` call no backend and enter none.
 */
void cover_kx_sessions() {
    using kx_keypair = crypto::key_exchange::kx_keypair<sodium>;
    auto client = kx_keypair::derive_from_seed(webcpp::test::coverage_key<kx_keypair::seed_size>());
    auto const server = kx_keypair::generate();
    if (!BOOST_TEST(client.has_value()) || !BOOST_TEST(server.has_value())) {
        return;
    }
    webcpp::test::uncovered("key_exchange::kx_keypair::keypair on sodium",
                            [&] { BOOST_TEST(client->keypair().public_key().has_value()); });
    webcpp::test::uncovered("key_exchange::kx_keypair::public_key on sodium",
                            [&] { BOOST_TEST(client->public_key().has_value()); });
    auto const client_public = client->public_key();
    auto const server_public = server->public_key();
    if (!BOOST_TEST(client_public.has_value()) || !BOOST_TEST(server_public.has_value())) {
        return;
    }
    covered("key_exchange::kx_keypair::client_session_keys on sodium",
            [&] { BOOST_TEST(client->client_session_keys(*server_public).has_value()); });
    covered("key_exchange::kx_keypair::server_session_keys on sodium",
            [&] { BOOST_TEST(server->server_session_keys(*client_public).has_value()); });
    auto const moved = std::move(*client);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the refusals
    covered("key_exchange::kx_keypair::client_session_keys of a moved-from key pair on sodium",
            [&] {
                BOOST_TEST(client->client_session_keys(*server_public).error() ==
                           crypto::error::invalid_state);
            });
    covered("key_exchange::kx_keypair::server_session_keys of a moved-from key pair on sodium",
            [&] {
                BOOST_TEST(client->server_session_keys(*server_public).error() ==
                           crypto::error::invalid_state);
            });
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
}

/**
 * crypto_kx's key pair: `from_keypair`, a moved-from X25519 key pair included,
 * `derive_from_seed`, a seed of the wrong size included, and `generate` (the system's entropy);
 * then its session keys.
 */
void cover_kx() {
    using kx_keypair = crypto::key_exchange::kx_keypair<sodium>;
    auto const seed = webcpp::test::coverage_key<kx_keypair::seed_size>();
    auto fresh = typed_keypair(0x43);
    covered("key_exchange::kx_keypair::from_keypair on sodium",
            [&] { BOOST_TEST(kx_keypair::from_keypair(std::move(fresh)).has_value()); });
    auto inner = typed_keypair(0x44);
    auto const kept = std::move(inner);
    // NOLINTBEGIN(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the refusal
    covered("key_exchange::kx_keypair::from_keypair of a moved-from key pair on sodium", [&] {
        BOOST_TEST(kx_keypair::from_keypair(std::move(inner)).error() ==
                   crypto::error::invalid_state);
    });
    // NOLINTEND(bugprone-use-after-move,clang-analyzer-cplusplus.Move)
    covered("key_exchange::kx_keypair::derive_from_seed on sodium",
            [&] { BOOST_TEST(kx_keypair::derive_from_seed(seed).has_value()); });
    covered("key_exchange::kx_keypair::derive_from_seed with a short seed on sodium", [&] {
        BOOST_TEST(kx_keypair::derive_from_seed(std::span(seed).first(31)).error() ==
                   crypto::error::invalid_key_size);
    });
    covered("key_exchange::kx_keypair::generate on sodium",
            [] { BOOST_TEST(kx_keypair::generate().has_value()); });
    cover_kx_sessions();
}

/** Ed25519, Ed25519ph, X25519, crypto_kx, and the decoders of the key formats. */
void cover_curves() {
    cover_ed25519_keypair();
    webcpp::test::cover_async_ed25519<crypto::curves::ed25519::basic_keypair<sodium>>("sodium");
    webcpp::test::cover_async_x25519<crypto::curves::x25519::basic_keypair<sodium>>("sodium");
    cover_ed25519_free();
    cover_ed25519_free_forms();
    cover_ed25519_browser_public();
    cover_x25519_browser_public();
    webcpp::test::cover_signature<crypto::curves::ed25519::signature>("ed25519::signature",
                                                                      "sodium");
    cover_ed25519_prehashed();
    cover_ed25519ph();
    cover_ed25519ph_refusals();
    cover_ed25519_formats();
    cover_x25519();
    cover_x25519_moved_from();
    cover_x25519_free_forms();
    cover_x25519_formats();
    cover_kx();
}

}  // namespace

int main() {
    cover_ciphers();
    cover_boxes();
    cover_curves();
    return webcpp::test::exit_status(boost::report_errors());
}
