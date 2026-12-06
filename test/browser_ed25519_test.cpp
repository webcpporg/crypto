// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Ed25519 on backends::browser, WebCrypto (design D2, D6, D7, D10; tasks.md 2.2), each operation
// in its four forms, the member and the free, synchronous (waiting by suspension on main's stack)
// and asynchronous (through async_await on an io_context):
// - rfc8032: RFC 8032 section 7.1's four tests: from_secret gives the public key, sign the
//   signature byte for byte, verify accepts it and refuses it over another message.
// - generated_beside_libsodium: a key pair WebCrypto generated, in both waits, signs what
//   libsodium verifies.
// - imported_beside_libsodium: the browser verifies what libsodium signs; the signatures of one
//   seed are equal.
// - speccheck: the twelve cases of "Taming the many EdDSAs", the browser's verdict libsodium's in
//   both waits; a case the policy's checks refuse makes no WebCrypto call.
// - formats: a browser key pair's public key in spki equals libsodium's; libsodium's PKCS#8, and
//   its PEM, decode into a browser key pair whose signature is libsodium's.
// - not_supported: a runtime without Ed25519 gives errc::not_supported for generate, from_secret
//   and verify, in both waits.
// - keys_locked: the private key of from_secret and of generate is non-extractable, for sign alone;
//   the PKCS#8's copy WebCrypto took is zeroed once the import settled.
// - public_keys_cached: a key verified twice is imported once; many keys keep the cache bounded,
//   and a key evicted is imported again.
// - errors: a moved-from key pair's invalid_state, before any WebCrypto call; an empty seed's
//   invalid_key_size.
// - wycheproof: Wycheproof's ed25519_test.json through the four forms of verify, each verdict
//   libsodium's.
// - off_curve_public_key: A = 02 00 .. 00, canonical and off the curve: invalid_signature in the
//   four forms, as libsodium gives, whether the runtime imports the point (node) or refuses it at
//   importKey with a DataError.
// - deferred_from_secret: async_from_secret with a deferred token, the seed refilled before the
//   launch, gives the seed's key pair at the call, its public and private keys alike.
// - destroyed_in_flight: a key pair destroyed while its async_sign is in flight; the signature is
//   libsodium's.
// - cancelled_sign: a cancelled async_sign, for every cancellation type.
// - refused_in_a_plain_export: generate, from_secret, sign and verify in a plain export called
//   from a JavaScript event give cannot_suspend before their inputs' own refusals.
// Every test leaves webcrypto.js's tables empty once its key pairs are gone.

#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/deferred.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>
#include <webcpp/asio/steady_timer.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/hex.hpp"
#include "support/test_data.hpp"

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace asio = webcpp::asio;
namespace codecs = webcpp::codecs;
namespace crypto = webcpp::crypto;
namespace ed25519 = crypto::curves::ed25519;
namespace browser = webcpp::test::crypto_browser;
namespace json = boost::json;
using browser::check_tables_empty;
using browser::complete;
using browser::complete_plain;
using crypto::backends::sodium;
using webcpp::test::from_hex;

using browser_keypair = ed25519::basic_keypair<crypto::backends::browser>;
using sodium_keypair = ed25519::basic_keypair<sodium>;
using crypto::signing_schemes::eddsa;
using crypto::verification_policies::canonical;

/** One test of RFC 8032 section 7.1, as the RFC writes it. */
struct rfc8032_case {
    std::string_view secret_key;
    std::string_view public_key;
    std::string_view message;
    std::string_view signature;
};

// clang-format off
constexpr auto rfc8032_cases = std::to_array<rfc8032_case>({
    {.secret_key = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     .public_key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     .message = "",
     .signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",},
    {.secret_key = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     .public_key = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     .message = "72",
     .signature = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",},
    {.secret_key = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     .public_key = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     .message = "af82",
     .signature = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",},
    {.secret_key = "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     .public_key = "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     .message = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
     .signature = "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",},
});
// clang-format on

bool same_bytes(std::span<std::uint8_t const> left, std::span<std::uint8_t const> right) {
    return std::ranges::equal(left, right);
}

/** The four forms of from_secret, each giving a key pair or its error. */
std::array<boost::system::result<browser_keypair>, 4> from_secret_four(
    asio::io_context& context, std::span<std::uint8_t const> seed) {
    auto member_async =
        complete<browser_keypair>(context, [seed](auto const& executor, auto handler) {
            browser_keypair::async_from_secret(executor, seed, std::move(handler));
        });
    auto free_async =
        complete<browser_keypair>(context, [seed](auto const& executor, auto handler) {
            crypto::async_from_secret<browser_keypair>(executor, seed, std::move(handler));
        });
    auto const as_result = [](auto& done) -> boost::system::result<browser_keypair> {
        if (done.code) {
            return done.code;
        }
        return std::move(*done.value);
    };
    return {
        browser_keypair::from_secret(seed),
        crypto::from_secret<browser_keypair>(seed),
        as_result(member_async),
        as_result(free_async),
    };
}

/** The four forms of sign of a message. */
std::array<boost::system::result<ed25519::signature>, 4> sign_four(
    asio::io_context& context, browser_keypair const& key_pair,
    std::span<std::uint8_t const> message) {
    auto member_async = complete<ed25519::signature>(
        context, [&key_pair, message](auto const& executor, auto handler) {
            key_pair.async_sign(executor, eddsa, message, std::move(handler));
        });
    auto free_async = complete<ed25519::signature>(
        context, [&key_pair, message](auto const& executor, auto handler) {
            crypto::async_sign(executor, key_pair, eddsa, message, std::move(handler));
        });
    auto const as_result = [](auto& done) -> boost::system::result<ed25519::signature> {
        if (done.code) {
            return done.code;
        }
        return *done.value;
    };
    return {
        key_pair.sign(eddsa, message),
        crypto::sign(key_pair, eddsa, message),
        as_result(member_async),
        as_result(free_async),
    };
}

/** The four forms of verify on the browser, each giving its error code, none for a success. */
std::array<boost::system::error_code, 4> verify_four(asio::io_context& context,
                                                     ed25519::public_key const& public_key,
                                                     ed25519::signature const& signature,
                                                     std::span<std::uint8_t const> message) {
    using backend = crypto::backends::browser;
    auto const code_of = [](boost::system::result<void> const& verified) {
        return verified ? boost::system::error_code{} : verified.error();
    };
    auto const member_async = complete_plain(
        context, [&public_key, &signature, message](auto const& executor, auto handler) {
            public_key.async_verify<backend>(executor, eddsa, canonical, signature, message,
                                             std::move(handler));
        });
    auto const free_async = complete_plain(
        context, [&public_key, &signature, message](auto const& executor, auto handler) {
            crypto::async_verify<backend>(executor, eddsa, canonical, signature, message,
                                          public_key, std::move(handler));
        });
    return {
        code_of(public_key.verify<backend>(eddsa, canonical, signature, message)),
        code_of(crypto::verify<backend>(eddsa, canonical, signature, message, public_key)),
        member_async.code,
        free_async.code,
    };
}

/** One RFC 8032 case's key pair by the four forms of from_secret, and its signatures by sign's. */
void rfc8032_signing(asio::io_context& context, rfc8032_case const& tested) {
    auto const seed = from_hex(tested.secret_key);
    auto const expected_public = from_hex(tested.public_key);
    auto const message = from_hex(tested.message);
    auto const expected_signature = from_hex(tested.signature);
    for (auto const& key_pair : from_secret_four(context, seed)) {
        if (!BOOST_TEST(key_pair.has_value())) {
            continue;
        }
        auto const public_key = key_pair->public_key();
        BOOST_TEST(public_key && same_bytes(public_key->bytes(), expected_public));
        for (auto const& signature : sign_four(context, *key_pair, message)) {
            BOOST_TEST(signature && same_bytes(signature->bytes(), expected_signature));
        }
    }
}

/** One RFC 8032 case's signature verified by the four forms, and refused for another message. */
void rfc8032_verifying(asio::io_context& context, rfc8032_case const& tested) {
    auto const message = from_hex(tested.message);
    auto const expected = ed25519::signature::from_bytes(from_hex(tested.signature));
    auto const public_key = ed25519::public_key::from_bytes(from_hex(tested.public_key));
    if (!BOOST_TEST(public_key.has_value() && expected.has_value())) {
        return;
    }
    for (auto const code : verify_four(context, *public_key, *expected, message)) {
        BOOST_TEST(!code);
    }
    auto other_message = message;
    other_message.push_back(0x00);
    for (auto const code : verify_four(context, *public_key, *expected, other_message)) {
        BOOST_TEST(code == crypto::error::invalid_signature);
    }
}

void rfc8032(asio::io_context& context) {
    for (auto const& tested : rfc8032_cases) {
        rfc8032_signing(context, tested);
        rfc8032_verifying(context, tested);
    }
}

/** Generated key pairs, synchronous and asynchronous, locked, verified by libsodium. */
void generated_beside_libsodium(asio::io_context& context) {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    auto generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(!generated_async.code);
    {
        std::array<boost::system::result<browser_keypair>, 2> const generated{
            browser_keypair::generate(),
            std::move(*generated_async.value),
        };
        for (auto const& key_pair : generated) {
            if (!BOOST_TEST(key_pair.has_value())) {
                continue;
            }
            BOOST_TEST_EQ(browser::last_ed25519_locked(), 1);
            auto const public_key = key_pair->public_key();
            auto const signature = key_pair->sign(eddsa, message);
            BOOST_TEST(public_key && signature);
            if (public_key && signature) {
                BOOST_TEST(public_key->verify<sodium>(eddsa, canonical, *signature, message));
            }
        }
    }
    generated_async.value.reset();
}

/** libsodium signs, the browser verifies; one seed's signatures are equal. */
void imported_beside_libsodium(asio::io_context& context) {
    std::array<std::uint8_t, 5> const message{'h', 'e', 'l', 'l', 'o'};
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x5a);
    auto const native = sodium_keypair::from_secret(seed);
    auto const in_browser = browser_keypair::from_secret(seed);
    if (BOOST_TEST(native && in_browser)) {
        auto const native_signature = native->sign(eddsa, message);
        auto const browser_signature = in_browser->sign(eddsa, message);
        auto const public_key = native->public_key();
        BOOST_TEST(native_signature && browser_signature && public_key);
        if (native_signature && browser_signature && public_key) {
            BOOST_TEST(same_bytes(native_signature->bytes(), browser_signature->bytes()));
            for (auto const code : verify_four(context, *public_key, *native_signature, message)) {
                BOOST_TEST(!code);
            }
        }
    }
}

std::string text_of(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

void speccheck(asio::io_context& context) {
    boost::system::error_code parse_error;
    auto const document = json::parse(
        webcpp::test::read_file(WEBCPP_TEST_ED25519_SPECCHECK "/cases.json"), parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    int refused_before = 0;
    for (auto const& tested : document.as_array()) {
        auto const message = from_hex(text_of(tested.at("message")));
        auto const key_bytes = from_hex(text_of(tested.at("pub_key")));
        auto const signature_bytes = from_hex(text_of(tested.at("signature")));
        auto const public_key = ed25519::public_key::from_bytes(key_bytes);
        auto const signature = ed25519::signature::from_bytes(signature_bytes);
        if (!BOOST_TEST(public_key && signature)) {
            continue;
        }
        bool const native =
            crypto::verify<sodium>(eddsa, canonical, *signature, message, *public_key).has_value();
        bool const canonical_bytes = crypto::detail::ed25519_canonical(
            std::span<std::uint8_t const, 64>(signature_bytes.data(), 64),
            std::span<std::uint8_t const, 32>(key_bytes.data(), 32));
        int const calls_before = browser::calls();
        for (auto const code : verify_four(context, *public_key, *signature, message)) {
            BOOST_TEST_EQ(!code, native);
            if (code) {
                BOOST_TEST(code == crypto::error::invalid_signature);
            }
        }
        if (!canonical_bytes) {
            ++refused_before;
            BOOST_TEST_EQ(browser::calls(), calls_before);
        }
    }
    BOOST_TEST_GT(refused_before, 0);
}

void formats() {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x21);
    auto const native = sodium_keypair::from_secret(seed);
    auto const in_browser = browser_keypair::from_secret(seed);
    if (!BOOST_TEST(native && in_browser)) {
        return;
    }
    auto const native_spki = codecs::encode(crypto::formats::spki, *native->public_key());
    auto const browser_spki = codecs::encode(crypto::formats::spki, *in_browser->public_key());
    BOOST_TEST(native_spki && browser_spki && *native_spki == *browser_spki);

    std::array<std::uint8_t, 3> const message{1, 2, 3};
    auto const expected = native->sign(eddsa, message);
    auto const der = codecs::encode(crypto::formats::pkcs8, *native);
    if (BOOST_TEST(der.has_value())) {
        auto const decoded = codecs::decode<browser_keypair>(crypto::formats::pkcs8, der->view());
        BOOST_TEST(decoded.has_value());
        if (decoded && expected) {
            auto const signature = decoded->sign(eddsa, message);
            BOOST_TEST(signature && same_bytes(signature->bytes(), expected->bytes()));
        }
        auto const member = browser_keypair::decode(crypto::formats::pkcs8, der->view());
        BOOST_TEST(member.has_value());
    }
    auto const pem = codecs::encode(crypto::formats::pem(crypto::formats::pkcs8), *native);
    if (BOOST_TEST(pem.has_value())) {
        auto const decoded = codecs::decode<browser_keypair>(
            crypto::formats::pem(crypto::formats::pkcs8), pem->view());
        BOOST_TEST(decoded.has_value());
    }
    auto const raw = codecs::decode<browser_keypair>(crypto::formats::raw, seed);
    BOOST_TEST(raw.has_value());
}

void not_supported(asio::io_context& context) {
    auto const unsupported = make_error_code(boost::system::errc::not_supported);
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x33);
    auto const native = sodium_keypair::from_secret(seed);
    std::array<std::uint8_t, 1> const message{7};
    auto const signature =
        native ? native->sign(eddsa, message)
               : boost::system::result<ed25519::signature>(crypto::error::backend_failure);
    auto const public_key =
        native ? native->public_key()
               : boost::system::result<ed25519::public_key>(crypto::error::backend_failure);
    browser::refuse_ed25519(true);
    BOOST_TEST(browser_keypair::generate().error() == unsupported);
    auto const generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(generated_async.code == unsupported);
    for (auto const& key_pair : from_secret_four(context, seed)) {
        BOOST_TEST(key_pair.error() == unsupported);
    }
    if (BOOST_TEST(signature && public_key)) {
        for (auto const code : verify_four(context, *public_key, *signature, message)) {
            BOOST_TEST(code == unsupported);
        }
    }
    browser::refuse_ed25519(false);
}

void keys_locked() {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x44);
    browser::remember_inputs(true);
    {
        auto const imported = browser_keypair::from_secret(seed);
        BOOST_TEST(imported.has_value());
        BOOST_TEST_EQ(browser::last_ed25519_locked(), 1);
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 1);
    }
    browser::remember_inputs(false);
    {
        auto const generated = browser_keypair::generate();
        BOOST_TEST(generated.has_value());
        BOOST_TEST_EQ(browser::last_ed25519_locked(), 1);
    }
}

void public_keys_cached() {
    std::array<std::uint8_t, 2> const message{9, 9};
    std::array<std::uint8_t, 32> seed{};
    int const cached_before = browser::publics();
    seed.fill(0x55);
    auto const key_pair = browser_keypair::from_secret(seed);
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    auto const signature = key_pair->sign(eddsa, message);
    auto const public_key = key_pair->public_key();
    if (!BOOST_TEST(signature && public_key)) {
        return;
    }
    browser::count_raw_imports(true);
    BOOST_TEST(
        public_key->verify<crypto::backends::browser>(eddsa, canonical, *signature, message));
    int const cached_once = browser::publics();
    BOOST_TEST(
        public_key->verify<crypto::backends::browser>(eddsa, canonical, *signature, message));
    // Two verifications, one import: the second found the key in the cache.
    BOOST_TEST_EQ(browser::raw_imports(), 1);
    BOOST_TEST_EQ(browser::publics(), cached_once);
    BOOST_TEST_EQ(cached_once, cached_before + 1);
    for (std::uint8_t index = 0; index < 80; ++index) {
        seed.fill(index);
        auto const native = sodium_keypair::from_secret(seed);
        if (!native) {
            continue;
        }
        auto const other = native->sign(eddsa, message);
        auto const other_key = native->public_key();
        if (other && other_key) {
            BOOST_TEST(
                other_key->verify<crypto::backends::browser>(eddsa, canonical, *other, message));
        }
    }
    BOOST_TEST_EQ(browser::publics(), 64);
    // The first key was evicted by the 80 after it: verifying it again imports it again.
    int const imports_before = browser::raw_imports();
    BOOST_TEST(
        public_key->verify<crypto::backends::browser>(eddsa, canonical, *signature, message));
    BOOST_TEST_EQ(browser::raw_imports(), imports_before + 1);
    browser::count_raw_imports(false);
}

/**
 Wycheproof's ed25519_test.json through the four forms of verify on the browser: each verdict, a
 success or its error, is libsodium's.
*/
void wycheproof(asio::io_context& context) {
    boost::system::error_code parse_error;
    auto const document = json::parse(
        webcpp::test::read_file(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/ed25519_test.json"),
        parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    int total = 0;
    int accepted = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const key_bytes = from_hex(text_of(group.at("publicKey").at("pk")));
        auto const public_key = ed25519::public_key::from_bytes(key_bytes);
        if (!BOOST_TEST(public_key.has_value())) {
            continue;
        }
        for (auto const& tested : group.at("tests").as_array()) {
            auto const message = from_hex(text_of(tested.at("msg")));
            auto const signature =
                ed25519::signature::from_bytes(from_hex(text_of(tested.at("sig"))));
            if (!signature) {
                continue;  // A size signature::from_bytes refuses, on every backend.
            }
            ++total;
            auto const native = public_key->verify<sodium>(eddsa, canonical, *signature, message);
            auto const expected = native ? boost::system::error_code{} : native.error();
            accepted += native ? 1 : 0;
            for (auto const code : verify_four(context, *public_key, *signature, message)) {
                BOOST_TEST(code == expected);
            }
        }
    }
    BOOST_TEST_GT(total, 100);
    BOOST_TEST_GT(accepted, 0);
}

/**
 A public key off the curve, canonical and not of small order (A = 02 00 .. 00, y = 2): every form
 of verify gives libsodium's answer, invalid_signature, whatever the runtime's importKey does with
 the point (design D8 as ruled: one program, one answer on every target).
*/
void off_curve_public_key(asio::io_context& context) {
    std::array<std::uint8_t, 32> key_bytes{};
    key_bytes[0] = 0x02;
    auto const public_key = ed25519::public_key::from_bytes(key_bytes);
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x21);
    auto const signer = sodium_keypair::from_secret(seed);
    std::array<std::uint8_t, 3> const message{1, 2, 3};
    if (!BOOST_TEST(public_key && signer)) {
        return;
    }
    auto const signature = signer->sign(eddsa, message);
    if (!BOOST_TEST(signature.has_value())) {
        return;
    }
    auto const native = public_key->verify<sodium>(eddsa, canonical, *signature, message);
    BOOST_TEST(native.error() == crypto::error::invalid_signature);
    // A runtime that checks the point at importKey (DataError), first, while the key is in no
    // cache; then node's, which imports it and finds the signature false.
    browser::reject_ed25519_points(true);
    for (auto const code : verify_four(context, *public_key, *signature, message)) {
        BOOST_TEST(code == crypto::error::invalid_signature);
    }
    browser::reject_ed25519_points(false);
    for (auto const code : verify_four(context, *public_key, *signature, message)) {
        BOOST_TEST(code == crypto::error::invalid_signature);
    }
}

/**
 async_from_secret with a deferred token, the seed's buffer refilled before the operation is
 launched: the key pair is the seed's at the call, its public key and its private key alike, so
 that its signature verifies under its public key and equals libsodium's of that seed.
*/
void deferred_from_secret() {
    asio::io_context context;
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x61);
    auto const native = sodium_keypair::from_secret(seed);
    std::array<std::uint8_t, 2> const message{6, 1};
    if (!BOOST_TEST(native.has_value())) {
        return;
    }
    auto const expected = native->sign(eddsa, message);
    auto deferred =
        browser_keypair::async_from_secret(context.get_executor(), seed, asio::deferred);
    seed.fill(0x99);
    browser::completion<browser_keypair> made;
    std::move(deferred)([&made](boost::system::error_code code, browser_keypair value) {
        ++made.calls;
        made.code = code;
        made.value.emplace(std::move(value));
    });
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(made.calls, 1);
    if (!BOOST_TEST(!made.code && made.value.has_value() && expected.has_value())) {
        return;
    }
    auto const public_key = made.value->public_key();
    auto const signature = made.value->sign(eddsa, message);
    BOOST_TEST(public_key && signature);
    if (public_key && signature) {
        BOOST_TEST(same_bytes(signature->bytes(), expected->bytes()));
        BOOST_TEST(public_key->verify<sodium>(eddsa, canonical, *signature, message));
    }
    made.value.reset();
    check_tables_empty();
}

/**
 A key pair destroyed while its async_sign is in flight (the spec's scenario): the signature
 completes, libsodium's, and the key is released once it settles.
*/
void destroyed_in_flight() {
    asio::io_context context;
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x31);
    std::array<std::uint8_t, 7> const message{'i', 'n', ' ', 'f', 'l', 'i', 'g'};
    auto const native = sodium_keypair::from_secret(seed);
    if (!BOOST_TEST(native.has_value())) {
        return;
    }
    auto const expected = native->sign(eddsa, message);
    std::optional<browser_keypair> made;
    {
        auto imported = browser_keypair::from_secret(seed);
        if (!BOOST_TEST(imported.has_value() && expected.has_value())) {
            return;
        }
        made.emplace(std::move(*imported));
    }
    browser::completion<ed25519::signature> signed_once;
    made->async_sign(context.get_executor(), eddsa, message,
                     [&signed_once](boost::system::error_code code, ed25519::signature value) {
                         ++signed_once.calls;
                         signed_once.code = code;
                         signed_once.value = value;
                     });
    made.reset();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(signed_once.calls, 1);
    BOOST_TEST(!signed_once.code);
    BOOST_TEST(signed_once.value.has_value() &&
               same_bytes(signed_once.value->bytes(), expected->bytes()));
    check_tables_empty();
}

/**
 A cancelled async_sign, for every cancellation type: operation_aborted once, the late settlement
 inert, the tables empty once it has settled.
*/
void cancelled_sign() {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x41);
    std::array<std::uint8_t, 4> const message{4, 3, 2, 1};
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context context;
        std::optional<browser_keypair> made;
        {
            auto imported = browser_keypair::from_secret(seed);
            if (!BOOST_TEST(imported.has_value())) {
                return;
            }
            made.emplace(std::move(*imported));
        }
        asio::cancellation_signal signal;
        browser::completion<ed25519::signature> aborted;
        made->async_sign(
            context.get_executor(), eddsa, message,
            asio::bind_cancellation_slot(signal.slot(), [&aborted](boost::system::error_code code,
                                                                   ed25519::signature value) {
                ++aborted.calls;
                aborted.code = code;
                aborted.value = value;
            }));
        signal.emit(type);
        // The promise settles later; a timer keeps the loop until it has, so that its abandoned
        // envelope is dropped before the tables are read.
        asio::steady_timer after(context, std::chrono::milliseconds(60));
        after.async_wait([](boost::system::error_code const&) {});
        context.run();  // lint-run: the test's event loop
        BOOST_TEST_EQ(aborted.calls, 1);
        BOOST_TEST(aborted.code == asio::error::operation_aborted);
        made.reset();
        check_tables_empty();
    }
}

/** What the plain export saw: each call's error, and webcrypto.js's count around them. */
struct plain_export_state {
    std::optional<browser_keypair> keyed;
    std::optional<browser_keypair> moved_from;
    std::optional<ed25519::public_key> public_key;
    std::optional<ed25519::signature> not_canonical;
    std::array<boost::system::error_code, 4> codes{};
    int calls_before = 0;
    int calls_after = 0;
    int called = 0;
};

plain_export_state& plain_export() {
    static plain_export_state state;
    return state;
}

boost::system::error_code code_of(boost::system::result<void> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

template <class Value>
boost::system::error_code code_of(boost::system::result<Value> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

}  // namespace

extern "C" {
/**
 A plain export, called from a JavaScript event while main waits in run: generate, from_secret of
 31 bytes, sign by a moved-from key pair and verify of a non-canonical signature, each refused
 with cannot_suspend before its own check.
*/
EMSCRIPTEN_KEEPALIVE void ed25519_from_event() {
    auto& state = plain_export();
    ++state.called;
    state.calls_before = browser::calls();
    std::array<std::uint8_t, 31> const short_seed{};
    std::array<std::uint8_t, 1> const message{7};
    state.codes[0] = code_of(browser_keypair::generate());
    state.codes[1] = code_of(browser_keypair::from_secret(short_seed));
    state.codes[2] = code_of(state.moved_from->sign(eddsa, message));
    state.codes[3] = code_of(state.public_key->verify<crypto::backends::browser>(
        eddsa, canonical, *state.not_canonical, message));
    state.calls_after = browser::calls();
}
}

namespace {

/**
 Each synchronous form in a plain export called from a JavaScript event: cannot_suspend, before
 the input's own refusal (a short seed's invalid_key_size, a moved-from key pair's invalid_state,
 a non-canonical signature's invalid_signature), and no WebCrypto call.
*/
void refused_in_a_plain_export() {
    auto& state = plain_export();
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x51);
    auto made = browser_keypair::from_secret(seed);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const public_key = made->public_key();
    std::array<std::uint8_t, 64> signature_bytes{};
    signature_bytes.fill(0xff);  // S = 2^256 - 1, not below L.
    auto const not_canonical = ed25519::signature::from_bytes(signature_bytes);
    if (!BOOST_TEST(public_key && not_canonical)) {
        return;
    }
    state.keyed.emplace(std::move(*made));
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from key pair, the export's to sign with
    state.moved_from.emplace(std::move(*made));
    state.public_key.emplace(*public_key);
    state.not_canonical.emplace(*not_canonical);
    asio::io_context context;
    asio::steady_timer wait(context, std::chrono::milliseconds(60));
    wait.async_wait([](boost::system::error_code const&) {});
    // clang-format off
    EM_ASM({ setTimeout(function() { Module['_ed25519_from_event'](); }, 10); });
    // clang-format on
    context.run();  // lint-run: main waits while the event calls the export
    BOOST_TEST_EQ(state.called, 1);
    for (auto const& code : state.codes) {
        BOOST_TEST(code == crypto::error::cannot_suspend);
    }
    BOOST_TEST_EQ(state.calls_after, state.calls_before);
    state.keyed.reset();
    state.moved_from.reset();
    check_tables_empty();
}

void errors(asio::io_context& context) {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x66);
    auto key_pair = browser_keypair::from_secret(seed);
    if (!BOOST_TEST(key_pair.has_value())) {
        return;
    }
    browser_keypair const moved = std::move(*key_pair);
    std::array<std::uint8_t, 1> const message{1};
    int const calls_before = browser::calls();
    BOOST_TEST(key_pair->sign(eddsa, message).error() == crypto::error::invalid_state);
    BOOST_TEST(key_pair->public_key().error() == crypto::error::invalid_state);
    auto const signed_async = complete<ed25519::signature>(
        context, [&key_pair, &message](auto const& executor, auto handler) {
            key_pair->async_sign(executor, eddsa, message, std::move(handler));
        });
    BOOST_TEST(signed_async.code == crypto::error::invalid_state);
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST(moved.sign(eddsa, message).has_value());
    for (auto const& empty_seed : from_secret_four(context, std::span<std::uint8_t const>{})) {
        BOOST_TEST(empty_seed.error() == crypto::error::invalid_key_size);
    }
}

}  // namespace

int main() {
    asio::io_context context;
    // Each test's key pairs are gone when it returns: the tables are empty after each.
    rfc8032(context);
    check_tables_empty();
    generated_beside_libsodium(context);
    check_tables_empty();
    imported_beside_libsodium(context);
    check_tables_empty();
    speccheck(context);
    check_tables_empty();
    formats();
    check_tables_empty();
    not_supported(context);
    check_tables_empty();
    keys_locked();
    check_tables_empty();
    public_keys_cached();
    check_tables_empty();
    errors(context);
    check_tables_empty();
    wycheproof(context);
    check_tables_empty();
    off_curve_public_key(context);
    check_tables_empty();
    deferred_from_secret();
    destroyed_in_flight();
    cancelled_sign();
    refused_in_a_plain_export();
    return webcpp::test::exit_status(boost::report_errors());
}
