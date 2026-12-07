// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// X25519 on backends::browser, WebCrypto (design D2, D6, D8, D10; tasks.md 2.3), each operation in
// its four forms, the member and the free, synchronous (waiting by suspension on main's stack) and
// asynchronous (through async_await on an io_context):
// - rfc7748: RFC 7748 section 5.2's two scalar multiplications and section 6.1's Alice and Bob:
//   from_secret gives the RFC's public keys, agree the RFC's outputs and shared secret, each equal
//   to libsodium's.
// - generated_beside_libsodium: a key pair WebCrypto generated, in both waits, is locked and
//   agrees with a libsodium key pair on the secret libsodium agrees on.
// - formats: a browser key pair's public key in spki equals libsodium's; libsodium's PKCS#8, its
//   PEM and the raw secret key decode into a browser key pair that agrees as libsodium's does.
// - not_supported: a runtime without X25519 gives errc::not_supported for generate, from_secret
//   and agree, in both waits.
// - keys_locked: the private key of from_secret and of generate is non-extractable, for deriveBits
//   alone; the PKCS#8's copy WebCrypto took is zeroed once the import settled.
// - public_keys_cached: a peer agreed with twice is imported once; many peers keep the cache
//   bounded, and a peer evicted is imported again.
// - errors: a moved-from key pair's invalid_state, before any WebCrypto call; an empty secret
//   key's invalid_key_size.
// - wycheproof: Wycheproof's x25519_test.json through the four forms of agree, each verdict
//   libsodium's: a peer of low order is weak_public_key, from WebCrypto's OperationError.
// - all_zero_result: an all-zero shared secret a runtime returns without refusing is
//   weak_public_key in the four forms, from the library's own check.
// - deferred_from_secret: async_from_secret with a deferred token, the secret key refilled before
//   the launch, gives the key pair of the secret key at the call, its public and private keys
//   alike.
// - destroyed_in_flight: a key pair destroyed while its async_agree is in flight; the shared
//   secret is libsodium's.
// - cancelled_agree: a cancelled async_agree, for every cancellation type, its secret zeroed.
// - refused_in_a_plain_export: generate, from_secret and agree in a plain export called from a
//   JavaScript event give cannot_suspend before their inputs' own refusals.
// Every test leaves webcrypto.js's tables empty once its key pairs are gone.

#include <webcpp/crypto/backends/browser.hpp>
#include <webcpp/crypto/backends/sodium.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/secure/secret.hpp>

#include <webcpp/asio/bind_cancellation_slot.hpp>
#include <webcpp/asio/cancellation_signal.hpp>
#include <webcpp/asio/cancellation_type.hpp>
#include <webcpp/asio/deferred.hpp>
#include <webcpp/asio/error.hpp>
#include <webcpp/asio/io_context.hpp>

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/errc.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <webcpp/test/exit_status.hpp>

#include "support/browser.hpp"
#include "support/browser_completion.hpp"
#include "support/browser_faults.hpp"
#include "support/hex.hpp"
#include "support/test_data.hpp"

#include <emscripten/em_asm.h>
#include <emscripten/emscripten.h>

#include <algorithm>
#include <array>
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
namespace secure = webcpp::secure;
namespace x25519 = crypto::curves::x25519;
namespace browser = webcpp::test::crypto_browser;
namespace json = boost::json;
using browser::check_tables_empty;
using browser::complete;
using crypto::backends::sodium;
using webcpp::test::from_hex;

using browser_keypair = x25519::basic_keypair<crypto::backends::browser>;
using sodium_keypair = x25519::basic_keypair<sodium>;
using shared_secret = secure::secret<32>;

bool same_bytes(std::span<std::uint8_t const> left, std::span<std::uint8_t const> right) {
    return std::ranges::equal(left, right);
}

/** The bytes of a shared secret, or none for an error, as a test compares them. */
std::optional<std::vector<std::uint8_t>> bytes_of(
    boost::system::result<shared_secret> const& shared) {
    if (!shared) {
        return std::nullopt;
    }
    auto const view = shared->bytes();
    return std::vector<std::uint8_t>(view.begin(), view.end());
}

/** A completion's outcome as a result. */
template <class Value>
boost::system::result<Value> as_result(browser::completion<Value>& done) {
    if (done.code) {
        return done.code;
    }
    return std::move(*done.value);
}

/** The four forms of from_secret, each giving a key pair or its error. */
std::array<boost::system::result<browser_keypair>, 4> from_secret_four(
    asio::io_context& context, std::span<std::uint8_t const> secret_key) {
    auto member_async =
        complete<browser_keypair>(context, [secret_key](auto const& executor, auto handler) {
            browser_keypair::async_from_secret(executor, secret_key, std::move(handler));
        });
    auto free_async =
        complete<browser_keypair>(context, [secret_key](auto const& executor, auto handler) {
            crypto::async_from_secret<browser_keypair>(executor, secret_key, std::move(handler));
        });
    return {
        browser_keypair::from_secret(secret_key),
        crypto::from_secret<browser_keypair>(secret_key),
        as_result(member_async),
        as_result(free_async),
    };
}

/** The four forms of agree with a peer, each giving the shared secret or its error. */
std::array<boost::system::result<shared_secret>, 4> agree_four(asio::io_context& context,
                                                               browser_keypair const& key_pair,
                                                               x25519::public_key const& peer) {
    auto member_async =
        complete<shared_secret>(context, [&key_pair, &peer](auto const& executor, auto handler) {
            key_pair.async_agree(executor, peer, std::move(handler));
        });
    auto free_async =
        complete<shared_secret>(context, [&key_pair, &peer](auto const& executor, auto handler) {
            crypto::async_agree(executor, key_pair, peer, std::move(handler));
        });
    return {
        key_pair.agree(peer),
        crypto::agree(key_pair, peer),
        as_result(member_async),
        as_result(free_async),
    };
}

/**
 RFC 7748 section 5.2: a scalar as from_secret's secret key in its four forms, a u-coordinate as
 the peer, and the output by agree's four forms, equal to the RFC's and to libsodium's.
*/
void scalar_multiplication(asio::io_context& context, std::string_view scalar, std::string_view u,
                           std::string_view out) {
    auto const expected = from_hex(out);
    auto const peer = x25519::public_key::from_bytes(from_hex(u));
    auto const native = sodium_keypair::from_secret(from_hex(scalar));
    if (!BOOST_TEST(peer && native)) {
        return;
    }
    BOOST_TEST(bytes_of(native->agree(*peer)) == expected);
    for (auto const& key_pair : from_secret_four(context, from_hex(scalar))) {
        if (!BOOST_TEST(key_pair.has_value())) {
            continue;
        }
        BOOST_TEST(key_pair->public_key() == native->public_key());
        for (auto const& shared : agree_four(context, *key_pair, *peer)) {
            BOOST_TEST(bytes_of(shared) == expected);
        }
    }
}

/**
 RFC 7748 section 6.1's one party: its key pair by from_secret's four forms has the RFC's public
 key and agrees with the other party's on the RFC's shared secret, by agree's four forms.
*/
void rfc7748_party(asio::io_context& context, std::span<std::uint8_t const> secret_key,
                   std::span<std::uint8_t const> expected_public, x25519::public_key const& peer,
                   std::vector<std::uint8_t> const& shared) {
    for (auto const& key_pair : from_secret_four(context, secret_key)) {
        if (!BOOST_TEST(key_pair.has_value())) {
            continue;
        }
        auto const made_public = key_pair->public_key();
        BOOST_TEST(made_public && same_bytes(made_public->bytes(), expected_public));
        for (auto const& agreed : agree_four(context, *key_pair, peer)) {
            BOOST_TEST(bytes_of(agreed) == shared);
        }
    }
}

void rfc7748(asio::io_context& context) {
    scalar_multiplication(context,
                          "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                          "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    scalar_multiplication(context,
                          "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                          "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                          "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    // Section 6.1: Alice and Bob.
    auto const alice_secret =
        from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    auto const bob_secret =
        from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    auto const alice_public =
        from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    auto const bob_public =
        from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    auto const shared =
        from_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    auto const alice_peer = x25519::public_key::from_bytes(alice_public);
    auto const bob_peer = x25519::public_key::from_bytes(bob_public);
    if (!BOOST_TEST(alice_peer && bob_peer)) {
        return;
    }
    rfc7748_party(context, alice_secret, alice_public, *bob_peer, shared);
    rfc7748_party(context, bob_secret, bob_public, *alice_peer, shared);
}

/** Generated key pairs, synchronous and asynchronous, locked, agreeing as libsodium does. */
void generated_beside_libsodium(asio::io_context& context) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x5a);
    auto const native = sodium_keypair::from_secret(secret_key);
    auto const native_public =
        native ? native->public_key()
               : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(native && native_public)) {
        return;
    }
    auto generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(!generated_async.code);
    BOOST_TEST_EQ(browser::last_curve_locked(browser::curve::x25519), 1);
    {
        auto generated_sync = browser_keypair::generate();
        BOOST_TEST_EQ(browser::last_curve_locked(browser::curve::x25519), 1);
        std::array<boost::system::result<browser_keypair>, 2> const generated{
            std::move(generated_sync),
            as_result(generated_async),
        };
        for (auto const& key_pair : generated) {
            if (!BOOST_TEST(key_pair.has_value())) {
                continue;
            }
            auto const public_key = key_pair->public_key();
            if (!BOOST_TEST(public_key.has_value())) {
                continue;
            }
            auto const expected = bytes_of(native->agree(*public_key));
            BOOST_TEST(expected.has_value());
            for (auto const& shared : agree_four(context, *key_pair, *native_public)) {
                BOOST_TEST(bytes_of(shared) == expected);
            }
        }
        BOOST_TEST(generated[0] && generated[1] &&
                   generated[0]->public_key() != generated[1]->public_key());
    }
    generated_async.value.reset();
}

void formats() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x21);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x12);
    auto const native = sodium_keypair::from_secret(secret_key);
    auto const in_browser = browser_keypair::from_secret(secret_key);
    auto const peer_pair = sodium_keypair::from_secret(peer_secret);
    if (!BOOST_TEST(native && in_browser && peer_pair)) {
        return;
    }
    auto const native_spki = codecs::encode(crypto::formats::spki, *native->public_key());
    auto const browser_spki = codecs::encode(crypto::formats::spki, *in_browser->public_key());
    BOOST_TEST(native_spki && browser_spki && *native_spki == *browser_spki);

    auto const peer = peer_pair->public_key();
    if (!BOOST_TEST(peer.has_value())) {
        return;
    }
    auto const expected = bytes_of(native->agree(*peer));
    BOOST_TEST(expected.has_value());
    auto const agrees_as_native = [&](boost::system::result<browser_keypair> const& decoded) {
        BOOST_TEST(decoded.has_value());
        if (decoded) {
            BOOST_TEST(bytes_of(decoded->agree(*peer)) == expected);
            BOOST_TEST(decoded->public_key() == native->public_key());
        }
    };
    auto const der = codecs::encode(crypto::formats::pkcs8, *native);
    if (BOOST_TEST(der.has_value())) {
        agrees_as_native(codecs::decode<browser_keypair>(crypto::formats::pkcs8, der->view()));
        agrees_as_native(browser_keypair::decode(crypto::formats::pkcs8, der->view()));
    }
    auto const pem = codecs::encode(crypto::formats::pem(crypto::formats::pkcs8), *native);
    if (BOOST_TEST(pem.has_value())) {
        agrees_as_native(codecs::decode<browser_keypair>(
            crypto::formats::pem(crypto::formats::pkcs8), pem->view()));
    }
    agrees_as_native(codecs::decode<browser_keypair>(crypto::formats::raw, secret_key));
}

void not_supported(asio::io_context& context) {
    auto const unsupported = make_error_code(boost::system::errc::not_supported);
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x33);
    auto const made = browser_keypair::from_secret(secret_key);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x34);
    auto const peer_pair = sodium_keypair::from_secret(peer_secret);
    if (!BOOST_TEST(made && peer_pair)) {
        return;
    }
    auto const peer = peer_pair->public_key();
    browser::refuse_curve(browser::curve::x25519, true);
    BOOST_TEST(browser_keypair::generate().error() == unsupported);
    auto const generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(generated_async.code == unsupported);
    for (auto const& key_pair : from_secret_four(context, secret_key)) {
        BOOST_TEST(key_pair.error() == unsupported);
    }
    // A key made before the runtime lost X25519: the peer's import is refused.
    if (BOOST_TEST(peer.has_value())) {
        for (auto const& shared : agree_four(context, *made, *peer)) {
            BOOST_TEST(shared.error() == unsupported);
        }
    }
    browser::refuse_curve(browser::curve::x25519, false);
}

void keys_locked() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x44);
    browser::remember_inputs(true);
    {
        auto const imported = browser_keypair::from_secret(secret_key);
        BOOST_TEST(imported.has_value());
        BOOST_TEST_EQ(browser::last_curve_locked(browser::curve::x25519), 1);
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 1);
        // The shared secret deriveBits gives, viewed by the envelope, is zeroed once agree has
        // copied it out (final review B, m8).
        std::array<std::uint8_t, 32> peer_secret{};
        peer_secret.fill(0x45);
        auto const peer_pair = browser_keypair::from_secret(peer_secret);
        if (BOOST_TEST(imported && peer_pair)) {
            auto const peer = peer_pair->public_key();
            if (BOOST_TEST(peer.has_value())) {
                BOOST_TEST(imported->agree(*peer).has_value());
                BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::derived), 1);
            }
        }
    }
    browser::remember_inputs(false);
    {
        auto const generated = browser_keypair::generate();
        BOOST_TEST(generated.has_value());
        BOOST_TEST_EQ(browser::last_curve_locked(browser::curve::x25519), 1);
    }
}

void public_keys_cached() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x55);
    auto const key_pair = browser_keypair::from_secret(secret_key);
    secret_key.fill(0x56);
    auto const peer_pair = sodium_keypair::from_secret(secret_key);
    if (!BOOST_TEST(key_pair && peer_pair)) {
        return;
    }
    auto const peer = peer_pair->public_key();
    if (!BOOST_TEST(peer.has_value())) {
        return;
    }
    int const cached_before = browser::publics();
    browser::count_raw_imports(true);
    BOOST_TEST(key_pair->agree(*peer).has_value());
    int const cached_once = browser::publics();
    BOOST_TEST(key_pair->agree(*peer).has_value());
    // Two agreements, one import: the second found the peer in the cache.
    BOOST_TEST_EQ(browser::raw_imports(), 1);
    BOOST_TEST_EQ(browser::publics(), cached_once);
    BOOST_TEST_EQ(cached_once, cached_before + 1);
    for (std::uint8_t index = 0; index < 80; ++index) {
        secret_key.fill(index);
        auto const other = sodium_keypair::from_secret(secret_key);
        auto const other_peer =
            other ? other->public_key()
                  : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
        if (BOOST_TEST(other_peer.has_value())) {
            BOOST_TEST(key_pair->agree(*other_peer).has_value());
        }
    }
    BOOST_TEST_EQ(browser::publics(), 64);
    // The first peer was evicted by the 80 after it: agreeing with it again imports it again.
    int const imports_before = browser::raw_imports();
    BOOST_TEST(key_pair->agree(*peer).has_value());
    BOOST_TEST_EQ(browser::raw_imports(), imports_before + 1);
    browser::count_raw_imports(false);
}

void errors(asio::io_context& context) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x66);
    auto key_pair = browser_keypair::from_secret(secret_key);
    auto const peer =
        key_pair ? key_pair->public_key()
                 : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(key_pair && peer)) {
        return;
    }
    browser_keypair const moved = std::move(*key_pair);
    int const calls_before = browser::calls();
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair is the case tested
    BOOST_TEST(key_pair->public_key().error() == crypto::error::invalid_state);
    for (auto const& shared : agree_four(context, *key_pair, *peer)) {
        BOOST_TEST(shared.error() == crypto::error::invalid_state);
    }
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST(moved.agree(*peer).has_value());
    for (auto const& empty_secret : from_secret_four(context, std::span<std::uint8_t const>{})) {
        BOOST_TEST(empty_secret.error() == crypto::error::invalid_key_size);
    }
    std::array<std::uint8_t, 33> const long_secret{};
    for (auto const& long_made : from_secret_four(context, long_secret)) {
        BOOST_TEST(long_made.error() == crypto::error::invalid_key_size);
    }
}

/**
 An all-zero shared secret a runtime returns without refusing (a deriveBits that does not check
 its result): weak_public_key in the four forms, from the library's own check, as libsodium gives
 for a peer of low order.
*/
void all_zero_result(asio::io_context& context) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x71);
    auto const key_pair = browser_keypair::from_secret(secret_key);
    secret_key.fill(0x72);
    auto const peer_pair = sodium_keypair::from_secret(secret_key);
    auto const peer =
        peer_pair ? peer_pair->public_key()
                  : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(key_pair && peer)) {
        return;
    }
    browser::zero_derived_bits(true);
    for (auto const& shared : agree_four(context, *key_pair, *peer)) {
        BOOST_TEST(shared.error() == crypto::error::weak_public_key);
    }
    browser::zero_derived_bits(false);
    BOOST_TEST(key_pair->agree(*peer).has_value());
}

std::string text_of(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/** What one Wycheproof case gave on libsodium: a shared secret, a weak peer, or no keys made. */
enum class case_verdict : unsigned char { agreed, weak, not_made };

/**
 One Wycheproof case through the four forms of agree on the browser, each its verdict libsodium's:
 the shared secret, or the same error.
*/
case_verdict wycheproof_case(asio::io_context& context, json::value const& tested) {
    auto const secret_key = from_hex(text_of(tested.at("private")));
    auto const peer = x25519::public_key::from_bytes(from_hex(text_of(tested.at("public"))));
    auto const native = sodium_keypair::from_secret(secret_key);
    auto const key_pair = browser_keypair::from_secret(secret_key);
    if (!BOOST_TEST(peer && native && key_pair)) {
        return case_verdict::not_made;
    }
    auto const expected = native->agree(*peer);
    auto const expected_bytes = bytes_of(expected);
    auto const expected_code = expected ? boost::system::error_code{} : expected.error();
    for (auto const& shared : agree_four(context, *key_pair, *peer)) {
        BOOST_TEST(bytes_of(shared) == expected_bytes);
        BOOST_TEST((shared ? boost::system::error_code{} : shared.error()) == expected_code);
    }
    if (expected_code == crypto::error::weak_public_key) {
        return case_verdict::weak;
    }
    return case_verdict::agreed;
}

/**
 Wycheproof's x25519_test.json through the four forms of agree on the browser: each verdict, the
 shared secret or its error, is libsodium's; a peer of low order is weak_public_key.
*/
void wycheproof(asio::io_context& context) {
    boost::system::error_code parse_error;
    auto const document = json::parse(
        webcpp::test::read_file(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/x25519_test.json"),
        parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    int total = 0;
    int weak = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& tested : group.at("tests").as_array()) {
            auto const verdict = wycheproof_case(context, tested);
            total += verdict == case_verdict::not_made ? 0 : 1;
            weak += verdict == case_verdict::weak ? 1 : 0;
        }
    }
    BOOST_TEST_EQ(total, 518);
    BOOST_TEST_EQ(weak, 31);
}

/**
 Wycheproof's file again under a WebCrypto that refuses a non-canonical raw public key at import,
 as Firefox refuses two of the file's (tcId 94 and 95, found by the lane browser): RFC 7748's
 X25519 masks the most significant bit and works modulo 2^255 - 19, so every verdict is still
 libsodium's.
*/
void wycheproof_strict_import(asio::io_context& context) {
    browser::forget_publics();
    browser::strict_x25519_import(true);
    wycheproof(context);
    browser::strict_x25519_import(false);
    browser::forget_publics();
}

/**
 async_from_secret with a deferred token, the secret key's buffer refilled before the operation is
 launched: the key pair is the secret key's at the call, its public key and its private key alike,
 so that it agrees as libsodium's of that secret key does.
*/
void deferred_from_secret() {
    asio::io_context context;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x61);
    auto const native = sodium_keypair::from_secret(secret_key);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x62);
    auto const peer_pair = sodium_keypair::from_secret(peer_secret);
    auto const peer =
        peer_pair ? peer_pair->public_key()
                  : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(native && peer)) {
        return;
    }
    auto const expected = bytes_of(native->agree(*peer));
    auto deferred =
        browser_keypair::async_from_secret(context.get_executor(), secret_key, asio::deferred);
    secret_key.fill(0x99);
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
    BOOST_TEST(made.value->public_key() == native->public_key());
    BOOST_TEST(bytes_of(made.value->agree(*peer)) == expected);
    made.value.reset();
    check_tables_empty();
}

/**
 A key pair destroyed while its async_agree is in flight (the spec's scenario): the shared secret
 completes, libsodium's, and the key is released once it settles.
*/
void destroyed_in_flight() {
    asio::io_context context;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x31);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x32);
    auto const native = sodium_keypair::from_secret(secret_key);
    auto const peer_pair = sodium_keypair::from_secret(peer_secret);
    auto const peer =
        peer_pair ? peer_pair->public_key()
                  : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(native && peer)) {
        return;
    }
    auto const expected = bytes_of(native->agree(*peer));
    std::optional<browser_keypair> made;
    {
        auto imported = browser_keypair::from_secret(secret_key);
        if (!BOOST_TEST(imported.has_value() && expected.has_value())) {
            return;
        }
        made.emplace(std::move(*imported));
    }
    browser::completion<shared_secret> agreed_once;
    made->async_agree(context.get_executor(), *peer,
                      [&agreed_once](boost::system::error_code code, shared_secret value) {
                          ++agreed_once.calls;
                          agreed_once.code = code;
                          agreed_once.value.emplace(std::move(value));
                      });
    made.reset();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(agreed_once.calls, 1);
    BOOST_TEST(!agreed_once.code);
    BOOST_TEST(agreed_once.value.has_value() && same_bytes(agreed_once.value->bytes(), *expected));
    check_tables_empty();
}

/**
 A cancelled async_agree, for every cancellation type: operation_aborted once with a secret of
 zeros, the late settlement inert, the tables empty once it has settled.
*/
void cancelled_agree() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x41);
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x42);
    auto const peer_pair = sodium_keypair::from_secret(peer_secret);
    auto const peer =
        peer_pair ? peer_pair->public_key()
                  : boost::system::result<x25519::public_key>(crypto::error::backend_failure);
    if (!BOOST_TEST(peer.has_value())) {
        return;
    }
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context context;
        std::optional<browser_keypair> made;
        {
            auto imported = browser_keypair::from_secret(secret_key);
            if (!BOOST_TEST(imported.has_value())) {
                return;
            }
            made.emplace(std::move(*imported));
        }
        asio::cancellation_signal signal;
        browser::completion<shared_secret> aborted;
        made->async_agree(
            context.get_executor(), *peer,
            asio::bind_cancellation_slot(
                signal.slot(), [&aborted](boost::system::error_code code, shared_secret value) {
                    ++aborted.calls;
                    aborted.code = code;
                    aborted.value.emplace(std::move(value));
                }));
        signal.emit(type);
        // The promise settles later: the loop runs until it has, so that its abandoned envelope
        // is dropped before the tables are read.
        browser::run_until(context, [] { return browser::nothing_in_flight(); });
        BOOST_TEST_EQ(aborted.calls, 1);
        BOOST_TEST(aborted.code == asio::error::operation_aborted);
        BOOST_TEST(aborted.value.has_value() &&
                   std::ranges::all_of(aborted.value->bytes(),
                                       [](std::uint8_t byte) { return byte == 0; }));
        made.reset();
        check_tables_empty();
    }
}

/** What the plain export saw: each call's error, and webcrypto.js's count around them. */
struct plain_export_state {
    std::optional<browser_keypair> keyed;
    std::optional<browser_keypair> moved_from;
    std::optional<x25519::public_key> peer;
    std::array<boost::system::error_code, 3> codes{};
    int calls_before = 0;
    int calls_after = 0;
    int called = 0;
};

plain_export_state& plain_export() {
    static plain_export_state state;
    return state;
}

template <class Value>
boost::system::error_code code_of(boost::system::result<Value> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

}  // namespace

extern "C" {
/**
 A plain export, called from a JavaScript event while main waits in run: generate, from_secret of
 31 bytes and agree by a moved-from key pair, each refused with cannot_suspend before its own
 check.
*/
EMSCRIPTEN_KEEPALIVE void x25519_from_event() {
    auto& state = plain_export();
    ++state.called;
    state.calls_before = browser::calls();
    std::array<std::uint8_t, 31> const short_secret{};
    state.codes[0] = code_of(browser_keypair::generate());
    state.codes[1] = code_of(browser_keypair::from_secret(short_secret));
    state.codes[2] = code_of(state.moved_from->agree(*state.peer));
    state.calls_after = browser::calls();
}
}

namespace {

/**
 Each synchronous form in a plain export called from a JavaScript event: cannot_suspend, before
 the input's own refusal (a short secret key's invalid_key_size, a moved-from key pair's
 invalid_state), and no WebCrypto call.
*/
void refused_in_a_plain_export() {
    auto& state = plain_export();
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x51);
    auto made = browser_keypair::from_secret(secret_key);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const peer = made->public_key();
    if (!BOOST_TEST(peer.has_value())) {
        return;
    }
    state.keyed.emplace(std::move(*made));
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from key pair, the export's to agree with
    state.moved_from.emplace(std::move(*made));
    state.peer.emplace(*peer);
    asio::io_context context;
    // clang-format off
    EM_ASM({ setTimeout(function() { Module['_x25519_from_event'](); }, 0); });
    // clang-format on
    // main waits in run until the event has called the export.
    browser::run_until(context, [&state] { return state.called == 1; });
    BOOST_TEST_EQ(state.called, 1);
    for (auto const& code : state.codes) {
        BOOST_TEST(code == crypto::error::cannot_suspend);
    }
    BOOST_TEST_EQ(state.calls_after, state.calls_before);
    state.keyed.reset();
    state.moved_from.reset();
    check_tables_empty();
}

}  // namespace

int main() {
    asio::io_context context;
    // Each test's key pairs are gone when it returns: the tables are empty after each.
    rfc7748(context);
    check_tables_empty();
    generated_beside_libsodium(context);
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
    wycheproof_strict_import(context);
    check_tables_empty();
    all_zero_result(context);
    check_tables_empty();
    deferred_from_secret();
    destroyed_in_flight();
    cancelled_agree();
    refused_in_a_plain_export();
    return webcpp::test::exit_status(boost::report_errors());
}
