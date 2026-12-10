// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// P-256 on backends::browser, WebCrypto (design D2, D6, D7, D8, D10, R8, R9; tasks.md 2.4), each
// operation in its four forms, the member and the free, synchronous (waiting by suspension on
// main's stack) and asynchronous (through async_await on an io_context):
// - rfc6979: RFC 6979 section A.2.5's key by from_secret has the RFC's public key; its browser
//   signatures of "sample", each low S, verify on BearSSL under both policies and differ from
//   BearSSL's deterministic one and from each other, and BearSSL's verify on the browser; the RFC's
//   own signature, whose S is high, verifies under any_s and is invalid_signature under low_s_only
//   with no WebCrypto call; another message is refused.
// - random_messages: 200 messages of every length up to 199 bytes, each browser signature low S
//   and verifying on BearSSL.
// - wycheproof_ecdsa: Wycheproof's ecdsa_secp256r1_sha256_p1363_test.json, every case's verdict in
//   the four forms of verify under any_s BearSSL's.
// - wycheproof_ecdh: Wycheproof's ecdh_secp256r1_ecpoint_test.json, every case's shared x in the
//   four forms of agree the file's, a point it refuses refused before WebCrypto.
// - generated_beside_bearssl: a key pair generate drew in both waits, its two keys locked, agrees
//   with a BearSSL key pair on BearSSL's secret and signs what BearSSL verifies.
// - formats: a browser key pair's public key in spki equals BearSSL's; BearSSL's PKCS#8, its PEM
//   and the raw scalar decode into a browser key pair whose signatures and BearSSL's verify under
//   each other's public key, whose raw public key is BearSSL's and which agrees as BearSSL's does.
// - public_key_imported_when_used: a public key decoded from spki is imported by none of the
//   decode, by its first verify alone, and by its first agree as ECDH's (design R8).
// - not_supported: a runtime without ECDSA and ECDH gives errc::not_supported for generate,
//   from_secret, sign, verify and agree, in both waits.
// - keys_locked: from_secret's and generate's keys are non-extractable, ECDSA for sign and ECDH
//   for deriveBits alone; the PKCS#8's copy WebCrypto took is zeroed once the imports settled.
// - errors: a moved-from key pair's invalid_state, a scalar's invalid_key_size and
//   invalid_secret_key, each before any WebCrypto call.
// - deferred_from_secret: async_from_secret with a deferred token, the scalar refilled before the
//   launch, gives the key pair of the scalar at the call.
// - destroyed_in_flight: a key pair destroyed while its async_sign is in flight; the signature
//   verifies on BearSSL.
// - destroyed_in_flight_agree: a key pair destroyed while its async_agree with a peer not yet
//   imported is in flight; the shared x is BearSSL's.
// - cancelled_agree: a cancelled async_agree, for every cancellation type, its secret zeroed.
// - refused_in_a_plain_export: generate, from_secret, sign, verify and agree in a plain export
//   called from a JavaScript event give cannot_suspend before their inputs' own refusals, verify's
//   the policy's of a high S.
// Every test leaves webcrypto.js's tables empty once its key pairs are gone.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/browser.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/factories.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/signing.hpp>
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
#include "support/hex.hpp"
#include "support/p256_data.hpp"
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
namespace p256 = crypto::curves::p256;
namespace data = webcpp::test::p256;
namespace browser = webcpp::test::crypto_browser;
namespace json = boost::json;
using browser::check_tables_empty;
using browser::complete;
using browser::complete_plain;
using crypto::backends::bearssl;
using webcpp::test::from_hex;

using browser_keypair = p256::basic_keypair<crypto::backends::browser>;
using browser_public = p256::basic_public_key<crypto::backends::browser>;
using native_keypair = p256::basic_keypair<bearssl>;
using native_public = p256::basic_public_key<bearssl>;
using signature = p256::ecdsa_signature;
using shared_secret = secure::secret<32>;

constexpr auto ecdsa = crypto::signing_schemes::ecdsa_sha256;
constexpr auto any_s = crypto::verification_policies::any_s;
constexpr auto low_s_only = crypto::verification_policies::low_s_only;

/** The bytes of a text, as a message. */
std::span<std::uint8_t const> text_bytes(std::string_view text) {
    return {reinterpret_cast<std::uint8_t const*>(text.data()),  // NOLINT: a text's bytes
            text.size()};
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

/** An outcome's error code, none for a success. */
template <class Value>
boost::system::error_code code_of(boost::system::result<Value> const& done) {
    return done ? boost::system::error_code{} : done.error();
}

/** A completion's outcome as a result. */
template <class Value>
boost::system::result<Value> as_result(browser::completion<Value>& done) {
    if (done.code) {
        return done.code;
    }
    return std::move(*done.value);
}

/** The browser's public key of BearSSL's, the same point. */
browser_public on_browser(native_public const& public_key) {
    return browser_public::from_bytes(public_key.uncompressed()).value();
}

/** BearSSL's public key of the browser's, the same point. */
native_public on_bearssl(browser_public const& public_key) {
    return native_public::from_bytes(public_key.uncompressed()).value();
}

/** The four forms of from_secret, each giving a key pair or its error. */
std::array<boost::system::result<browser_keypair>, 4> from_secret_four(
    asio::io_context& context, std::span<std::uint8_t const> scalar) {
    auto member_async =
        complete<browser_keypair>(context, [scalar](auto const& executor, auto handler) {
            browser_keypair::async_from_secret(executor, scalar, std::move(handler));
        });
    auto free_async =
        complete<browser_keypair>(context, [scalar](auto const& executor, auto handler) {
            crypto::async_from_secret<browser_keypair>(executor, scalar, std::move(handler));
        });
    return {
        browser_keypair::from_secret(scalar),
        crypto::from_secret<browser_keypair>(scalar),
        as_result(member_async),
        as_result(free_async),
    };
}

/** The four forms of sign of a message. */
std::array<boost::system::result<signature>, 4> sign_four(asio::io_context& context,
                                                          browser_keypair const& key_pair,
                                                          std::span<std::uint8_t const> message) {
    auto member_async =
        complete<signature>(context, [&key_pair, message](auto const& executor, auto handler) {
            key_pair.async_sign(executor, ecdsa, message, std::move(handler));
        });
    auto free_async =
        complete<signature>(context, [&key_pair, message](auto const& executor, auto handler) {
            crypto::async_sign(executor, key_pair, ecdsa, message, std::move(handler));
        });
    return {
        key_pair.sign(ecdsa, message),
        crypto::sign(key_pair, ecdsa, message),
        as_result(member_async),
        as_result(free_async),
    };
}

/** The four forms of verify on the browser under `Policy`, each its error code, none for a success.
 */
template <class Policy>
std::array<boost::system::error_code, 4> verify_four(asio::io_context& context,
                                                     browser_public const& public_key,
                                                     Policy policy, signature const& checked,
                                                     std::span<std::uint8_t const> message) {
    auto const member_async = complete_plain(
        context, [&public_key, policy, &checked, message](auto const& executor, auto handler) {
            public_key.async_verify(executor, ecdsa, policy, checked, message, std::move(handler));
        });
    auto const free_async = complete_plain(
        context, [&public_key, policy, &checked, message](auto const& executor, auto handler) {
            crypto::async_verify(executor, ecdsa, policy, checked, message, public_key,
                                 std::move(handler));
        });
    return {
        code_of(public_key.verify(ecdsa, policy, checked, message)),
        code_of(crypto::verify(ecdsa, policy, checked, message, public_key)),
        member_async.code,
        free_async.code,
    };
}

/** The four forms of agree with a peer, each giving the shared x or its error. */
std::array<boost::system::result<shared_secret>, 4> agree_four(asio::io_context& context,
                                                               browser_keypair const& key_pair,
                                                               browser_public const& peer) {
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

/** Whether BearSSL verifies a signature under both policies. */
bool bearssl_verifies(native_public const& public_key, signature const& checked,
                      std::span<std::uint8_t const> message) {
    return crypto::verify(ecdsa, any_s, checked, message, public_key).has_value() &&
           crypto::verify(ecdsa, low_s_only, checked, message, public_key).has_value();
}

/** Every code of the four forms equal to `expected`. */
void expect_four(std::array<boost::system::error_code, 4> const& codes,
                 boost::system::error_code expected) {
    for (auto const& code : codes) {
        BOOST_TEST(code == expected);
    }
}

/**
 RFC 6979 section A.2.5's key on the browser: from_secret's four forms give the RFC's public key,
 and each key pair's four signatures of "sample" are low S, verify on BearSSL and differ from
 BearSSL's, RFC 6979's deterministic one, and from each other: WebCrypto draws a random nonce
 (final review B, m3).
*/
void rfc6979_signing(asio::io_context& context, native_public const& native_key,
                     signature const& bearssl_signed) {
    std::vector<std::array<std::uint8_t, 64>> seen;
    for (auto const& key_pair : from_secret_four(context, data::rfc6979_scalar)) {
        if (!BOOST_TEST(key_pair.has_value())) {
            continue;
        }
        auto const public_key = key_pair->public_key();
        BOOST_TEST(public_key &&
                   std::ranges::equal(public_key->uncompressed(), data::rfc6979_public));
        for (auto const& signed_sample : sign_four(context, *key_pair, text_bytes("sample"))) {
            if (!BOOST_TEST(signed_sample && signed_sample->is_low_s() &&
                            bearssl_verifies(native_key, *signed_sample, text_bytes("sample")))) {
                continue;
            }
            BOOST_TEST(!std::ranges::equal(signed_sample->bytes(), bearssl_signed.bytes()));
            std::array<std::uint8_t, 64> made{};
            std::ranges::copy(signed_sample->bytes(), made.begin());
            BOOST_TEST(std::ranges::find(seen, made) == seen.end());
            seen.push_back(made);
        }
    }
    BOOST_TEST_EQ(seen.size(), 16U);
}

/**
 RFC 6979 section A.2.5 on the browser: its key's browser signatures verify on BearSSL; BearSSL's
 signature verifies on the browser under both policies; the RFC's own, whose S is high, under any_s
 alone, low_s_only refusing it with no WebCrypto call; another message is refused.
*/
void rfc6979(asio::io_context& context) {
    auto const native = native_keypair::from_secret(data::rfc6979_scalar);
    auto const native_key = native_public::from_bytes(data::rfc6979_public);
    auto const section = signature::from_bytes(data::rfc6979_sample);
    if (!BOOST_TEST(native && native_key && section)) {
        return;
    }
    auto const native_signed = native->sign(ecdsa, text_bytes("sample"));
    if (!BOOST_TEST(native_signed.has_value())) {
        return;
    }
    rfc6979_signing(context, *native_key, *native_signed);
    auto const browser_key = on_browser(*native_key);
    expect_four(verify_four(context, browser_key, any_s, *native_signed, text_bytes("sample")), {});
    expect_four(verify_four(context, browser_key, low_s_only, *native_signed, text_bytes("sample")),
                {});
    expect_four(verify_four(context, browser_key, any_s, *section, text_bytes("sample")), {});
    int const calls_before = browser::calls();
    expect_four(verify_four(context, browser_key, low_s_only, *section, text_bytes("sample")),
                crypto::error::invalid_signature);
    // The policy refused the high S before WebCrypto, in the four forms.
    BOOST_TEST_EQ(browser::calls(), calls_before);
    expect_four(verify_four(context, browser_key, any_s, *section, text_bytes("samples")),
                crypto::error::invalid_signature);
}

/**
 200 messages, of every length from 0 to 199 bytes: each browser signature is low S, as the key
 pair normalizes WebCrypto's, and verifies on BearSSL under both policies.
*/
void random_messages() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x5c);
    auto const key_pair = browser_keypair::from_secret(scalar);
    auto const public_key =
        key_pair ? key_pair->public_key()
                 : boost::system::result<browser_public>(crypto::error::backend_failure);
    if (!BOOST_TEST(key_pair && public_key)) {
        return;
    }
    auto const native_key = on_bearssl(*public_key);
    std::uint32_t state = 0x2545f491;
    int low_s = 0;
    for (std::size_t length = 0; length < 200; ++length) {
        std::vector<std::uint8_t> message(length);
        for (auto& byte : message) {
            state = (state * 1664525U) + 1013904223U;
            byte = static_cast<std::uint8_t>(state >> 24U);
        }
        auto const signed_message = key_pair->sign(ecdsa, message);
        if (!BOOST_TEST(signed_message.has_value())) {
            continue;
        }
        low_s += signed_message->is_low_s() ? 1 : 0;
        BOOST_TEST(bearssl_verifies(native_key, *signed_message, message));
    }
    BOOST_TEST_EQ(low_s, 200);
}

std::string text_of(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/** A Wycheproof file of the test vectors. */
json::value wycheproof_file(std::string const& name) {
    boost::system::error_code parse_error;
    auto document = json::parse(
        webcpp::test::read_file(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/" + name + ".json"),
        parse_error);
    BOOST_TEST(!parse_error);
    return document;
}

/**
 One Wycheproof ECDSA case through the four forms of verify under any_s on the browser, each
 verdict BearSSL's; a signature of another size is refused by from_bytes on both alike.
*/
bool wycheproof_ecdsa_case(asio::io_context& context, json::value const& tested,
                           browser_public const& browser_key, native_public const& native_key) {
    auto const message = from_hex(text_of(tested.at("msg")));
    auto const decoded = signature::from_bytes(from_hex(text_of(tested.at("sig"))));
    if (!decoded) {
        return false;
    }
    auto const native_verdict =
        code_of(crypto::verify(ecdsa, any_s, *decoded, message, native_key));
    expect_four(verify_four(context, browser_key, any_s, *decoded, message), native_verdict);
    return !native_verdict;
}

/**
 Wycheproof's ecdsa_secp256r1_sha256_p1363_test.json on the browser: every case's verdict in the
 four forms of verify under any_s is BearSSL's, which the file's own check
 (p256_wycheproof_bearssl) holds to the file's.
*/
void wycheproof_ecdsa(asio::io_context& context) {
    auto const document = wycheproof_file("ecdsa_secp256r1_sha256_p1363_test");
    int total = 0;
    int verified = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const point = from_hex(text_of(group.at("publicKey").at("uncompressed")));
        auto const browser_key = browser_public::from_bytes(point);
        auto const native_key = native_public::from_bytes(point);
        if (!BOOST_TEST(browser_key && native_key)) {
            continue;
        }
        for (auto const& tested : group.at("tests").as_array()) {
            ++total;
            verified += wycheproof_ecdsa_case(context, tested, *browser_key, *native_key) ? 1 : 0;
        }
    }
    BOOST_TEST_EQ(total, 262);
    BOOST_TEST_EQ(verified, 173);
}

/**
 A Wycheproof case's private key as 32 bytes: an ASN.1 integer's bytes, its leading zeros
 stripped and the rest left-padded.
*/
std::vector<std::uint8_t> scalar_of(std::vector<std::uint8_t> const& integer) {
    auto const first = std::ranges::find_if(integer, [](std::uint8_t byte) { return byte != 0; });
    std::vector<std::uint8_t> const significant(first, integer.end());
    if (significant.size() > 32) {
        return {};
    }
    std::vector<std::uint8_t> padded(32 - significant.size(), 0);
    padded.insert(padded.end(), significant.begin(), significant.end());
    return padded;
}

/** What one Wycheproof ECDH case gave: a shared x, a point refused, or no key pair made. */
enum class ecdh_verdict : unsigned char { agreed, refused, not_made };

/**
 One Wycheproof ECDH case on the browser: a point the browser's public key refuses is
 invalid_public_key, as on BearSSL, before WebCrypto; any other gives the file's shared x in the
 four forms of agree.
*/
ecdh_verdict wycheproof_ecdh_case(asio::io_context& context, json::value const& tested) {
    auto const point = from_hex(text_of(tested.at("public")));
    auto const peer = browser_public::from_bytes(point);
    auto const native_peer = native_public::from_bytes(point);
    BOOST_TEST(peer.has_value() == native_peer.has_value());
    if (!peer) {
        BOOST_TEST(peer.error() == crypto::error::invalid_public_key);
        BOOST_TEST(text_of(tested.at("result")) == "invalid");
        return ecdh_verdict::refused;
    }
    auto const key_pair =
        browser_keypair::from_secret(scalar_of(from_hex(text_of(tested.at("private")))));
    if (!BOOST_TEST(key_pair.has_value())) {
        return ecdh_verdict::not_made;
    }
    auto const shared = from_hex(text_of(tested.at("shared")));
    for (auto const& agreed : agree_four(context, *key_pair, *peer)) {
        BOOST_TEST(bytes_of(agreed) == shared);
    }
    return ecdh_verdict::agreed;
}

/**
 Wycheproof's ecdh_secp256r1_ecpoint_test.json on the browser: the 331 cases whose point is valid
 (one of them compressed) give the file's shared x in the four forms of agree; the 24 whose point
 is not are refused by the public key, before WebCrypto.
*/
void wycheproof_ecdh(asio::io_context& context) {
    auto const document = wycheproof_file("ecdh_secp256r1_ecpoint_test");
    int agreed = 0;
    int refused = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& tested : group.at("tests").as_array()) {
            auto const verdict = wycheproof_ecdh_case(context, tested);
            agreed += verdict == ecdh_verdict::agreed ? 1 : 0;
            refused += verdict == ecdh_verdict::refused ? 1 : 0;
        }
    }
    BOOST_TEST_EQ(agreed, 331);
    BOOST_TEST_EQ(refused, 24);
}

/**
 One generated key pair beside BearSSL's: agrees on BearSSL's shared x in the four forms, and
 signs in the four forms what BearSSL verifies.
*/
void beside_bearssl(asio::io_context& context, browser_keypair const& key_pair,
                    native_keypair const& native) {
    auto const public_key = key_pair.public_key();
    auto const native_key = native.public_key();
    if (!BOOST_TEST(public_key && native_key)) {
        return;
    }
    auto const expected = bytes_of(native.agree(on_bearssl(*public_key)));
    BOOST_TEST(expected.has_value());
    for (auto const& shared : agree_four(context, key_pair, on_browser(*native_key))) {
        BOOST_TEST(bytes_of(shared) == expected);
    }
    for (auto const& signed_message : sign_four(context, key_pair, text_bytes("generated"))) {
        BOOST_TEST(signed_message && bearssl_verifies(on_bearssl(*public_key), *signed_message,
                                                      text_bytes("generated")));
    }
}

/** Generated key pairs, synchronous and asynchronous, locked, agreeing and signing as BearSSL. */
void generated_beside_bearssl(asio::io_context& context) {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x5a);
    auto const native = native_keypair::from_secret(scalar);
    if (!BOOST_TEST(native.has_value())) {
        return;
    }
    auto generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(!generated_async.code);
    BOOST_TEST_EQ(browser::last_p256_locked(), 1);
    {
        auto generated_sync = browser_keypair::generate();
        BOOST_TEST_EQ(browser::last_p256_locked(), 1);
        std::array<boost::system::result<browser_keypair>, 2> const generated{
            std::move(generated_sync),
            as_result(generated_async),
        };
        for (auto const& key_pair : generated) {
            if (BOOST_TEST(key_pair.has_value())) {
                beside_bearssl(context, *key_pair, *native);
            }
        }
        BOOST_TEST(generated[0] && generated[1] &&
                   generated[0]->public_key() != generated[1]->public_key());
    }
    generated_async.value.reset();
}

/**
 A key pair decoded into the browser beside BearSSL's of the same scalar (the spec's scenario "A
 PKCS#8 imported into the browser"): both sign the same message, each signature verifies under the
 other's public key under both policies, the raw encodings of the two public keys are equal, and
 both agree with a peer on the same x.
*/
void decoded_as_native(boost::system::result<browser_keypair> const& decoded,
                       native_keypair const& native, native_public const& peer) {
    if (!BOOST_TEST(decoded.has_value())) {
        return;
    }
    auto const browser_key = decoded->public_key();
    auto const native_key = native.public_key();
    if (!BOOST_TEST(browser_key && native_key)) {
        return;
    }
    auto const browser_raw = codecs::encode(crypto::formats::raw, *browser_key);
    auto const native_raw = codecs::encode(crypto::formats::raw, *native_key);
    BOOST_TEST(browser_raw && native_raw &&
               std::ranges::equal(browser_raw->view(), native_raw->view()));
    auto const message = text_bytes("pkcs8");
    auto const browser_signed = decoded->sign(ecdsa, message);
    auto const native_signed = native.sign(ecdsa, message);
    if (!BOOST_TEST(browser_signed && native_signed)) {
        return;
    }
    BOOST_TEST(bearssl_verifies(*native_key, *browser_signed, message));
    BOOST_TEST(browser_key->verify(ecdsa, any_s, *native_signed, message).has_value());
    BOOST_TEST(browser_key->verify(ecdsa, low_s_only, *native_signed, message).has_value());
    auto const expected = bytes_of(native.agree(peer));
    BOOST_TEST(expected.has_value() && bytes_of(decoded->agree(on_browser(peer))) == expected);
}

/**
 The formats: a browser key pair's spki equals BearSSL's; BearSSL's PKCS#8, by codecs::decode and
 by the member, its PEM and the raw scalar decode into browser key pairs that sign, verify, encode
 and agree as BearSSL's does (decoded_as_native).
*/
void formats() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x21);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(0x12);
    auto const native = native_keypair::from_secret(scalar);
    auto const in_browser = browser_keypair::from_secret(scalar);
    auto const peer_pair = native_keypair::from_secret(peer_scalar);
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
    auto const der = codecs::encode(crypto::formats::pkcs8, *native);
    if (BOOST_TEST(der.has_value())) {
        decoded_as_native(codecs::decode<browser_keypair>(crypto::formats::pkcs8, der->view()),
                          *native, *peer);
        decoded_as_native(browser_keypair::decode(crypto::formats::pkcs8, der->view()), *native,
                          *peer);
    }
    auto const pem = codecs::encode(crypto::formats::pem(crypto::formats::pkcs8), *native);
    if (BOOST_TEST(pem.has_value())) {
        decoded_as_native(codecs::decode<browser_keypair>(
                              crypto::formats::pem(crypto::formats::pkcs8), pem->view()),
                          *native, *peer);
    }
    decoded_as_native(codecs::decode<browser_keypair>(crypto::formats::raw, scalar), *native,
                      *peer);
}

/**
 A public key decoded from spki is imported into WebCrypto at its first use alone (design R8):
 the decode imports nothing, the first verify imports it as ECDSA's, a second verify finds it in
 the cache, and the first agree with it imports it as ECDH's.
*/
void public_key_imported_when_used() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x2b);
    auto const native = native_keypair::from_secret(scalar);
    scalar.fill(0x2c);
    auto const key_pair = browser_keypair::from_secret(scalar);
    if (!BOOST_TEST(native && key_pair)) {
        return;
    }
    auto const spki = codecs::encode(crypto::formats::spki, *native->public_key());
    auto const signed_message = native->sign(ecdsa, text_bytes("lazy"));
    if (!BOOST_TEST(spki && signed_message)) {
        return;
    }
    browser::count_raw_imports(true);
    auto const decoded = codecs::decode<browser_public>(crypto::formats::spki, spki->view());
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST_EQ(browser::raw_imports(), 0);
        BOOST_TEST(decoded->verify(ecdsa, low_s_only, *signed_message, text_bytes("lazy")));
        BOOST_TEST_EQ(browser::raw_imports(), 1);
        BOOST_TEST(decoded->verify(ecdsa, low_s_only, *signed_message, text_bytes("lazy")));
        BOOST_TEST_EQ(browser::raw_imports(), 1);
        BOOST_TEST(key_pair->agree(*decoded).has_value());
        BOOST_TEST_EQ(browser::raw_imports(), 2);
        BOOST_TEST(key_pair->agree(*decoded).has_value());
        BOOST_TEST_EQ(browser::raw_imports(), 2);
    }
    browser::count_raw_imports(false);
}

void not_supported(asio::io_context& context) {
    auto const unsupported = make_error_code(boost::system::errc::not_supported);
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x33);
    auto const made = browser_keypair::from_secret(scalar);
    scalar.fill(0x34);
    auto const native = native_keypair::from_secret(scalar);
    if (!BOOST_TEST(made && native)) {
        return;
    }
    auto const peer = on_browser(*native->public_key());
    auto const signed_message = native->sign(ecdsa, text_bytes("unsupported"));
    if (!BOOST_TEST(signed_message.has_value())) {
        return;
    }
    browser::refuse_curve(browser::curve::ecdsa, true);
    browser::refuse_curve(browser::curve::ecdh, true);
    BOOST_TEST(browser_keypair::generate().error() == unsupported);
    auto const generated_async =
        complete<browser_keypair>(context, [](auto const& executor, auto handler) {
            browser_keypair::async_generate(executor, std::move(handler));
        });
    BOOST_TEST(generated_async.code == unsupported);
    for (auto const& key_pair : from_secret_four(context, scalar)) {
        BOOST_TEST(key_pair.error() == unsupported);
    }
    // A key made before the runtime lost P-256: each operation is refused.
    for (auto const& signed_again : sign_four(context, *made, text_bytes("unsupported"))) {
        BOOST_TEST(signed_again.error() == unsupported);
    }
    expect_four(verify_four(context, peer, any_s, *signed_message, text_bytes("unsupported")),
                unsupported);
    for (auto const& shared : agree_four(context, *made, peer)) {
        BOOST_TEST(shared.error() == unsupported);
    }
    // Restored in the reverse order: each refusal wraps the SubtleCrypto before it.
    browser::refuse_curve(browser::curve::ecdh, false);
    browser::refuse_curve(browser::curve::ecdsa, false);
}

void keys_locked() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x44);
    browser::remember_inputs(true);
    {
        auto const imported = browser_keypair::from_secret(scalar);
        BOOST_TEST(imported.has_value());
        BOOST_TEST_EQ(browser::last_p256_locked(), 1);
        BOOST_TEST_EQ(browser::remembered_zeroed(browser::input::raw_key), 1);
        // The shared secret deriveBits gives, viewed by the envelope, is zeroed once agree has
        // copied it out (final review B, m8).
        auto const peer_pair = browser_keypair::generate();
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
        BOOST_TEST_EQ(browser::last_p256_locked(), 1);
    }
}

void errors(asio::io_context& context) {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x66);
    auto key_pair = browser_keypair::from_secret(scalar);
    auto const peer = key_pair
                          ? key_pair->public_key()
                          : boost::system::result<browser_public>(crypto::error::backend_failure);
    if (!BOOST_TEST(key_pair && peer)) {
        return;
    }
    browser_keypair const moved = std::move(*key_pair);
    int const calls_before = browser::calls();
    // NOLINTNEXTLINE(bugprone-use-after-move): the moved-from key pair is the case tested
    BOOST_TEST(key_pair->public_key().error() == crypto::error::invalid_state);
    for (auto const& signed_message : sign_four(context, *key_pair, text_bytes("moved"))) {
        BOOST_TEST(signed_message.error() == crypto::error::invalid_state);
    }
    for (auto const& shared : agree_four(context, *key_pair, *peer)) {
        BOOST_TEST(shared.error() == crypto::error::invalid_state);
    }
    for (auto const& empty_scalar : from_secret_four(context, std::span<std::uint8_t const>{})) {
        BOOST_TEST(empty_scalar.error() == crypto::error::invalid_key_size);
    }
    std::array<std::uint8_t, 33> const long_scalar{};
    for (auto const& long_made : from_secret_four(context, long_scalar)) {
        BOOST_TEST(long_made.error() == crypto::error::invalid_key_size);
    }
    std::array<std::uint8_t, 32> const zero_scalar{};
    for (auto const& zero_made : from_secret_four(context, zero_scalar)) {
        BOOST_TEST(zero_made.error() == crypto::error::invalid_secret_key);
    }
    for (auto const& order_made : from_secret_four(context, data::order)) {
        BOOST_TEST(order_made.error() == crypto::error::invalid_secret_key);
    }
    BOOST_TEST_EQ(browser::calls(), calls_before);
    BOOST_TEST(moved.agree(*peer).has_value());
}

/**
 async_from_secret with a deferred token, the scalar's buffer refilled before the operation is
 launched: the key pair is the scalar's at the call, its public point and its private keys alike,
 so that it agrees as BearSSL's of that scalar does.
*/
void deferred_from_secret() {
    asio::io_context context;
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x61);
    auto const native = native_keypair::from_secret(scalar);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(0x62);
    auto const peer_pair = native_keypair::from_secret(peer_scalar);
    if (!BOOST_TEST(native && peer_pair)) {
        return;
    }
    auto const native_peer = peer_pair->public_key();
    auto const expected = bytes_of(native->agree(*native_peer));
    auto deferred =
        browser_keypair::async_from_secret(context.get_executor(), scalar, asio::deferred);
    scalar.fill(0x99);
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
    BOOST_TEST(made.value->public_key()->uncompressed() == native->public_key()->uncompressed());
    BOOST_TEST(bytes_of(made.value->agree(on_browser(*native_peer))) == expected);
    made.value.reset();
    check_tables_empty();
}

/**
 A key pair destroyed while its async_sign is in flight (the spec's scenario): the signature
 completes, low S and verifying on BearSSL, and the keys are released once it settles.
*/
void destroyed_in_flight() {
    asio::io_context context;
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x31);
    std::optional<browser_keypair> made;
    std::optional<native_public> native_key;
    {
        auto imported = browser_keypair::from_secret(scalar);
        if (!BOOST_TEST(imported.has_value())) {
            return;
        }
        native_key.emplace(on_bearssl(*imported->public_key()));
        made.emplace(std::move(*imported));
    }
    browser::completion<signature> signed_once;
    made->async_sign(context.get_executor(), ecdsa, text_bytes("in flight"),
                     [&signed_once](boost::system::error_code code, signature value) {
                         ++signed_once.calls;
                         signed_once.code = code;
                         signed_once.value.emplace(value);
                     });
    made.reset();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(signed_once.calls, 1);
    BOOST_TEST(!signed_once.code);
    BOOST_TEST(signed_once.value.has_value() && signed_once.value->is_low_s() &&
               bearssl_verifies(*native_key, *signed_once.value, text_bytes("in flight")));
    check_tables_empty();
}

/**
 A key pair destroyed while its async_agree is in flight, with a peer not yet imported: the private
 key is taken at the call, before the peer's import settles, so the agreement gives BearSSL's x,
 and the keys are released once it settles.
*/
void destroyed_in_flight_agree() {
    asio::io_context context;
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x35);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(0x36);
    auto const native = native_keypair::from_secret(scalar);
    auto const peer_pair = native_keypair::from_secret(peer_scalar);
    if (!BOOST_TEST(native && peer_pair)) {
        return;
    }
    auto const native_peer = peer_pair->public_key();
    auto const expected = bytes_of(native->agree(*native_peer));
    std::optional<browser_keypair> made;
    {
        auto imported = browser_keypair::from_secret(scalar);
        if (!BOOST_TEST(imported.has_value())) {
            return;
        }
        made.emplace(std::move(*imported));
    }
    auto const peer = on_browser(*native_peer);
    browser::completion<shared_secret> agreed;
    made->async_agree(context.get_executor(), peer,
                      [&agreed](boost::system::error_code code, shared_secret value) {
                          ++agreed.calls;
                          agreed.code = code;
                          agreed.value.emplace(std::move(value));
                      });
    made.reset();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(agreed.calls, 1);
    BOOST_TEST(!agreed.code);
    BOOST_TEST(expected.has_value() && agreed.value.has_value() &&
               std::ranges::equal(agreed.value->bytes(), *expected));
    check_tables_empty();
}

/**
 A cancelled async_agree, for every cancellation type: operation_aborted once with a secret of
 zeros, the late settlement inert, the tables empty once it has settled.
*/
void cancelled_agree() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x41);
    std::array<std::uint8_t, 32> peer_scalar{};
    peer_scalar.fill(0x42);
    auto const peer_pair = native_keypair::from_secret(peer_scalar);
    if (!BOOST_TEST(peer_pair.has_value())) {
        return;
    }
    auto const peer = on_browser(*peer_pair->public_key());
    for (auto const type : {
             asio::cancellation_type::terminal,
             asio::cancellation_type::partial,
             asio::cancellation_type::total,
         }) {
        asio::io_context context;
        std::optional<browser_keypair> made;
        {
            auto imported = browser_keypair::from_secret(scalar);
            if (!BOOST_TEST(imported.has_value())) {
                return;
            }
            made.emplace(std::move(*imported));
        }
        asio::cancellation_signal signal;
        browser::completion<shared_secret> aborted;
        made->async_agree(
            context.get_executor(), peer,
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
    std::optional<browser_public> peer;
    std::optional<signature> signed_message;
    std::array<boost::system::error_code, 5> codes{};
    int calls_before = 0;
    int calls_after = 0;
    int called = 0;
};

plain_export_state& plain_export() {
    static plain_export_state state;
    return state;
}

}  // namespace

extern "C" {
/**
 A plain export, called from a JavaScript event while main waits in run: generate, from_secret of
 31 bytes, sign and agree by a moved-from key pair, and verify of a high S under low_s_only, each
 refused with cannot_suspend before its own check.
*/
EMSCRIPTEN_KEEPALIVE void p256_from_event() {
    auto& state = plain_export();
    ++state.called;
    state.calls_before = browser::calls();
    std::array<std::uint8_t, 31> const short_scalar{};
    state.codes[0] = code_of(browser_keypair::generate());
    state.codes[1] = code_of(browser_keypair::from_secret(short_scalar));
    state.codes[2] = code_of(state.moved_from->sign(ecdsa, text_bytes("event")));
    state.codes[3] = code_of(state.moved_from->agree(*state.peer));
    state.codes[4] =
        code_of(state.peer->verify(ecdsa, low_s_only, *state.signed_message, text_bytes("event")));
    state.calls_after = browser::calls();
}
}

namespace {

/**
 Each synchronous form in a plain export called from a JavaScript event: cannot_suspend, before
 the input's own refusal (a short scalar's invalid_key_size, a moved-from key pair's
 invalid_state, the policy's invalid_signature of RFC 6979's high S), and no WebCrypto call.
*/
void refused_in_a_plain_export() {
    auto& state = plain_export();
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x51);
    auto made = browser_keypair::from_secret(scalar);
    if (!BOOST_TEST(made.has_value())) {
        return;
    }
    auto const peer = made->public_key();
    auto const high_s = signature::from_bytes(data::rfc6979_sample);
    if (!BOOST_TEST(peer && high_s)) {
        return;
    }
    state.keyed.emplace(std::move(*made));
    // NOLINTNEXTLINE(bugprone-use-after-move): a moved-from key pair, the export's to use
    state.moved_from.emplace(std::move(*made));
    state.peer.emplace(*peer);
    state.signed_message.emplace(*high_s);
    asio::io_context context;
    // clang-format off
    EM_ASM({ setTimeout(function() { Module['_p256_from_event'](); }, 0); });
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
    rfc6979(context);
    check_tables_empty();
    random_messages();
    check_tables_empty();
    wycheproof_ecdsa(context);
    check_tables_empty();
    wycheproof_ecdh(context);
    check_tables_empty();
    generated_beside_bearssl(context);
    check_tables_empty();
    formats();
    check_tables_empty();
    public_key_imported_when_used();
    check_tables_empty();
    not_supported(context);
    check_tables_empty();
    keys_locked();
    check_tables_empty();
    errors(context);
    check_tables_empty();
    deferred_from_secret();
    destroyed_in_flight();
    destroyed_in_flight_agree();
    cancelled_agree();
    refused_in_a_plain_export();
    return webcpp::test::exit_status(boost::report_errors());
}
