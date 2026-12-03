// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The verification policies (design D9, owner decision 17), each scheme under the policies it
// accepts, at run time:
// - p256_rfc6979: RFC 6979 section A.2.5's key and its "sample" signature, whose S is high, on
//   BearSSL: accepted under any_s; refused under low_s_only with invalid_signature, before any
//   backend call (the P-curve engine's seam counts none for the refusal); its low-S form,
//   r || n - s, accepted under both; the member and the free verify alike.
// - p256_wycheproof: every case of Wycheproof's ecdsa_secp256r1_sha256_p1363_test.json: under any_s
//   the file's verdict; under low_s_only invalid_signature for every valid case whose s is above
//   (n - 1) / 2, computed here from p256_data.hpp's n, and the file's verdict for the others.
// - secp256k1_wycheproof: every case of ecdsa_secp256k1_sha256_bitcoin_test.json (DER, Bitcoin's
//   low-S rule) gives its verdict under low_s_only; the valid high-S cases of
//   ecdsa_secp256k1_sha256_p1363_test.json give invalid_signature, its low-S ones verify.
// - recover_low_s: a signature of sign(ecdsa_sha256_recoverable, m) recovers the signer's key
//   under low_s_only; the same with s replaced by n - s and bit 0 of the recovery id flipped, the
//   same key's signature in its high-S form, is invalid_signature; Ethereum's Keccak scheme alike.
// - ed25519_canonical: under canonical, one valid speccheck case (3) and one with a non-canonical
//   R (8) give meta/ed25519_cases.json's verdicts (the twelve are ed25519_speccheck_test's), and
//   Ed25519ph's signature verifies.
// - schnorr_canonical: BIP340's test-vectors.csv row 0 accepted under canonical, against the
//   x-only key (curves::secp256k1::xonly_public_key, its member and crypto::verify) and the
//   public key.
// - asynchronous: async_verify on Ed25519 under canonical, member and free, and on P-256, member
//   and free each under any_s and under low_s_only, with the answers of the synchronous calls.
// The policies the schemes do not accept are refused at compile time: the message tests
// verify_secp256k1_any_s, verify_p256_canonical, verify_eddsa_low_s_only, verify_schnorr_any_s,
// verify_xonly_any_s, recover_any_s, verify_without_policy and async_verify_without_policy.

#include <cstddef>

namespace {

// The engine's calls: the seam of detail/p_curves.hpp, defined before any crypto header.
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the seam's counter
std::size_t engine_calls = 0;

}  // namespace

/** Counts a call of the P-curve engine. */
#define WEBCPP_CRYPTO_DETAIL_P_CURVE_ENGINE_ENTERED() (++engine_calls)

#include <webcpp/crypto/async.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include <webcpp/asio/io_context.hpp>

#include "support/hex.hpp"
#include "support/p256_data.hpp"
#include "support/secp256k1_data.hpp"
#include "support/test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <secp256k1.h>
#include <secp256k1_recovery.h>

namespace {

namespace asio = webcpp::asio;
namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace ed25519 = webcpp::crypto::curves::ed25519;
namespace p256 = webcpp::crypto::curves::p256;
namespace secp = webcpp::crypto::curves::secp256k1;
namespace json = boost::json;
namespace test = webcpp::test;
namespace policies = webcpp::crypto::verification_policies;
namespace schemes = webcpp::crypto::signing_schemes;

using bytes = std::vector<std::uint8_t>;
using scalar = std::array<std::uint8_t, 32>;

// Compile-time: what each scheme accepts on each key, and can_verify with it.
static_assert(crypto::can_verify<schemes::ecdsa_sha256_t, policies::any_s_t, p256::ecdsa_signature,
                                 bytes, p256::public_key>);
static_assert(crypto::can_verify<schemes::ecdsa_sha256_t, policies::low_s_only_t,
                                 p256::ecdsa_signature, bytes, p256::public_key>);
static_assert(!crypto::can_verify<schemes::ecdsa_sha256_t, policies::canonical_t,
                                  p256::ecdsa_signature, bytes, p256::public_key>);
static_assert(crypto::can_verify<schemes::ecdsa_sha256_t, policies::low_s_only_t,
                                 secp::ecdsa_signature, bytes, secp::public_key>);
static_assert(!crypto::can_verify<schemes::ecdsa_sha256_t, policies::any_s_t, secp::ecdsa_signature,
                                  bytes, secp::public_key>);
static_assert(crypto::can_verify<schemes::schnorr_t, policies::canonical_t, secp::schnorr_signature,
                                 bytes, secp::public_key>);
static_assert(crypto::can_verify<schemes::schnorr_t, policies::canonical_t, secp::schnorr_signature,
                                 bytes, secp::xonly_public_key>);
static_assert(!crypto::can_verify<schemes::schnorr_t, policies::any_s_t, secp::schnorr_signature,
                                  bytes, secp::xonly_public_key>);
static_assert(!crypto::can_verify<schemes::schnorr_t, policies::low_s_only_t,
                                  secp::schnorr_signature, bytes, secp::public_key>);
static_assert(crypto::can_verify<schemes::eddsa_t, policies::canonical_t, ed25519::signature, bytes,
                                 ed25519::public_key>);
static_assert(!crypto::can_verify<schemes::eddsa_t, policies::any_s_t, ed25519::signature, bytes,
                                  ed25519::public_key>);
static_assert(crypto::detail::policy_accepted_v<policies::low_s_only_t,
                                                schemes::ecdsa_sha256_recoverable_t, void>);
static_assert(crypto::detail::policy_accepted_v<policies::low_s_only_t,
                                                schemes::ecdsa_keccak256_recoverable_t, void>);
static_assert(!crypto::detail::policy_accepted_v<policies::any_s_t,
                                                 schemes::ecdsa_keccak256_recoverable_t, void>);

std::string str(json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

json::value load_json(std::string const& path) {
    boost::system::error_code parse_error;
    auto value = json::parse(test::read_file(path), parse_error);
    BOOST_TEST(!parse_error);
    return value;
}

json::value wycheproof(std::string const& name) {
    return load_json(WEBCPP_TEST_WYCHEPROOF "/testvectors_v1/" + name + ".json");
}

// Reports a case that went wrong, by its file and its number.
void report(std::string const& name, json::value const& tested, std::string_view what) {
    std::string const message = name + " tcId " +
                                std::to_string(tested.at("tcId").to_number<std::int64_t>()) + ": " +
                                std::string(what);
    BOOST_ERROR(message.c_str());
}

// (n - 1) / 2 of an odd n, big-endian: n shifted right by one bit.
scalar half_of(scalar const& order) {
    scalar half{};
    unsigned carried = 0;
    for (std::size_t index = 0; index < order.size(); ++index) {
        unsigned const byte = order[index];
        half[index] = static_cast<std::uint8_t>((carried << 7U) | (byte >> 1U));
        carried = byte & 1U;
    }
    return half;
}

// Whether the s of a 64-byte r || s is above `half`, compared as big-endian numbers.
bool high_s(std::span<std::uint8_t const> signature_bytes, scalar const& half) {
    auto const s_bytes = signature_bytes.subspan(32, 32);
    return std::ranges::lexicographical_compare(half, s_bytes);
}

// r || n - s of a 64-byte P-256 signature.
p256::ecdsa_signature p256_negated(std::span<std::uint8_t const, 64> signature_bytes) {
    std::array<std::uint8_t, 64> out{};
    std::ranges::copy(signature_bytes, out.begin());
    unsigned borrow = 0;
    for (std::size_t index = 32; index-- > 0;) {
        unsigned const difference =
            unsigned{test::p256::order[index]} - unsigned{signature_bytes[32 + index]} - borrow;
        out[32 + index] = static_cast<std::uint8_t>(difference & 0xffU);
        borrow = (difference >> 8U) & 1U;
    }
    return p256::ecdsa_signature::from_bytes(out).value();
}

std::vector<std::uint8_t> text_bytes(std::string_view text) {
    return {text.begin(), text.end()};
}

void p256_rfc6979() {
    auto const key = p256::public_key::from_bytes(test::p256::rfc6979_public);
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    auto const sample = text_bytes("sample");
    auto const high = p256::ecdsa_signature::from_bytes(test::p256::rfc6979_sample).value();
    BOOST_TEST(high_s(high.bytes(), test::p256::half_order));
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::any_s, high, sample, *key));
    BOOST_TEST(key->verify(schemes::ecdsa_sha256, policies::any_s, high, sample));
    // Refused before the backend: the engine is not entered.
    engine_calls = 0;
    BOOST_TEST(
        crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, high, sample, *key).error() ==
        crypto::error::invalid_signature);
    BOOST_TEST(key->verify(schemes::ecdsa_sha256, policies::low_s_only, high, sample).error() ==
               crypto::error::invalid_signature);
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, high,
                              schemes::prehashed{crypto::detail::sha256_of(sample)}, *key)
                   .error() == crypto::error::invalid_signature);
    BOOST_TEST_EQ(engine_calls, 0U);
    // Its low-S form, r || n - s: accepted under both, through the engine.
    auto const low = p256_negated(high.bytes());
    BOOST_TEST(low.bytes() == test::p256::rfc6979_sample_low_s);
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::any_s, low, sample, *key));
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, low, sample, *key));
    BOOST_TEST(key->verify(schemes::ecdsa_sha256, policies::low_s_only, low, sample));
    BOOST_TEST(engine_calls > 0U);
    // The largest low S, (n - 1) / 2, passes the policy; the next one up does not.
    std::array<std::uint8_t, 64> boundary{};
    std::ranges::copy(high.bytes() | std::views::take(32), boundary.begin());
    std::ranges::copy(test::p256::half_order, boundary.begin() + 32);
    engine_calls = 0;
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::low_s_only,
                              p256::ecdsa_signature::from_bytes(boundary).value(), sample, *key)
                   .error() == crypto::error::invalid_signature);
    BOOST_TEST_EQ(engine_calls, 1U);
    boundary.back() = static_cast<std::uint8_t>(boundary.back() + 1U);
    engine_calls = 0;
    BOOST_TEST(crypto::verify(schemes::ecdsa_sha256, policies::low_s_only,
                              p256::ecdsa_signature::from_bytes(boundary).value(), sample, *key)
                   .error() == crypto::error::invalid_signature);
    BOOST_TEST_EQ(engine_calls, 0U);
}

// The verdicts of one case of the P-256 P1363 file under both policies, reported where they
// differ from the expected ones: the file's under any_s; under low_s_only, invalid_signature for a
// valid case whose s is above `half`, the file's for the others. Whether it is a valid high S.
bool p256_case(std::string const& name, json::value const& tested, p256::public_key const& key,
               scalar const& half) {
    auto const message = test::from_hex(str(tested.at("msg")));
    auto const encoded = test::from_hex(str(tested.at("sig")));
    auto const verdict = str(tested.at("result"));
    if (verdict != "valid" && verdict != "invalid") {
        report(name, tested, verdict + ", not expected");
        return false;
    }
    bool const valid = verdict == "valid";
    auto const signature = p256::ecdsa_signature::from_bytes(encoded);
    if (!signature) {
        if (valid) {
            report(name, tested, "a valid signature of another size");
        }
        return false;
    }
    bool const any_s =
        crypto::verify(schemes::ecdsa_sha256, policies::any_s, *signature, message, key)
            .has_value();
    bool const low_s_only =
        crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, *signature, message, key)
            .has_value();
    bool const high = high_s(encoded, half);
    if (any_s != valid) {
        report(name, tested, "any_s does not give the file's verdict");
    }
    if (low_s_only != (valid && !high)) {
        report(name, tested, "low_s_only does not give the expected verdict");
    }
    return valid && high;
}

void p256_wycheproof() {
    std::string const name = "ecdsa_secp256r1_sha256_p1363_test";
    auto const document = wycheproof(name);
    auto const half = half_of(test::p256::order);
    BOOST_TEST(half == test::p256::half_order);
    int cases = 0;
    int high_valid = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const key = p256::public_key::from_bytes(
            test::from_hex(str(group.at("publicKey").at("uncompressed"))));
        if (!BOOST_TEST(key.has_value())) {
            continue;
        }
        for (auto const& tested : group.at("tests").as_array()) {
            ++cases;
            high_valid += p256_case(name, tested, *key, half) ? 1 : 0;
        }
    }
    std::cout << name << ": cases=" << cases << " valid_high_s=" << high_valid << '\n';
    BOOST_TEST(high_valid > 0);
}

void secp256k1_bitcoin() {
    std::string const name = "ecdsa_secp256k1_sha256_bitcoin_test";
    auto const document = wycheproof(name);
    int cases = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const key = secp::public_key::from_bytes(
            test::from_hex(str(group.at("publicKey").at("uncompressed"))));
        if (!BOOST_TEST(key.has_value())) {
            continue;
        }
        for (auto const& tested : group.at("tests").as_array()) {
            ++cases;
            auto const message = test::from_hex(str(tested.at("msg")));
            auto const decoded = codecs::decode<secp::ecdsa_signature>(
                crypto::formats::der, test::from_hex(str(tested.at("sig"))));
            bool const verified =
                decoded.has_value() &&
                crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, *decoded, message, *key)
                    .has_value();
            auto const verdict = str(tested.at("result"));
            if (verdict == "valid" ? !verified : verdict != "invalid" || verified) {
                report(name, tested, "low_s_only does not give the file's verdict " + verdict);
            }
        }
    }
    std::cout << name << ": cases=" << cases << '\n';
    BOOST_TEST(cases > 0);
}

// One valid case of the secp256k1 P1363 file under low_s_only: refused with invalid_signature
// when its s is above `half`, verified otherwise, reported where not. Whether its S is high.
bool secp256k1_p1363_case(std::string const& name, json::value const& tested,
                          secp::public_key const& key, scalar const& half) {
    auto const message = test::from_hex(str(tested.at("msg")));
    auto const encoded = test::from_hex(str(tested.at("sig")));
    auto const signature = secp::ecdsa_signature::from_bytes(encoded);
    if (!BOOST_TEST(signature.has_value())) {
        return false;
    }
    auto const verified =
        crypto::verify(schemes::ecdsa_sha256, policies::low_s_only, *signature, message, key);
    bool const high = high_s(encoded, half);
    if (high && (verified || verified.error() != crypto::error::invalid_signature)) {
        report(name, tested, "a high S not refused under low_s_only");
    }
    if (!high && !verified) {
        report(name, tested, "a valid low S refused");
    }
    return high;
}

void secp256k1_p1363() {
    std::string const name = "ecdsa_secp256k1_sha256_p1363_test";
    auto const document = wycheproof(name);
    auto const half =
        half_of(test::hex<32>("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
    int high_refused = 0;
    int low_verified = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        auto const key = secp::public_key::from_bytes(
            test::from_hex(str(group.at("publicKey").at("uncompressed"))));
        if (!BOOST_TEST(key.has_value())) {
            continue;
        }
        for (auto const& tested : group.at("tests").as_array()) {
            if (str(tested.at("result")) != "valid") {
                continue;
            }
            if (secp256k1_p1363_case(name, tested, *key, half)) {
                ++high_refused;
            } else {
                ++low_verified;
            }
        }
    }
    std::cout << name << ": valid_high_s=" << high_refused << " valid_low_s=" << low_verified
              << '\n';
    BOOST_TEST(high_refused > 0);
    BOOST_TEST(low_verified > 0);
}

// The high-S form of a recoverable signature: s replaced by n - s, bit 0 of the id flipped, which
// recovers the same key without the low-S rule.
secp::recoverable_signature high_form(secp::recoverable_signature const& signature) {
    auto const& signature_bytes = signature.bytes();
    auto const negated =
        test::negate_s(std::span<std::uint8_t const, 64>(signature_bytes.data(), 64));
    std::array<std::uint8_t, 65> out{};
    std::ranges::copy(negated, out.begin());
    unsigned const recovery_id = signature_bytes[64];
    out[64] = static_cast<std::uint8_t>(recovery_id ^ 1U);
    return secp::recoverable_signature::from_bytes(out).value();
}

template <class Scheme>
void recover_low_s(Scheme scheme) {
    scalar seed{};
    seed.fill(0x2a);
    auto const key = secp::keypair::from_secret(seed);
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    auto const public_key = key->public_key();
    auto const message = text_bytes("the policy of recovery");
    auto const signature = key->sign(scheme, message);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(signature.has_value())) {
        return;
    }
    auto const recovered = secp::recover(scheme, policies::low_s_only, *signature, message);
    BOOST_TEST(recovered.has_value() && *recovered == *public_key);
    auto const high = high_form(*signature);
    BOOST_TEST(secp::recover(scheme, policies::low_s_only, high, message).error() ==
               crypto::error::invalid_signature);
    // libsecp256k1's own recovery, which has no low-S rule, gives the signer's key from it: the
    // refusal is the policy's.
    secp256k1_ecdsa_recoverable_signature parsed{};
    secp256k1_pubkey point{};
    std::array<std::uint8_t, 32> digest{};
    if constexpr (std::is_same_v<Scheme, schemes::ecdsa_sha256_recoverable_t>) {
        digest = crypto::detail::secp256k1_digest(message);
    } else {
        digest = crypto::detail::secp256k1_keccak_digest(message);
    }
    BOOST_TEST(secp256k1_ecdsa_recoverable_signature_parse_compact(
                   secp256k1_context_static, &parsed, high.bytes().data(), high.bytes()[64]) == 1);
    BOOST_TEST(secp256k1_ecdsa_recover(secp256k1_context_static, &point, &parsed, digest.data()) ==
               1);
    std::array<std::uint8_t, 33> compressed{};
    std::size_t length = compressed.size();
    BOOST_TEST(secp256k1_ec_pubkey_serialize(secp256k1_context_static, compressed.data(), &length,
                                             &point, crypto::detail::secp256k1_compressed) == 1);
    BOOST_TEST(compressed == public_key->compressed());
}

// One speccheck case, by its index in cases.json.
struct speccheck_case {
    bytes message;
    bytes public_key;
    bytes signature;
};

speccheck_case speccheck(json::value const& cases, std::size_t index) {
    auto const& entries = cases.as_array();
    auto const& entry = entries.at(index).as_object();
    return {
        .message = test::from_hex(str(entry.at("message"))),
        .public_key = test::from_hex(str(entry.at("pub_key"))),
        .signature = test::from_hex(str(entry.at("signature"))),
    };
}

void ed25519_canonical() {
    auto const cases = load_json(WEBCPP_TEST_ED25519_SPECCHECK "/cases.json");
    auto const committed = load_json(WEBCPP_TEST_CRYPTO_META "/ed25519_cases.json");
    auto const& backends = committed.at("backends");
    auto const& sodium = backends.at("sodium");
    auto const& canonical_row = sodium.at("canonical").as_array();
    for (std::size_t const index : {std::size_t{3}, std::size_t{8}}) {
        auto const tested = speccheck(cases, index);
        auto const key = ed25519::public_key::from_bytes(tested.public_key);
        auto const signature = ed25519::signature::from_bytes(tested.signature);
        if (!BOOST_TEST(key.has_value()) || !BOOST_TEST(signature.has_value())) {
            continue;
        }
        auto const verified = crypto::verify<crypto::backends::sodium>(
            schemes::eddsa, policies::canonical, *signature, tested.message, *key);
        BOOST_TEST_EQ(verified ? "accept" : "reject", str(canonical_row.at(index)));
        BOOST_TEST(key->verify(schemes::eddsa, policies::canonical, *signature, tested.message)
                       .has_value() == verified.has_value());
    }
    // Ed25519ph under the same policy.
    std::array<std::uint8_t, 32> seed{};
    seed.fill(7);
    auto const key = ed25519::keypair::from_secret(seed);
    if (!BOOST_TEST(key.has_value())) {
        return;
    }
    std::array<std::uint8_t, 64> digest{};
    digest.fill(0x5a);
    auto const signature = key->sign(schemes::eddsa_prehashed, schemes::prehashed{digest});
    auto const public_key = key->public_key();
    if (BOOST_TEST(signature.has_value()) && BOOST_TEST(public_key.has_value())) {
        BOOST_TEST(crypto::verify(schemes::eddsa_prehashed, policies::canonical, *signature,
                                  schemes::prehashed{digest}, *public_key));
    }
}

std::vector<std::string> csv_fields(std::string const& line) {
    std::vector<std::string> fields;
    std::string field;
    std::istringstream in(line);
    while (std::getline(in, field, ',')) {
        fields.push_back(field);
    }
    return fields;
}

void schnorr_canonical() {
    std::istringstream rows(test::read_file(WEBCPP_TEST_BIPS "/bip-0340/test-vectors.csv"));
    std::string line;
    std::getline(rows, line);  // the header
    std::getline(rows, line);
    auto const fields = csv_fields(line);
    if (!BOOST_TEST(fields.size() >= 7U) || !BOOST_TEST_EQ(fields[0], "0")) {
        return;
    }
    BOOST_TEST_EQ(fields[6], "TRUE");
    auto const xonly = secp::xonly_public_key::from_bytes(test::from_hex(fields[2]));
    auto const message = test::from_hex(fields[4]);
    auto const signature = secp::schnorr_signature::from_bytes(test::from_hex(fields[5]));
    auto const secret_key = secp::keypair::from_secret(test::from_hex(fields[1]));
    if (!BOOST_TEST(xonly.has_value()) || !BOOST_TEST(signature.has_value()) ||
        !BOOST_TEST(secret_key.has_value())) {
        return;
    }
    BOOST_TEST(crypto::verify(schemes::schnorr, policies::canonical, *signature, message, *xonly));
    BOOST_TEST(xonly->verify(schemes::schnorr, policies::canonical, *signature, message));
    auto const public_key = secret_key->public_key();
    if (BOOST_TEST(public_key.has_value())) {
        BOOST_TEST(crypto::verify(schemes::schnorr, policies::canonical, *signature, message,
                                  *public_key));
        BOOST_TEST(public_key->verify(schemes::schnorr, policies::canonical, *signature, message));
    }
}

// Runs an asynchronous verify with a callback and gives its error code.
template <class Start>
boost::system::error_code completed(asio::io_context& context, Start start) {
    boost::system::error_code code = crypto::error::backend_failure;
    int calls = 0;
    start(context.get_executor(), [&code, &calls](boost::system::error_code given) {
        code = given;
        ++calls;
    });
    context.restart();
    context.run();  // lint-run: the test's event loop
    BOOST_TEST_EQ(calls, 1);
    return code;
}

void asynchronous() {
    asio::io_context context;
    // Ed25519 under canonical, member and free.
    std::array<std::uint8_t, 32> seed{};
    seed.fill(3);
    auto const ed25519_key = ed25519::keypair::from_secret(seed);
    auto const message = text_bytes("asynchronous");
    if (!BOOST_TEST(ed25519_key.has_value())) {
        return;
    }
    auto const ed25519_public = ed25519_key->public_key();
    auto const ed25519_signature = ed25519_key->sign(schemes::eddsa, message);
    if (!BOOST_TEST(ed25519_public.has_value()) || !BOOST_TEST(ed25519_signature.has_value())) {
        return;
    }
    BOOST_TEST(!completed(context, [&](auto const& executor, auto&& token) {
        return crypto::async_verify(executor, schemes::eddsa, policies::canonical,
                                    *ed25519_signature, message, *ed25519_public,
                                    std::forward<decltype(token)>(token));
    }));
    BOOST_TEST(!completed(context, [&](auto const& executor, auto&& token) {
        return ed25519_public->async_verify(executor, schemes::eddsa, policies::canonical,
                                            *ed25519_signature, message,
                                            std::forward<decltype(token)>(token));
    }));
    // P-256: the RFC's high-S signature, accepted under any_s and refused under low_s_only, as
    // the synchronous verify answers.
    auto const p256_key = p256::public_key::from_bytes(test::p256::rfc6979_public);
    if (!BOOST_TEST(p256_key.has_value())) {
        return;
    }
    auto const sample = text_bytes("sample");
    auto const high = p256::ecdsa_signature::from_bytes(test::p256::rfc6979_sample).value();
    // The free form and the member, each under both policies.
    auto const free_form = [&](auto policy) {
        return completed(context, [&](auto const& executor, auto&& token) {
            return crypto::async_verify(executor, schemes::ecdsa_sha256, policy, high, sample,
                                        *p256_key, std::forward<decltype(token)>(token));
        });
    };
    auto const member_form = [&](auto policy) {
        return completed(context, [&](auto const& executor, auto&& token) {
            return p256_key->async_verify(executor, schemes::ecdsa_sha256, policy, high, sample,
                                          std::forward<decltype(token)>(token));
        });
    };
    BOOST_TEST(!free_form(policies::any_s));
    BOOST_TEST(!member_form(policies::any_s));
    BOOST_TEST(free_form(policies::low_s_only) == crypto::error::invalid_signature);
    BOOST_TEST(member_form(policies::low_s_only) == crypto::error::invalid_signature);
}

}  // namespace

int main() {
    p256_rfc6979();
    p256_wycheproof();
    secp256k1_bitcoin();
    secp256k1_p1363();
    recover_low_s(crypto::signing_schemes::ecdsa_sha256_recoverable);
    recover_low_s(crypto::signing_schemes::ecdsa_keccak256_recoverable);
    ed25519_canonical();
    schnorr_canonical();
    asynchronous();
    return test::exit_status(boost::report_errors());
}
