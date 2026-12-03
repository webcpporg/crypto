// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// secp256k1's formats on libsecp256k1 (design D4, D5, D6, D11, D12, D30, R1): a public key's raw
// point, uncompressed by default, compressed, and its x-only key to encode only; RFC 5480's SPKI
// around the uncompressed point by default (88 bytes, secp256k1's default changed, R1) and the
// compressed one (56); PKCS#8 with RFC 5915's ECPrivateKey; PEM around both through codecs' armor;
// the typed x-only key's raw; a key pair's raw secret; the ECDSA signature's raw r || s and its
// strict DER (BIP66); the recoverable and the Schnorr signatures' raw. The header's constants equal
// the DER a small builder writes here from the ASN.1; the generator's key (secret 1) through every
// form; both bounds of every pair; every form of every pair (support/format_checks.hpp), no heap (a
// key pair's signing context from a resource lent as the default), strictness, the secret results;
// a stored compressed SPKI decoding by default (R1); 64 seeded key pairs round-trip; a Nostr key of
// BIP340's row 0 through raw(xonly) and back; every malformed input refused, an input past its
// pair's decode bound with codecs' input_too_long; each pair's largest valid input, exactly its
// decode bound, decoded on every path and one byte more input_too_long (one-verb's R9);
// Wycheproof's ECDH SPKIs (WEBCPP_TEST_WYCHEPROOF) and the keys of ecdsa_secp256k1_sha256_test.json
// through raw, spki and pem(spki); PEM with CRLF lines and without its final line feed decoded,
// with text before BEGIN refused; an RSA key's PEM and its DER codecs' input_too_long, an empty
// armor refused; DER of r or s 0 or not below n refused and a short span refused untouched; a
// moved-from key pair refused by every private format with nothing written; the key pair's decode
// with a memory resource into an arena, none from the default resource, the same key and the same
// refusals as the decode without one, at its bounds as codecs::decode (one-verb's Review Focus 5);
// a pem(pkcs8) decode whose resource throws, every secret buffer wiped on the unwinding (the wipe
// record). The outside oracle: OpenSSL's keys, encodings and PEM text (WEBCPP_TEST_OPENSSL_ORACLE:
// natively and on WASI); node's crypto module is secp256k1_node_oracle_test.cpp's.

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/default_resource.hpp"
#include "support/ec_formats.hpp"
#include "support/format_checks.hpp"
#include "support/hex.hpp"
#include "support/test_data.hpp"
#include "support/wycheproof_file.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <secp256k1.h>

#ifdef WEBCPP_TEST_OPENSSL_ORACLE
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iostream>
#include <memory_resource>
#include <new>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace secp = webcpp::crypto::curves::secp256k1;
namespace test = webcpp::test;

using crypto::error;
using crypto::test::bytes;
using crypto::test::bytes_of;
using crypto::test::cat;
using crypto::test::compressed_by_hand;
using crypto::test::der_of;
using crypto::test::encoded_bytes;
using crypto::test::p256_oid;
using crypto::test::pkcs8_of;
using crypto::test::replaced;
using crypto::test::rsa_pem;
using crypto::test::secp256k1_oid;
using crypto::test::spki_of;
using secp::ecdsa_signature;
using secp::keypair;
using secp::public_key;
using secp::recoverable_signature;
using secp::schnorr_signature;
using secp::xonly_public_key;

// The generator G, the public key of the secret 1, uncompressed: x then y, y even.
constexpr std::string_view generator_hex =
    "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

// The group order n.
constexpr std::string_view order_hex =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

// The secret 1, whose public key is the generator.
bytes secret_one() {
    bytes out(32);
    out[31] = 1;
    return out;
}

keypair generator_pair() {
    auto made = crypto::decode<keypair>(formats::raw, secret_one());
    if (!BOOST_TEST(made.has_value())) {
        std::exit(boost::report_errors());
    }
    return std::move(*made);
}

public_key generator_key() {
    auto made = crypto::decode<public_key>(formats::raw, test::from_hex(generator_hex));
    if (!BOOST_TEST(made.has_value())) {
        std::exit(boost::report_errors());
    }
    return *made;
}

// What a key pair holds, as bytes: its secret and its uncompressed point.
bytes secret_of(keypair const& pair) {
    auto const secret = pair.secret();
    if (!BOOST_TEST(secret.has_value())) {
        return bytes(32);
    }
    return bytes_of(secret->bytes());
}

public_key public_of(keypair const& pair) {
    auto const key = pair.public_key();
    if (!BOOST_TEST(key.has_value())) {
        std::exit(boost::report_errors());
    }
    return *key;
}

bytes point_of(keypair const& pair) {
    return bytes_of(public_of(pair).uncompressed());
}

// A key pair from the generator: a secret from_secret refuses is drawn again.
std::pair<keypair, bytes> draw(std::mt19937_64& generator) {
    for (;;) {
        bytes secret(32);
        for (auto& octet : secret) {
            octet = static_cast<std::uint8_t>(generator());
        }
        auto made = crypto::decode<keypair>(formats::raw, secret);
        if (made) {
            return {std::move(*made), secret};
        }
    }
}

// A message's signatures of the generator's key pair, one of each type.
struct signatures {
    ecdsa_signature ecdsa;
    recoverable_signature recoverable;
    schnorr_signature schnorr;
};

signatures signed_by(keypair const& pair) {
    std::array<std::uint8_t, 3> const message{'a', 'b', 'c'};
    auto const ecdsa = pair.sign(crypto::signing_schemes::ecdsa_sha256, message);
    auto const recoverable = pair.sign(crypto::signing_schemes::ecdsa_sha256_recoverable, message);
    auto const schnorr = pair.sign(crypto::signing_schemes::schnorr, message);
    if (!BOOST_TEST(ecdsa.has_value()) || !BOOST_TEST(recoverable.has_value()) ||
        !BOOST_TEST(schnorr.has_value())) {
        std::exit(boost::report_errors());
    }
    return {.ecdsa = *ecdsa, .recoverable = *recoverable, .schnorr = *schnorr};
}

// A fault of one_block_resource: the test's failure, the program ended with its report.
struct resource_fault {
    [[noreturn]] static void fail(char const* what) {
        BOOST_ERROR(what);
        std::exit(boost::report_errors());
    }
};

// A resource of one block in a buffer of its own, which counts what it is asked: lent as the
// default (test::lent_default_resource), a key pair decoded without a resource takes its signing
// context from it, as from_secret without a resource does, and the heap sees nothing.
using one_block_resource = test::block_resource<1, resource_fault>;

// A program's arena: a monotonic resource over a buffer on the stack whose upstream refuses
// everything, counted, as doc/memory.adoc's arena_signer has it.
class counting_arena final : public std::pmr::memory_resource {
public:
    std::size_t allocated = 0;
    std::size_t deallocated = 0;

private:
    void* do_allocate(std::size_t size, std::size_t alignment) override {
        ++allocated;
        return arena_.allocate(size, alignment);
    }

    void do_deallocate(void* block, std::size_t size, std::size_t alignment) override {
        ++deallocated;
        arena_.deallocate(block, size, alignment);
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }

    alignas(std::max_align_t) std::array<std::byte, 8192> storage_{};
    std::pmr::monotonic_buffer_resource arena_{storage_.data(), storage_.size(),
                                               std::pmr::null_memory_resource()};
};

// The constants are the DER the builder writes, and the generator's key gives the generator in
// every form: its compressed() is the prefix of y's parity, then x, its xonly() x alone.
void constants() {
    auto const pair = generator_pair();
    auto const key = generator_key();
    auto const point = test::from_hex(generator_hex);
    BOOST_TEST(point_of(pair) == point);
    BOOST_TEST(public_of(pair) == key);
    auto const compressed = compressed_by_hand(point);
    BOOST_TEST_EQ(compressed[0], 0x02);  // y of G is even
    auto const spki = spki_of(secp256k1_oid(), point);
    auto const compressed_spki = spki_of(secp256k1_oid(), compressed);
    BOOST_TEST_EQ(spki.size(), 88U);
    BOOST_TEST_EQ(compressed_spki.size(), 56U);
    BOOST_TEST(std::ranges::equal(std::span(spki).first(23),
                                  crypto::detail::secp256k1_spki_uncompressed_prefix));
    BOOST_TEST(std::ranges::equal(std::span(compressed_spki).first(23),
                                  crypto::detail::secp256k1_spki_compressed_prefix));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, key)), test::to_hex(point));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::uncompressed), key)),
                  test::to_hex(point));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::compressed), key)),
                  test::to_hex(compressed));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::xonly), key)),
                  test::to_hex(bytes(point.begin() + 1, point.begin() + 33)));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::spki, key)), test::to_hex(spki));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::spki(formats::uncompressed), key)),
                  test::to_hex(spki));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::spki(formats::compressed), key)),
                  test::to_hex(compressed_spki));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, pair)), test::to_hex(secret_one()));
    BOOST_TEST_EQ(
        test::to_hex(encoded_bytes(formats::pkcs8, pair)),
        test::to_hex(
            pkcs8_of(0, secp256k1_oid(),
                     {.version = 1, .secret = secret_one(), .parameters = false, .point = point})));
    auto const xonly_key = key.xonly();
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, xonly_key)),
                  test::to_hex(bytes(point.begin() + 1, point.begin() + 33)));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::xonly), xonly_key)),
                  test::to_hex(bytes(point.begin() + 1, point.begin() + 33)));
    auto const signed_values = signed_by(pair);
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::der, signed_values.ecdsa)),
                  test::to_hex(der_of(signed_values.ecdsa.bytes())));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, signed_values.ecdsa)),
                  test::to_hex(signed_values.ecdsa.bytes()));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, signed_values.recoverable)),
                  test::to_hex(signed_values.recoverable.bytes()));
    BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, signed_values.schnorr)),
                  test::to_hex(signed_values.schnorr.bytes()));
}

/** Whether the value codec of `Format` and `Value` states its decode bound. */
template <class Format, class Value>
concept states_decode_bound =
    requires { codecs::value_codec<Format, Value>::max_decode_input_size; };

// Both bounds of every pair, through formats::max_encoded_size and formats::max_decode_input_size
// (owner decision 23), equal; raw(xonly) of a public key encodes only and states the first alone;
// the results' types; the PEM results' capacity, codecs' bound of the armor over every label, and
// their exact sizes, RFC 7468's (design D4).
void bounds() {
    using formats::compressed_t;
    using formats::der_t;
    using formats::max_decode_input_size;
    using formats::max_encoded_size;
    using formats::pem_t;
    using formats::pkcs8_t;
    using formats::raw_t;
    using formats::spki_t;
    using formats::uncompressed_t;
    using formats::xonly_t;
    static_assert(max_encoded_size<raw_t<>, public_key> == 65);
    static_assert(max_decode_input_size<raw_t<>, public_key> == 65);
    static_assert(max_encoded_size<raw_t<compressed_t>, public_key> == 33);
    static_assert(max_decode_input_size<raw_t<compressed_t>, public_key> == 33);
    static_assert(max_encoded_size<raw_t<uncompressed_t>, public_key> == 65);
    static_assert(max_decode_input_size<raw_t<uncompressed_t>, public_key> == 65);
    static_assert(max_encoded_size<raw_t<xonly_t>, public_key> == 32);
    static_assert(!states_decode_bound<raw_t<xonly_t>, public_key>);
    static_assert(max_encoded_size<spki_t<>, public_key> == 88);
    static_assert(max_decode_input_size<spki_t<>, public_key> == 88);
    static_assert(max_encoded_size<spki_t<compressed_t>, public_key> == 56);
    static_assert(max_decode_input_size<spki_t<compressed_t>, public_key> == 56);
    static_assert(max_encoded_size<spki_t<uncompressed_t>, public_key> == 88);
    static_assert(max_decode_input_size<spki_t<uncompressed_t>, public_key> == 88);
    static_assert(max_encoded_size<raw_t<>, xonly_public_key> == 32);
    static_assert(max_decode_input_size<raw_t<>, xonly_public_key> == 32);
    static_assert(max_encoded_size<raw_t<xonly_t>, xonly_public_key> == 32);
    static_assert(max_decode_input_size<raw_t<xonly_t>, xonly_public_key> == 32);
    static_assert(max_encoded_size<raw_t<>, keypair> == 32);
    static_assert(max_decode_input_size<raw_t<>, keypair> == 32);
    static_assert(max_encoded_size<pkcs8_t, keypair> == 135);
    static_assert(max_decode_input_size<pkcs8_t, keypair> == 135);
    static_assert(max_encoded_size<raw_t<>, ecdsa_signature> == 64);
    static_assert(max_decode_input_size<raw_t<>, ecdsa_signature> == 64);
    static_assert(max_encoded_size<der_t, ecdsa_signature> == 72);
    static_assert(max_decode_input_size<der_t, ecdsa_signature> == 72);
    static_assert(max_encoded_size<raw_t<>, recoverable_signature> == 65);
    static_assert(max_decode_input_size<raw_t<>, recoverable_signature> == 65);
    static_assert(max_encoded_size<raw_t<>, schnorr_signature> == 64);
    static_assert(max_decode_input_size<raw_t<>, schnorr_signature> == 64);
    static_assert(max_encoded_size<pem_t<spki_t<>>, public_key> == 282);
    static_assert(max_encoded_size<pem_t<spki_t<compressed_t>>, public_key> == 238);
    static_assert(max_encoded_size<pem_t<pkcs8_t>, keypair> == 343);

    using raw_result = decltype(crypto::encode(formats::raw, std::declval<public_key>()));
    static_assert(std::is_same_v<raw_result, codecs::result<codecs::bytes<65>>>);
    using xonly_result =
        decltype(crypto::encode(formats::raw(formats::xonly), std::declval<public_key>()));
    static_assert(std::is_same_v<xonly_result, codecs::result<codecs::bytes<32>>>);
    using spki_result = decltype(crypto::encode(formats::spki, std::declval<public_key>()));
    static_assert(std::is_same_v<spki_result, codecs::result<codecs::bytes<88>>>);
    using public_pem_result =
        decltype(crypto::encode(formats::pem(formats::spki), std::declval<public_key>()));
    static_assert(std::is_same_v<public_pem_result, codecs::result<codecs::text<282>>>);
    using secret_result = decltype(crypto::encode(formats::raw, std::declval<keypair>()));
    static_assert(std::is_same_v<secret_result, codecs::result<codecs::secret_bytes<32>>>);
    using pkcs8_result = decltype(crypto::encode(formats::pkcs8, std::declval<keypair>()));
    static_assert(std::is_same_v<pkcs8_result, codecs::result<codecs::secret_bytes<135>>>);
    using private_pem_result =
        decltype(crypto::encode(formats::pem(formats::pkcs8), std::declval<keypair>()));
    static_assert(std::is_same_v<private_pem_result, codecs::result<codecs::secret_text<343>>>);
    using der_result = decltype(crypto::encode(formats::der, std::declval<ecdsa_signature>()));
    static_assert(std::is_same_v<der_result, codecs::result<codecs::bytes<72>>>);
    using recoverable_result =
        decltype(crypto::encode(formats::raw, std::declval<recoverable_signature>()));
    static_assert(std::is_same_v<recoverable_result, codecs::result<codecs::bytes<65>>>);

    auto const pair = generator_pair();
    auto const key = generator_key();
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::spki), key), 174U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::spki(formats::compressed)), key),
                  130U);
    BOOST_TEST_EQ(codecs::encoded_size(formats::pem(formats::pkcs8), pair), 237U);
}

// The pairs refused by type: der on the Schnorr and the recoverable signatures, with their reasons
// (design D3); raw(xonly) into a public key, refused to decode alone (ruling F14); the pairs no
// list holds; the point forms each format takes.
void refused_pairs() {
    namespace detail = crypto::detail;
    using formats::compressed_t;
    using formats::der_t;
    using formats::pem_t;
    using formats::pkcs8_t;
    using formats::raw_t;
    using formats::spki_t;
    using formats::uncompressed_t;
    using formats::xonly_t;
    static_assert(detail::curve_of_v<xonly_public_key> == detail::curve_id::secp256k1);
    static_assert(detail::refusal_reason_v<der_t, schnorr_signature> ==
                  detail::refusal_reason::no_der_ed25519_bip340);
    static_assert(detail::refusal_reason_v<der_t, recoverable_signature> ==
                  detail::refusal_reason::no_der_recoverable);
    static_assert(!detail::pair_accepted<false, der_t, schnorr_signature>());
    static_assert(!detail::pair_accepted<true, der_t, schnorr_signature>());
    static_assert(!detail::pair_accepted<false, der_t, recoverable_signature>());
    static_assert(!detail::pair_accepted<true, der_t, recoverable_signature>());
    static_assert(detail::decode_refusal_reason_v<raw_t<xonly_t>, public_key> ==
                  detail::refusal_reason::xonly_into_public_key);
    static_assert(detail::refusal_reason_v<raw_t<xonly_t>, public_key> ==
                  detail::refusal_reason::none);
    static_assert(detail::pair_accepted<false, raw_t<xonly_t>, public_key>());
    static_assert(!detail::pair_accepted<true, raw_t<xonly_t>, public_key>());
    // Every point form of raw and spki, and the PEM of each spki; x-only is raw's alone.
    static_assert(detail::pair_accepted<true, raw_t<compressed_t>, public_key>());
    static_assert(detail::pair_accepted<true, raw_t<uncompressed_t>, public_key>());
    static_assert(detail::pair_accepted<false, spki_t<compressed_t>, public_key>());
    static_assert(detail::pair_accepted<true, spki_t<uncompressed_t>, public_key>());
    static_assert(detail::pair_accepted<true, pem_t<spki_t<compressed_t>>, public_key>());
    static_assert(!detail::pair_accepted<false, spki_t<xonly_t>, public_key>());
    // The x-only key has raw and raw(xonly), and nothing else.
    static_assert(detail::pair_accepted<true, raw_t<>, xonly_public_key>());
    static_assert(detail::pair_accepted<false, raw_t<xonly_t>, xonly_public_key>());
    static_assert(detail::pair_accepted<true, raw_t<xonly_t>, xonly_public_key>());
    static_assert(!detail::pair_accepted<false, raw_t<compressed_t>, xonly_public_key>());
    static_assert(!detail::pair_accepted<false, spki_t<>, xonly_public_key>());
    // The public key has no PKCS#8 nor DER, the key pair no SPKI, the signatures no SPKI; der is
    // the ECDSA signature's alone.
    static_assert(!detail::pair_accepted<false, pkcs8_t, public_key>());
    static_assert(!detail::pair_accepted<false, der_t, public_key>());
    static_assert(!detail::pair_accepted<true, spki_t<>, keypair>());
    static_assert(!detail::pair_accepted<false, raw_t<xonly_t>, keypair>());
    static_assert(!detail::pair_accepted<false, spki_t<>, ecdsa_signature>());
    static_assert(detail::pair_accepted<true, der_t, ecdsa_signature>());
    static_assert(detail::pair_accepted<true, raw_t<>, recoverable_signature>());
    static_assert(detail::pair_accepted<true, raw_t<>, schnorr_signature>());
    static_assert(!detail::pair_accepted<false, raw_t<compressed_t>, ecdsa_signature>());
}

// Every pair has the members, so that support/format_checks.hpp never skips them, and they are
// noexcept as the verbs are, but a key pair's decodes: its signing context comes from a memory
// resource, which may throw. The signatures' live once on basic_signature.
namespace member_checks {
using crypto::test::has_members;
using bytes_input = std::span<std::uint8_t const>;
using formats::compressed_t;
using formats::der_t;
using formats::pem_t;
using formats::pkcs8_t;
using formats::raw_t;
using formats::spki_t;
using formats::uncompressed_t;
using formats::xonly_t;
static_assert(has_members<raw_t<>, public_key>);
static_assert(has_members<raw_t<compressed_t>, public_key>);
static_assert(has_members<raw_t<uncompressed_t>, public_key>);
static_assert(has_members<spki_t<>, public_key>);
static_assert(has_members<spki_t<compressed_t>, public_key>);
static_assert(has_members<spki_t<uncompressed_t>, public_key>);
static_assert(has_members<pem_t<spki_t<>>, public_key>);
static_assert(has_members<pem_t<spki_t<compressed_t>>, public_key>);
static_assert(has_members<raw_t<>, xonly_public_key>);
static_assert(has_members<raw_t<xonly_t>, xonly_public_key>);
static_assert(has_members<raw_t<>, keypair>);
static_assert(has_members<pkcs8_t, keypair>);
static_assert(has_members<pem_t<pkcs8_t>, keypair>);
static_assert(has_members<raw_t<>, ecdsa_signature>);
static_assert(has_members<der_t, ecdsa_signature>);
static_assert(has_members<raw_t<>, recoverable_signature>);
static_assert(has_members<raw_t<>, schnorr_signature>);
static_assert(noexcept(std::declval<public_key const&>().encode(formats::raw(formats::xonly))));
static_assert(noexcept(public_key::decode(formats::spki, std::declval<bytes_input>())));
static_assert(noexcept(public_key::decode(formats::pem(formats::spki), std::string_view{})));
static_assert(noexcept(xonly_public_key::decode(formats::raw, std::declval<bytes_input>())));
static_assert(noexcept(std::declval<keypair const&>().encode(formats::pem(formats::pkcs8))));
static_assert(!noexcept(keypair::decode(formats::pkcs8, std::declval<bytes_input>())));
static_assert(!noexcept(keypair::decode(formats::raw, std::declval<bytes_input>())));
static_assert(!noexcept(keypair::decode(formats::pem(formats::pkcs8), std::string_view{})));
static_assert(!noexcept(keypair::decode(formats::raw, std::declval<bytes_input>(),
                                        std::declval<std::pmr::memory_resource*>())));
static_assert(!noexcept(keypair::decode(formats::pkcs8, std::declval<bytes_input>(),
                                        std::declval<std::pmr::memory_resource*>())));
static_assert(!noexcept(keypair::decode(formats::pem(formats::pkcs8), std::string_view{},
                                        std::declval<std::pmr::memory_resource*>())));
static_assert(
    std::is_same_v<decltype(keypair::decode(formats::pkcs8, std::declval<bytes_input>(),
                                            std::declval<std::pmr::memory_resource*>())),
                   decltype(keypair::decode(formats::pkcs8, std::declval<bytes_input>()))>);
static_assert(noexcept(std::declval<ecdsa_signature const&>().encode(formats::der)));
static_assert(noexcept(ecdsa_signature::decode(formats::der, std::declval<bytes_input>())));
// codecs' decode of a PEM pair is noexcept but for a key pair's, whose context the default
// resource allocates (one-verb's R10).
static_assert(noexcept(codecs::decode<public_key>(formats::pem(formats::spki),
                                                  std::string_view{})));
static_assert(!noexcept(codecs::decode<keypair>(formats::pem(formats::pkcs8), std::string_view{})));
}  // namespace member_checks

// Every form of every pair on the generator's key pair and its signatures: the same encoding from
// crypto::encode, codecs::encode, the members, the span form and codecs' token; the decodes; a
// short span refused untouched; no heap, the key pair's context in a lent resource; strict
// decoding; the private results secret.
void every_form() {
    auto const pair = generator_pair();
    auto const key = generator_key();
    auto const xonly_key = key.xonly();
    auto const point = test::from_hex(generator_hex);
    auto const compressed = compressed_by_hand(point);
    bytes const x(point.begin() + 1, point.begin() + 33);
    auto const spki = spki_of(secp256k1_oid(), point);
    auto const compressed_spki = spki_of(secp256k1_oid(), compressed);
    auto const pkcs8 =
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = secret_one(), .parameters = false, .point = point});
    auto const public_text = encoded_bytes(formats::pem(formats::spki), key);
    auto const compressed_text =
        encoded_bytes(formats::pem(formats::spki(formats::compressed)), key);
    auto const private_text = encoded_bytes(formats::pem(formats::pkcs8), pair);
    BOOST_TEST_EQ(public_text.size(), 174U);
    BOOST_TEST_EQ(compressed_text.size(), 130U);
    BOOST_TEST_EQ(private_text.size(), 237U);
    auto const signed_values = signed_by(pair);
    auto const ecdsa_bytes = bytes_of(signed_values.ecdsa.bytes());
    auto const signature_der = der_of(ecdsa_bytes);

    crypto::test::check_every_form(formats::raw, key, point);
    crypto::test::check_every_form(formats::raw(formats::uncompressed), key, point);
    crypto::test::check_every_form(formats::raw(formats::compressed), key, compressed);
    // raw(xonly) of a public key encodes only: its decode is xonly_public_key's, and the member
    // decode of the pair stops the build, so has_members would; the encodes are checked here.
    crypto::test::check_caller_outputs(formats::raw(formats::xonly), key, x);
    for (auto const& encoding : {
             crypto::encode(formats::raw(formats::xonly), key),
             codecs::encode(formats::raw(formats::xonly), key),
             key.encode(formats::raw(formats::xonly)),
         }) {
        BOOST_TEST(encoding.has_value() && std::ranges::equal(encoding->view(), x));
    }
    crypto::test::check_every_form(formats::spki, key, spki);
    crypto::test::check_every_form(formats::spki(formats::uncompressed), key, spki);
    crypto::test::check_every_form(formats::spki(formats::compressed), key, compressed_spki);
    crypto::test::check_every_form(formats::pem(formats::spki), key, public_text);
    crypto::test::check_every_form(formats::pem(formats::spki(formats::compressed)), key,
                                   compressed_text);
    crypto::test::check_every_form(formats::raw, xonly_key, x);
    crypto::test::check_every_form(formats::raw(formats::xonly), xonly_key, x);
    crypto::test::check_every_form(formats::raw, pair, secret_one());
    crypto::test::check_every_form(formats::pkcs8, pair, pkcs8);
    crypto::test::check_every_form(formats::pem(formats::pkcs8), pair, private_text);
    crypto::test::check_every_form(formats::raw, signed_values.ecdsa, ecdsa_bytes);
    crypto::test::check_every_form(formats::der, signed_values.ecdsa, signature_der);
    crypto::test::check_every_form(formats::raw, signed_values.recoverable,
                                   bytes_of(signed_values.recoverable.bytes()));
    crypto::test::check_every_form(formats::raw, signed_values.schnorr,
                                   bytes_of(signed_values.schnorr.bytes()));

    crypto::test::check_no_heap(formats::raw, key);
    crypto::test::check_no_heap(formats::raw(formats::compressed), key);
    crypto::test::check_no_heap(formats::spki, key);
    crypto::test::check_no_heap(formats::spki(formats::compressed), key);
    crypto::test::check_no_heap(formats::pem(formats::spki), key);
    crypto::test::check_no_heap(formats::pem(formats::spki(formats::compressed)), key);
    crypto::test::check_no_heap(formats::raw, xonly_key);
    crypto::test::check_no_heap(formats::raw, signed_values.ecdsa);
    crypto::test::check_no_heap(formats::der, signed_values.ecdsa);
    crypto::test::check_no_heap(formats::raw, signed_values.recoverable);
    crypto::test::check_no_heap(formats::raw, signed_values.schnorr);
    {
        // A decoded key pair's signing context comes from the default resource: one block of the
        // lent one each, given back.
        one_block_resource lent;
        {
            test::lent_default_resource const lending{lent};
            crypto::test::check_no_heap(formats::raw, pair);
            crypto::test::check_no_heap(formats::pkcs8, pair);
            crypto::test::check_no_heap(formats::pem(formats::pkcs8), pair);
        }
        BOOST_TEST_EQ(lent.allocated, 3U);
        BOOST_TEST_EQ(lent.deallocated, 3U);
    }

    crypto::test::check_strict<formats::raw_t<>, public_key>(formats::raw, point);
    crypto::test::check_strict<formats::raw_t<formats::compressed_t>, public_key>(
        formats::raw(formats::compressed), compressed);
    crypto::test::check_strict<formats::spki_t<>, public_key>(formats::spki, spki);
    crypto::test::check_strict<formats::spki_t<formats::compressed_t>, public_key>(
        formats::spki(formats::compressed), compressed_spki);
    crypto::test::check_strict<formats::raw_t<>, xonly_public_key>(formats::raw, x);
    crypto::test::check_strict<formats::pkcs8_t, keypair>(formats::pkcs8, pkcs8);
    crypto::test::check_strict<formats::der_t, ecdsa_signature>(formats::der, signature_der);

    crypto::test::check_secret_result(formats::raw, pair);
    crypto::test::check_secret_result(formats::pkcs8, pair);
    crypto::test::check_secret_result(formats::pem(formats::pkcs8), pair);

    // The decode bound is each pair's acceptance contract (one-verb's R9): a public key's largest
    // raw and spki are its uncompressed forms; a DER signature's, r and s of 33 bytes each.
    using formats::compressed_t;
    using formats::uncompressed_t;
    crypto::test::check_largest_input<formats::raw_t<>, public_key>(formats::raw, point);
    crypto::test::check_largest_input<formats::raw_t<uncompressed_t>, public_key>(
        formats::raw(formats::uncompressed), point);
    crypto::test::check_largest_input<formats::raw_t<compressed_t>, public_key>(
        formats::raw(formats::compressed), compressed);
    crypto::test::check_largest_input<formats::spki_t<>, public_key>(formats::spki, spki);
    crypto::test::check_largest_input<formats::spki_t<uncompressed_t>, public_key>(
        formats::spki(formats::uncompressed), spki);
    crypto::test::check_largest_input<formats::spki_t<compressed_t>, public_key>(
        formats::spki(formats::compressed), compressed_spki);
    crypto::test::check_largest_input<formats::raw_t<>, xonly_public_key>(formats::raw, x);
    crypto::test::check_largest_input<formats::raw_t<formats::xonly_t>, xonly_public_key>(
        formats::raw(formats::xonly), x);
    crypto::test::check_largest_input<formats::raw_t<>, keypair>(formats::raw, secret_one());
    crypto::test::check_largest_input<formats::pkcs8_t, keypair>(formats::pkcs8, pkcs8);
    crypto::test::check_largest_input<formats::raw_t<>, ecdsa_signature>(formats::raw, ecdsa_bytes);
    auto const largest_der = crypto::test::largest_der<ecdsa_signature>();
    BOOST_TEST_EQ(largest_der.size(), 72U);
    crypto::test::check_largest_input<formats::der_t, ecdsa_signature>(formats::der, largest_der);
    crypto::test::check_largest_input<formats::raw_t<>, recoverable_signature>(
        formats::raw, bytes_of(signed_values.recoverable.bytes()));
    crypto::test::check_largest_input<formats::raw_t<>, schnorr_signature>(
        formats::raw, bytes_of(signed_values.schnorr.bytes()));
}

// The default forms decode the compressed point too: a stored compressed SPKI of 56 bytes, as the
// SPKI's former default wrote it, still decodes (R1), and raw takes 33 bytes; the named forms take
// their own size alone (support/ec_formats.hpp).
void default_forms_take_both() {
    auto const key = generator_key();
    auto const stored = spki_of(secp256k1_oid(), bytes_of(key.compressed()));
    BOOST_TEST_EQ(stored.size(), 56U);
    BOOST_TEST_EQ(encoded_bytes(formats::spki, key).size(), 88U);
    crypto::test::check_default_forms_take_both(key, stored);
}

// The x-only forms (design D12): a Nostr key, BIP340's row 0's public key, decoded by
// raw(xonly) into the typed key and back by raw; a public key's raw(xonly) is its xonly()'s
// bytes; 32 bytes that are no point's x, and another size, are invalid_public_key.
void xonly_forms() {
    auto const nostr =
        test::from_hex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    auto const decoded = crypto::decode<xonly_public_key>(formats::raw(formats::xonly), nostr);
    if (BOOST_TEST(decoded.has_value())) {
        BOOST_TEST(std::ranges::equal(decoded->bytes(), nostr));
        BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw, *decoded)), test::to_hex(nostr));
        auto const member = xonly_public_key::decode(formats::raw, nostr);
        BOOST_TEST(member.has_value() && *member == *decoded);
        auto const again = decoded->encode(formats::raw(formats::xonly));
        BOOST_TEST(again.has_value() && std::ranges::equal(again->view(), nostr));
    }
    // BIP340's row 0's secret is 3: its public key's x-only form is that key.
    bytes three(32);
    three[31] = 3;
    auto const pair = crypto::decode<keypair>(formats::raw, three);
    if (BOOST_TEST(pair.has_value())) {
        auto const key = public_of(*pair);
        BOOST_TEST_EQ(test::to_hex(encoded_bytes(formats::raw(formats::xonly), key)),
                      test::to_hex(key.xonly().bytes()));
        BOOST_TEST_EQ(test::to_hex(key.xonly().bytes()), test::to_hex(nostr));
        BOOST_TEST_EQ(test::to_hex(key.encode(formats::raw(formats::xonly))->view()),
                      test::to_hex(nostr));
    }
    // x = 5 is no point's x; x = p is not below the field's prime.
    bytes no_point(32);
    no_point[31] = 5;
    auto const refused = crypto::decode<xonly_public_key>(formats::raw, no_point);
    BOOST_TEST(!refused && refused.error() == error::invalid_public_key);
    auto const field_prime =
        test::from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    auto const not_below =
        crypto::decode<xonly_public_key>(formats::raw(formats::xonly), field_prime);
    BOOST_TEST(!not_below && not_below.error() == error::invalid_public_key);
    auto const short_key =
        crypto::decode<xonly_public_key>(formats::raw, std::span(nostr).first(31));
    BOOST_TEST(!short_key && short_key.error() == error::invalid_public_key);
    // Past raw's decode bound, 32 bytes: codecs' input_too_long (owner decision 29).
    auto const long_key = crypto::decode<xonly_public_key>(formats::raw, cat({nostr, {0x00}}));
    BOOST_TEST(!long_key && long_key.error() == codecs::error::input_too_long);
}

// One public key: its raw, SPKI and PEM in both forms and its x-only key, through the free verbs
// and the members, back to the same key.
void public_round_trip(public_key const& key) {
    for (auto const& encoding : {
             encoded_bytes(formats::spki, key),
             encoded_bytes(formats::spki(formats::compressed), key),
         }) {
        auto const decoded = public_key::decode(formats::spki, encoding);
        BOOST_TEST(decoded.has_value() && *decoded == key);
    }
    for (auto const& encoding : {
             encoded_bytes(formats::raw, key),
             encoded_bytes(formats::raw(formats::compressed), key),
         }) {
        auto const decoded = public_key::decode(formats::raw, encoding);
        BOOST_TEST(decoded.has_value() && *decoded == key);
    }
    auto const text = key.encode(formats::pem(formats::spki));
    if (BOOST_TEST(text.has_value())) {
        BOOST_TEST(text->view().starts_with("-----BEGIN PUBLIC KEY-----\n"));
        auto const decoded = public_key::decode(formats::pem(formats::spki), text->view());
        BOOST_TEST(decoded.has_value() && *decoded == key);
    }
    auto const xonly_bytes = encoded_bytes(formats::raw(formats::xonly), key);
    auto const xonly_key = xonly_public_key::decode(formats::raw, xonly_bytes);
    BOOST_TEST(xonly_key.has_value() && *xonly_key == key.xonly());
}

// Whether a decoded key pair holds `secret` and the point of `pair`, and signs as it does.
bool same_pair(codecs::result<keypair> const& decoded, keypair const& pair, bytes const& secret) {
    std::array<std::uint8_t, 32> const hash{1, 2, 3};
    auto const expected =
        pair.sign(crypto::signing_schemes::ecdsa_sha256, crypto::signing_schemes::prehashed{hash});
    return decoded.has_value() && secret_of(*decoded) == secret &&
           point_of(*decoded) == point_of(pair) &&
           decoded->sign(crypto::signing_schemes::ecdsa_sha256,
                         crypto::signing_schemes::prehashed{hash})
                   .value() == expected.value();
}

// One key pair: its public key's round trip; its secret, PKCS#8 and PEM, through the free verbs and
// the members, back to the same secret and point, a key pair that signs as the original does.
void round_trip(keypair const& pair, bytes const& secret) {
    public_round_trip(public_of(pair));
    BOOST_TEST(encoded_bytes(formats::raw, pair) == secret);
    auto const pkcs8 = pair.encode(formats::pkcs8);
    auto const private_text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(pkcs8.has_value()) || !BOOST_TEST(private_text.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(pkcs8->view().subspan(33, 32), secret));
    BOOST_TEST(private_text->view().starts_with("-----BEGIN PRIVATE KEY-----\n"));
    auto const from_pkcs8 = keypair::decode(formats::pkcs8, pkcs8->view());
    auto const from_text =
        crypto::decode<keypair>(formats::pem(formats::pkcs8), private_text->view());
    auto const from_secret = keypair::decode(formats::raw, secret);
    auto* const default_resource = std::pmr::get_default_resource();
    BOOST_TEST(
        same_pair(keypair::decode(formats::pkcs8, pkcs8->view(), default_resource), pair, secret));
    BOOST_TEST(same_pair(
        keypair::decode(formats::pem(formats::pkcs8), private_text->view(), default_resource), pair,
        secret));
    BOOST_TEST(same_pair(keypair::decode(formats::raw, secret, default_resource), pair, secret));
    BOOST_TEST(same_pair(from_pkcs8, pair, secret));
    BOOST_TEST(same_pair(from_text, pair, secret));
    BOOST_TEST(same_pair(from_secret, pair, secret));
}

// 64 seeded key pairs.
void round_trips() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    std::mt19937_64 generator(0x5b1c0de5ULL);
    for (int round = 0; round < 64; ++round) {
        auto const [pair, secret] = draw(generator);
        round_trip(pair, secret);
    }
}

// Each refusal below is the value codec's error within the pair's decode bound and codecs'
// input_too_long past it (owner decision 29), derived from the input's length.
void refused_spki(std::string const& label, bytes const& encoding) {
    auto const decoded = crypto::decode<public_key>(formats::spki, encoding);
    auto const expected = crypto::test::expected_error<formats::spki_t<>, public_key>(
        encoding.size(), error::invalid_encoding);
    if (!BOOST_TEST(decoded.has_error()) || !BOOST_TEST(decoded.error() == expected)) {
        BOOST_ERROR(label.c_str());
    }
}

void refused_pkcs8(std::string const& label, bytes const& encoding) {
    auto const decoded = crypto::decode<keypair>(formats::pkcs8, encoding);
    auto const expected = crypto::test::expected_error<formats::pkcs8_t, keypair>(
        encoding.size(), error::invalid_encoding);
    if (!BOOST_TEST(decoded.has_error()) || !BOOST_TEST(decoded.error() == expected)) {
        BOOST_ERROR(label.c_str());
    }
}

void refused_raw(std::string const& label, bytes const& point) {
    auto const decoded = crypto::decode<public_key>(formats::raw, point);
    auto const expected = crypto::test::expected_error<formats::raw_t<>, public_key>(
        point.size(), error::invalid_public_key);
    if (!BOOST_TEST(decoded.has_error()) || !BOOST_TEST(decoded.error() == expected)) {
        BOOST_ERROR(label.c_str());
    }
}

// Every malformed SPKI, PKCS#8 and raw point is refused: invalid_encoding, or invalid_public_key
// for a point as from_bytes refuses it.
void malformed() {
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    std::mt19937_64 generator(0xbad0de5ULL);
    auto const [pair, secret] = draw(generator);
    auto const [other, other_secret] = draw(generator);
    auto const uncompressed = point_of(pair);
    auto const compressed = compressed_by_hand(uncompressed);
    auto const good_compressed = spki_of(secp256k1_oid(), compressed);
    auto const good_uncompressed = spki_of(secp256k1_oid(), uncompressed);
    auto const good_pkcs8 =
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = secret, .parameters = false, .point = uncompressed});
    BOOST_TEST(crypto::decode<public_key>(formats::spki, good_compressed).has_value());
    BOOST_TEST(crypto::decode<public_key>(formats::spki, good_uncompressed).has_value());
    BOOST_TEST(crypto::decode<keypair>(formats::pkcs8, good_pkcs8).has_value());

    refused_spki("empty", {});
    refused_spki("prefix alone", spki_of(secp256k1_oid(), {}));
    refused_spki("P-256's OID, uncompressed", spki_of(p256_oid(), uncompressed));
    refused_spki("P-256's OID, compressed", spki_of(p256_oid(), compressed));
    refused_spki("trailing byte", cat({good_uncompressed, {0x00}}));
    refused_spki("trailing byte, compressed", cat({good_compressed, {0x00}}));
    refused_spki("truncated", bytes(good_uncompressed.begin(), good_uncompressed.end() - 1));
    // 30 81 56 ...: the outer length in long form, which DER forbids for a length below 128.
    refused_spki(
        "long-form length",
        cat({{0x30, 0x81, 0x56}, bytes(good_uncompressed.begin() + 2, good_uncompressed.end())}));
    // A point of the other form under each prefix, the lengths left as the prefix says.
    refused_spki(
        "compressed point, uncompressed prefix",
        cat({bytes(good_uncompressed.begin(), good_uncompressed.begin() + 23), compressed}));
    refused_spki("uncompressed point, compressed prefix",
                 cat({bytes(good_compressed.begin(), good_compressed.begin() + 23), uncompressed}));
    // X9.62's hybrid prefixes, 06 and 07, with the point's own parity: a valid point.
    auto hybrid = uncompressed;
    hybrid[0] = static_cast<std::uint8_t>(0x06U | (uncompressed[64] & 1U));
    refused_spki("hybrid prefix", spki_of(secp256k1_oid(), hybrid));
    refused_raw("hybrid prefix", hybrid);
    hybrid[0] ^= 1U;
    refused_spki("hybrid prefix, wrong parity", spki_of(secp256k1_oid(), hybrid));
    // A point off the curve, and an x with no y.
    auto off_curve = uncompressed;
    off_curve[64] ^= 1U;
    refused_spki("off the curve", spki_of(secp256k1_oid(), off_curve));
    refused_raw("off the curve", off_curve);
    bytes no_y(33);
    no_y[0] = 0x02;
    no_y[32] = 0x05;  // x = 5 is no point's x
    refused_spki("x with no y", spki_of(secp256k1_oid(), no_y));
    refused_raw("x with no y", no_y);
    refused_raw("prefix 04 with 33 bytes",
                cat({{0x04}, bytes(compressed.begin() + 1, compressed.end())}));
    refused_raw("prefix 02 with 65 bytes",
                cat({{0x02}, bytes(uncompressed.begin() + 1, uncompressed.end())}));
    refused_raw("x alone", bytes(compressed.begin() + 1, compressed.end()));
    refused_raw("empty", {});
    // The BIT STRING's unused-bits byte not zero.
    auto unused_bits = good_uncompressed;
    unused_bits[22] = 0x01;
    refused_spki("unused bits", unused_bits);

    refused_pkcs8("empty", {});
    refused_pkcs8(
        "P-256's OID",
        pkcs8_of(0, p256_oid(),
                 {.version = 1, .secret = secret, .parameters = false, .point = uncompressed}));
    refused_pkcs8("trailing byte", cat({good_pkcs8, {0x00}}));
    refused_pkcs8("truncated", bytes(good_pkcs8.begin(), good_pkcs8.end() - 1));
    // OpenSSL's -nopubkey form: no [1] publicKey.
    refused_pkcs8("no public key",
                  pkcs8_of(0, secp256k1_oid(),
                           {.version = 1, .secret = secret, .parameters = false, .point = {}}));
    // The curve's OID again in ECPrivateKey's [0] parameters.
    refused_pkcs8(
        "[0] parameters",
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = secret, .parameters = true, .point = uncompressed}));
    // OneAsymmetricKey version 2 (the value 1).
    refused_pkcs8(
        "version 1",
        pkcs8_of(1, secp256k1_oid(),
                 {.version = 1, .secret = secret, .parameters = false, .point = uncompressed}));
    refused_pkcs8(
        "ECPrivateKey version 0",
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 0, .secret = secret, .parameters = false, .point = uncompressed}));
    // The public key of another secret.
    refused_pkcs8("another key's public key", pkcs8_of(0, secp256k1_oid(),
                                                       {
                                                           .version = 1,
                                                           .secret = secret,
                                                           .parameters = false,
                                                           .point = point_of(other),
                                                       }));
    // The secret's own public key, compressed: OpenSSL's form for a key set to compressed, 102
    // bytes, whose outer length fits the short form.
    auto const compressed_inside =
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = secret, .parameters = false, .point = compressed});
    BOOST_TEST_EQ(compressed_inside.size(), 102U);
    refused_pkcs8("compressed public key", compressed_inside);
    // A public key off the curve.
    refused_pkcs8(
        "public key off the curve",
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = secret, .parameters = false, .point = off_curve}));
    // A secret of zero, and one equal to the group order.
    refused_pkcs8(
        "zero secret",
        pkcs8_of(0, secp256k1_oid(),
                 {.version = 1, .secret = bytes(32), .parameters = false, .point = uncompressed}));
    refused_pkcs8("order-sized secret", pkcs8_of(0, secp256k1_oid(),
                                                 {
                                                     .version = 1,
                                                     .secret = test::from_hex(order_hex),
                                                     .parameters = false,
                                                     .point = uncompressed,
                                                 }));
    // The outer length, 132, takes the long form 81 84; the longer 82 00 84 is not DER.
    refused_pkcs8("non-minimal long form",
                  cat({{0x30, 0x82, 0x00, 0x84}, bytes(good_pkcs8.begin() + 3, good_pkcs8.end())}));
}

// A key pair's raw is its secret() and from_secret under the format's name (design R2), with
// from_secret's refusals.
void key_pair_raw() {
    auto const pair = keypair::generate();
    if (!BOOST_TEST(pair.has_value())) {
        return;
    }
    auto const encoded = crypto::encode(formats::raw, *pair);
    auto const secret = pair->secret();
    if (!BOOST_TEST(encoded.has_value()) || !BOOST_TEST(secret.has_value())) {
        return;
    }
    BOOST_TEST(std::ranges::equal(encoded->view(), secret->bytes()));
    auto const decoded = crypto::decode<keypair>(formats::raw, secret->bytes());
    BOOST_TEST(decoded.has_value() && *decoded->public_key() == *pair->public_key());
    auto const short_secret =
        crypto::decode<keypair>(formats::raw, std::span(secret->bytes()).first(31));
    BOOST_TEST(!short_secret.has_value() && short_secret.error() == error::invalid_key_size);
    auto const order = crypto::decode<keypair>(formats::raw, test::from_hex(order_hex));
    BOOST_TEST(!order.has_value() && order.error() == error::invalid_secret_key);
    auto const zero = crypto::decode<keypair>(formats::raw, bytes(32));
    BOOST_TEST(!zero.has_value() && zero.error() == error::invalid_secret_key);
}

// PEM as Windows and OpenSSL's tools write it (Review Focus 1, support/format_checks.hpp): CRLF
// line ends and no final line feed decode to the key, through codecs' armor; explanatory text
// before BEGIN, as `openssl ec -text` prints it, is codecs' invalid_prefix, never a key; the other
// label is refused, and a hand-built pem_t reads and writes the inner format's label alone.
void pem_variants() {
    auto const pair = generator_pair();
    auto const key = generator_key();
    auto const private_text =
        std::string(crypto::encode(formats::pem(formats::pkcs8), pair)->view());
    auto const public_text = std::string(crypto::encode(formats::pem(formats::spki), key)->view());
    crypto::test::check_pem_variants<keypair>(
        formats::pem(formats::pkcs8), private_text,
        "read EC key\nPrivate-Key: (256 bit)\npriv:\n    01\nASN1 OID: secp256k1\nwriting EC "
        "key\n",
        [&](codecs::result<keypair> const& decoded) {
            return decoded.has_value() && secret_of(*decoded) == secret_one();
        });
    crypto::test::check_pem_variants<public_key>(formats::pem(formats::spki), public_text,
                                                 "Public-Key: (256 bit)\n",
                                                 [&](codecs::result<public_key> const& decoded) {
                                                     return decoded.has_value() && *decoded == key;
                                                 });
    crypto::test::check_pem_labels(pair, key);
}

// The DER of the ECDSA signature (Review Focus 4, support/ec_formats.hpp): r or s 0 or not below
// n refused, also by the value codec before a short span's fault, a span one byte short refused
// untouched, every length of r and s.
void der_refusals() {
    crypto::test::check_der_signature(signed_by(generator_pair()).ecdsa, test::from_hex(order_hex));
}

// A moved-from key pair given to every private format (Review Focus 3, support/format_checks.hpp).
void moved_from_key_pair() {
    auto moved = generator_pair();
    crypto::test::check_moved_from_key_pair(moved);
}

// The key pair's decode with a memory resource (the migration of decode_pkcs8's resource): raw,
// pkcs8 and pem(pkcs8) put the signing context in a program's arena, one block each, none from the
// default resource, and give the key pair the decode without a resource gives; the context goes
// back to the arena with the key pair, once, also after a move, whose source is invalid_state.
void decode_into_arena() {
    auto const pair = generator_pair();
    auto const secret = secret_one();
    auto const pkcs8 = encoded_bytes(formats::pkcs8, pair);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    counting_arena arena;
    one_block_resource unused;
    {
        test::lent_default_resource const lending{unused};
        auto const from_raw = keypair::decode(formats::raw, secret, &arena);
        auto const from_pkcs8 = keypair::decode(formats::pkcs8, pkcs8, &arena);
        auto from_text = keypair::decode(formats::pem(formats::pkcs8), text->view(), &arena);
        BOOST_TEST_EQ(arena.allocated, 3U);
        BOOST_TEST_EQ(unused.allocated, 0U);
        BOOST_TEST(same_pair(from_raw, pair, secret));
        BOOST_TEST(same_pair(from_pkcs8, pair, secret));
        BOOST_TEST(same_pair(from_text, pair, secret));
        BOOST_TEST_EQ(unused.allocated, 0U);
        if (!BOOST_TEST(from_text.has_value())) {
            return;
        }
        // A move takes the context; the source is empty, and the arena gets the block back once.
        keypair const moved_to = std::move(*from_text);
        // NOLINTBEGIN(bugprone-use-after-move,hicpp-invalid-access-moved): the moved-from key
        // pair is the case
        keypair const& source = *from_text;
        BOOST_TEST(source.public_key().error() == error::invalid_state);
        BOOST_TEST(source.encode(formats::pkcs8).error() == error::invalid_state);
        // NOLINTEND(bugprone-use-after-move,hicpp-invalid-access-moved)
        BOOST_TEST(encoded_bytes(formats::pkcs8, moved_to) == pkcs8);
        BOOST_TEST_EQ(arena.deallocated, 0U);
    }
    BOOST_TEST_EQ(arena.deallocated, 3U);
    BOOST_TEST_EQ(unused.allocated, 0U);
    // The key is the one the decode without a resource gives.
    {
        counting_arena other;
        auto const with_resource = keypair::decode(formats::pkcs8, pkcs8, &other);
        auto const without = keypair::decode(formats::pkcs8, pkcs8);
        BOOST_TEST(with_resource.has_value() && without.has_value() &&
                   *with_resource->public_key() == *without->public_key() &&
                   secret_of(*with_resource) == secret_of(*without));
    }
}

// The key pair's decode with a memory resource at its bounds (one-verb's Review Focus 5, design
// R13): a valid PEM takes its context from the arena and nothing from the heap, the DER its armor
// wrote (135 bytes) wiped; a payload of 136 bytes is codecs' input_too_long, as codecs::decode
// gives it, with nothing taken from the arena; a bad base64 symbol is the armor's
// invalid_character; a raw of 33 bytes and a pkcs8 of 136 are input_too_long, before the detail
// decode reads them.
void resource_member_bounds() {
    auto const pair = generator_pair();
    auto const pkcs8 = encoded_bytes(formats::pkcs8, pair);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(text.has_value()) || !BOOST_TEST_EQ(pkcs8.size(), 135U)) {
        return;
    }
    {
        counting_arena arena;
        test::clear_wipes();
        std::size_t const before = test::allocations();
        auto const decoded = keypair::decode(formats::pem(formats::pkcs8), text->view(), &arena);
        BOOST_TEST_EQ(test::allocations(), before);
        BOOST_TEST_EQ(arena.allocated, 1U);
        BOOST_TEST(same_pair(decoded, pair, secret_one()));
        // The codecs::secret_bytes<135> the armor wrote, wiped when it goes and by each move
        // that hands it out of codecs' decode, every wipe leaving zero bytes.
        std::vector<std::size_t> const sizes = test::wiped_sizes();
        BOOST_TEST_GE(std::ranges::count(sizes, std::size_t{135}), 1);
    }
    auto const refused_as_codecs = [](std::string const& label, std::string_view input,
                                      boost::system::error_code expected) {
        counting_arena arena;
        std::size_t const before = test::allocations();
        auto const with_resource = keypair::decode(formats::pem(formats::pkcs8), input, &arena);
        BOOST_TEST_EQ(test::allocations(), before);
        auto const through_codecs = codecs::decode<keypair>(formats::pem(formats::pkcs8), input);
        if (!BOOST_TEST(!with_resource.has_value() && with_resource.error() == expected &&
                        !through_codecs.has_value() && through_codecs.error() == expected)) {
            std::cerr << "refused otherwise: " << label << '\n';
        }
        BOOST_TEST_EQ(arena.allocated, 0U);
    };
    bytes longer = pkcs8;
    longer.push_back(0);
    auto const longer_text = codecs::encode(codecs::formats::armor("PRIVATE KEY"), longer,
                                            codecs::tokens::return_string);
    if (BOOST_TEST(longer_text.has_value())) {
        refused_as_codecs("a payload of 136 bytes", *longer_text, codecs::error::input_too_long);
    }
    std::string bad_symbol(text->view());
    constexpr std::size_t first_symbol = std::string_view{"-----BEGIN PRIVATE KEY-----\n"}.size();
    bad_symbol[first_symbol] = '*';
    refused_as_codecs("a bad base64 symbol", bad_symbol, codecs::error::invalid_character);

    counting_arena arena;
    auto const raw = keypair::decode(formats::raw, bytes(33, 1), &arena);
    BOOST_TEST(!raw.has_value() && raw.error() == codecs::error::input_too_long);
    auto const direct = keypair::decode(formats::pkcs8, longer, &arena);
    BOOST_TEST(!direct.has_value() && direct.error() == codecs::error::input_too_long);
    BOOST_TEST_EQ(arena.allocated, 0U);
}

// What the decode without a resource refuses, the decode with one refuses with the same error,
// every block it took given back.
template <class Format, class Input>
void same_refusal(std::string const& label, Format const& format, Input const& input) {
    counting_arena arena;
    auto const with_resource = keypair::decode(format, input, &arena);
    auto const without = keypair::decode(format, input);
    if (!BOOST_TEST(!with_resource.has_value() && !without.has_value() &&
                    with_resource.error() == without.error())) {
        std::cerr << "refused otherwise with a resource: " << label << '\n';
    }
    BOOST_TEST_EQ(arena.allocated, arena.deallocated);
}

void arena_refusals() {
    auto const pair = generator_pair();
    auto const pkcs8 = encoded_bytes(formats::pkcs8, pair);
    auto const text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    std::string const pem_text(text->view());
    same_refusal("a raw of 31 bytes", formats::raw, bytes(31, 1));
    same_refusal("a raw of 33 bytes", formats::raw, bytes(33, 1));
    same_refusal("a raw of 0", formats::raw, bytes(32));
    same_refusal("a raw of n", formats::raw, test::from_hex(order_hex));
    same_refusal("an empty pkcs8", formats::pkcs8, bytes{});
    same_refusal("a short pkcs8", formats::pkcs8, bytes(pkcs8.begin(), pkcs8.end() - 1));
    bytes other_version = pkcs8;
    other_version[5] = 1;
    same_refusal("a pkcs8 of version 1", formats::pkcs8, other_version);
    bytes other_point = pkcs8;
    other_point.back() ^= 1U;
    same_refusal("a pkcs8 whose point is not the secret's", formats::pkcs8, other_point);
    bytes zero_secret = pkcs8;
    std::fill_n(zero_secret.begin() + 33, 32, std::uint8_t{0});
    same_refusal("a pkcs8 of the secret 0", formats::pkcs8, zero_secret);
    same_refusal("a pem with text before BEGIN", formats::pem(formats::pkcs8), "x" + pem_text);
    same_refusal("an RSA public key's pem", formats::pem(formats::pkcs8), std::string(rsa_pem));
    same_refusal("a pem of another label", formats::pem(formats::pkcs8),
                 replaced(pem_text, "PRIVATE KEY", "PUBLIC KEY"));
    same_refusal("an empty pem", formats::pem(formats::pkcs8), std::string{});
}

#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
// A pem(pkcs8) decode whose resource throws std::bad_alloc, the default one and one given: the
// exception reaches the caller, and every secret buffer was wiped on the unwinding: the DER the
// armor wrote (135 bytes: codecs' intermediate, or the member's codecs::secret_bytes), the
// secret's copy and the context's seed (32 each), every wipe leaving zero bytes.
void pem_pkcs8_throwing_resource() {
    auto const pair = generator_pair();
    auto const text = crypto::encode(formats::pem(formats::pkcs8), pair);
    if (!BOOST_TEST(text.has_value())) {
        return;
    }
    test::throwing_resource throwing;
    for (bool const lent : {true, false}) {
        test::clear_wipes();
        bool threw = false;
        try {
            if (lent) {
                test::lent_default_resource const lending{throwing};
                static_cast<void>(
                    crypto::decode<keypair>(formats::pem(formats::pkcs8), text->view()));
            } else {
                static_cast<void>(
                    keypair::decode(formats::pem(formats::pkcs8), text->view(), &throwing));
            }
        } catch (std::bad_alloc const&) {
            threw = true;
        }
        BOOST_TEST(threw);
        std::vector<std::size_t> const sizes = test::wiped_sizes();
        // codecs' intermediate is wiped once; the member's codecs::secret_bytes<135> is wiped by
        // each move that hands it out of codecs' decode too, every one leaving zero bytes.
        if (lent) {
            BOOST_TEST_EQ(std::ranges::count(sizes, std::size_t{135}), 1);
        } else {
            BOOST_TEST_GE(std::ranges::count(sizes, std::size_t{135}), 1);
        }
        BOOST_TEST_GE(std::ranges::count(sizes, std::size_t{32}), 2);
    }
}
#endif

struct spki_counts {
    int total = 0;
    int taken = 0;
    int other = 0;
    int decoded = 0;
    int refused = 0;
};

// One SPKI of the ECDH file: refused unless it is in one of the two forms and its point parses
// with libsecp256k1's parser, with invalid_encoding, or codecs' input_too_long past spki's decode
// bound, 88 bytes; decoded, it encodes again to the same bytes in its form.
void ecdh_spki_case(std::string const& label, std::string_view hex, spki_counts& counts) {
    constexpr std::string_view uncompressed_prefix =
        "3056301006072a8648ce3d020106052b8104000a034200";
    constexpr std::string_view compressed_prefix = "3036301006072a8648ce3d020106052b8104000a032200";
    ++counts.total;
    auto const encoding = test::from_hex(hex);
    auto const result = crypto::decode<public_key>(formats::spki, encoding);
    bool const uncompressed =
        hex.size() == std::size_t{2} * 88 && hex.starts_with(uncompressed_prefix);
    bool const compressed = hex.size() == std::size_t{2} * 56 && hex.starts_with(compressed_prefix);
    secp256k1_pubkey point{};
    bool const parses = (uncompressed || compressed) && crypto::detail::secp256k1_parse_public_key(
                                                            std::span(encoding).subspan(23), point);
    if (!uncompressed && !compressed) {
        ++counts.other;
    } else {
        ++counts.taken;
        ++(parses ? counts.decoded : counts.refused);
    }
    if (parses) {
        auto const again = compressed ? encoded_bytes(formats::spki(formats::compressed), *result)
                                      : encoded_bytes(formats::spki, *result);
        if (!BOOST_TEST(again == encoding)) {
            BOOST_ERROR(label.c_str());
        }
    } else {
        auto const expected = crypto::test::expected_error<formats::spki_t<>, public_key>(
            encoding.size(), error::invalid_encoding);
        if (!BOOST_TEST(result.has_error() && result.error() == expected)) {
            BOOST_ERROR(label.c_str());
        }
    }
}

// Wycheproof's ECDH vectors carry each peer key as an SPKI: the 496 in either of the two forms
// decode exactly where libsecp256k1's parser takes their point, and the other 256 (other curves'
// parameters, other encodings, the hybrid form) are refused.
void wycheproof_ecdh_spki() {
    auto const doc = test::wycheproof_file("/testvectors_v1/ecdh_secp256k1_test.json");
    spki_counts counts;
    for (auto const& group : doc.at("testGroups").as_array()) {
        for (auto const& t : group.at("tests").as_array()) {
            ecdh_spki_case("tcId " + std::to_string(t.at("tcId").to_number<std::int64_t>()),
                           std::string_view(t.at("public").as_string()), counts);
        }
    }
    std::cout << "wycheproof ecdh spki: total=" << counts.total << " taken=" << counts.taken
              << " decoded=" << counts.decoded << " refused_point=" << counts.refused
              << " refused_other=" << counts.other << '\n';
    BOOST_TEST_EQ(counts.total, 752);
    BOOST_TEST_EQ(counts.taken, 496);
    BOOST_TEST_EQ(counts.other, 256);
    BOOST_TEST_EQ(counts.decoded, 474);
    BOOST_TEST_EQ(counts.refused, 22);
}

// The keys of Wycheproof's ecdsa_secp256k1_sha256_test.json, one a group: its uncompressed point
// through raw, its SPKI through spki and its PEM through pem(spki), each decoding to the same key
// and encoding again to its own bytes (the PEM to its text).
void wycheproof_ecdsa_keys() {
    auto const doc = test::wycheproof_file("/testvectors_v1/ecdsa_secp256k1_sha256_test.json");
    int keys = 0;
    for (auto const& group : doc.at("testGroups").as_array()) {
        auto const point =
            test::from_hex(test::json_text(group.at("publicKey").at("uncompressed")));
        auto const spki = test::from_hex(test::json_text(group.at("publicKeyDer")));
        auto const pem = test::json_text(group.at("publicKeyPem"));
        auto const from_raw = crypto::decode<public_key>(formats::raw, point);
        auto const from_spki = crypto::decode<public_key>(formats::spki, spki);
        auto const from_pem = crypto::decode<public_key>(formats::pem(formats::spki), pem);
        if (!BOOST_TEST(from_raw.has_value()) || !BOOST_TEST(from_spki.has_value()) ||
            !BOOST_TEST(from_pem.has_value())) {
            continue;
        }
        ++keys;
        BOOST_TEST(*from_raw == *from_spki);
        BOOST_TEST(*from_raw == *from_pem);
        BOOST_TEST(encoded_bytes(formats::raw, *from_raw) == point);
        BOOST_TEST(encoded_bytes(formats::spki, *from_spki) == spki);
        auto const text = crypto::encode(formats::pem(formats::spki), *from_pem);
        BOOST_TEST(text.has_value() && text->view() == pem);
    }
    std::cout << "wycheproof ecdsa keys: " << keys << '\n';
    BOOST_TEST_EQ(keys, 109);
}

#ifdef WEBCPP_TEST_OPENSSL_ORACLE
bytes openssl_pkcs8(EVP_PKEY const* key) {
    // NOLINTNEXTLINE(bugprone-signed-bitwise): OpenSSL's macro ors signed constants
    int const selection = EVP_PKEY_KEYPAIR;
    OSSL_ENCODER_CTX* context =
        OSSL_ENCODER_CTX_new_for_pkey(key, selection, "DER", "PrivateKeyInfo", nullptr);
    unsigned char* data = nullptr;
    std::size_t size = 0;
    bytes out;
    if (BOOST_TEST(context != nullptr) &&
        BOOST_TEST(OSSL_ENCODER_to_data(context, &data, &size) == 1)) {
        out.assign(data, data + size);
    }
    OPENSSL_free(data);
    OSSL_ENCODER_CTX_free(context);
    return out;
}

bytes openssl_spki(EVP_PKEY const* key) {
    int const size = i2d_PUBKEY(key, nullptr);
    if (!BOOST_TEST(size > 0)) {
        return {};
    }
    bytes out(static_cast<std::size_t>(size));
    unsigned char* cursor = out.data();
    BOOST_TEST_EQ(i2d_PUBKEY(key, &cursor), size);
    return out;
}

// OpenSSL's PEM of a key: its SPKI with PEM_write_bio_PUBKEY, or its PKCS#8 with
// PEM_write_bio_PrivateKey (no cipher), each in the key's current point form.
std::string openssl_pem(EVP_PKEY const* key, bool private_key) {
    BIO* bio = BIO_new(BIO_s_mem());
    std::string out;
    if (BOOST_TEST(bio != nullptr) &&
        BOOST_TEST((private_key
                        ? PEM_write_bio_PrivateKey(bio, key, nullptr, nullptr, 0, nullptr, nullptr)
                        : PEM_write_bio_PUBKEY(bio, key)) == 1)) {
        char* data = nullptr;
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast): OpenSSL's macro casts
        long const size = BIO_get_mem_data(bio, &data);
        if (BOOST_TEST(size > 0)) {
            out.assign(data, static_cast<std::size_t>(size));
        }
    }
    BIO_free(bio);
    return out;
}

// webcpp's SPKI read by OpenSSL is the key it came from.
void openssl_reads_spki(EVP_PKEY const* key, bytes const& encoding) {
    unsigned char const* cursor = encoding.data();
    EVP_PKEY* read = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(encoding.size()));
    BOOST_TEST(read != nullptr && EVP_PKEY_eq(read, key) == 1);
    BOOST_TEST(cursor == encoding.data() + encoding.size());
    EVP_PKEY_free(read);
}

// OpenSSL's key in its default uncompressed form: webcpp decodes its PKCS#8 and SPKI and encodes
// the same bytes by default, and OpenSSL reads webcpp's encodings back to the same key; OpenSSL's
// PEM text is crypto's, character for character, both ways.
void openssl_default_form(EVP_PKEY const* key) {
    auto const private_encoding = openssl_pkcs8(key);
    auto const uncompressed = openssl_spki(key);
    BOOST_TEST_EQ(private_encoding.size(), 135U);
    BOOST_TEST_EQ(uncompressed.size(), 88U);
    auto const pair = crypto::decode<keypair>(formats::pkcs8, private_encoding);
    auto const from_uncompressed = crypto::decode<public_key>(formats::spki, uncompressed);
    if (!BOOST_TEST(pair.has_value()) || !BOOST_TEST(from_uncompressed.has_value())) {
        return;
    }
    auto const mine = encoded_bytes(formats::pkcs8, *pair);
    BOOST_TEST(mine == private_encoding);
    BOOST_TEST(encoded_bytes(formats::spki, *from_uncompressed) == uncompressed);
    BOOST_TEST(public_of(*pair) == *from_uncompressed);
    unsigned char const* cursor = mine.data();
    EVP_PKEY* read = d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(mine.size()));
    BOOST_TEST(read != nullptr && EVP_PKEY_eq(read, key) == 1);
    BOOST_TEST(read != nullptr && openssl_pkcs8(read) == private_encoding);
    EVP_PKEY_free(read);
    openssl_reads_spki(key, encoded_bytes(formats::spki, *from_uncompressed));
    openssl_reads_spki(key, encoded_bytes(formats::spki(formats::compressed), *from_uncompressed));
    auto const public_text = openssl_pem(key, false);
    BOOST_TEST_EQ(
        public_text,
        std::string(crypto::encode(formats::pem(formats::spki), *from_uncompressed)->view()));
    auto const from_text = crypto::decode<public_key>(formats::pem(formats::spki), public_text);
    BOOST_TEST(from_text.has_value() && *from_text == *from_uncompressed);
    auto const private_text = openssl_pem(key, true);
    BOOST_TEST(private_text ==
               std::string(crypto::encode(formats::pem(formats::pkcs8), *pair)->view()));
    auto const from_private_text =
        crypto::decode<keypair>(formats::pem(formats::pkcs8), private_text);
    BOOST_TEST(from_private_text.has_value() &&
               encoded_bytes(formats::pkcs8, *from_private_text) == private_encoding);
}

// The same key set to the compressed form: webcpp decodes OpenSSL's compressed SPKI by default
// and encodes the same bytes in spki(compressed); OpenSSL now writes the compressed point into
// ECPrivateKey's [1] too, 102 bytes, which webcpp refuses.
void openssl_compressed_form(EVP_PKEY* key) {
    BOOST_TEST(EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                              "compressed") == 1);
    auto const compressed = openssl_spki(key);
    BOOST_TEST_EQ(compressed.size(), 56U);
    auto const from_compressed = crypto::decode<public_key>(formats::spki, compressed);
    if (BOOST_TEST(from_compressed.has_value())) {
        BOOST_TEST(encoded_bytes(formats::spki(formats::compressed), *from_compressed) ==
                   compressed);
        openssl_reads_spki(key, encoded_bytes(formats::spki, *from_compressed));
        BOOST_TEST_EQ(openssl_pem(key, false),
                      std::string(crypto::encode(formats::pem(formats::spki(formats::compressed)),
                                                 *from_compressed)
                                      ->view()));
    }
    auto const compressed_private = openssl_pkcs8(key);
    BOOST_TEST_EQ(compressed_private.size(), 102U);
    auto const refused = crypto::decode<keypair>(formats::pkcs8, compressed_private);
    BOOST_TEST(refused.has_error() && refused.error() == error::invalid_encoding);
}

// 64 keys OpenSSL makes, in both forms; OpenSSL's error queue is left empty.
void openssl_oracle() {
    for (int round = 0; round < 64; ++round) {
        EVP_PKEY* key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "secp256k1");
        if (!BOOST_TEST(key != nullptr)) {
            break;
        }
        openssl_default_form(key);
        openssl_compressed_form(key);
        EVP_PKEY_free(key);
    }
    BOOST_TEST_EQ(ERR_peek_error(), 0UL);
}
#endif

}  // namespace

int main() {
    constants();
    bounds();
    refused_pairs();
    every_form();
    default_forms_take_both();
    xonly_forms();
    round_trips();
    malformed();
    key_pair_raw();
    pem_variants();
    crypto::test::check_pem_payload_refused<public_key, keypair>();
    der_refusals();
    moved_from_key_pair();
    decode_into_arena();
    arena_refusals();
    resource_member_bounds();
#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
    pem_pkcs8_throwing_resource();
#endif
    wycheproof_ecdh_spki();
    wycheproof_ecdsa_keys();
#ifdef WEBCPP_TEST_OPENSSL_ORACLE
    openssl_oracle();
#endif
    return test::exit_status(boost::report_errors());
}
