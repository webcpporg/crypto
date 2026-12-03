// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// OpenSSL, through its C API, as an outside oracle of P-256 on BearSSL, natively and on wasip2
// and wasip3 (OpenSSL is linked in this test alone). From a printed seed, 200 cases of each:
//
// - Signatures: a random scalar made into our key pair and into OpenSSL's EVP_PKEY (from the
//   scalar, its public point d * G computed by OpenSSL's EC_POINT_mul, then OSSL_PARAM_BLD and
//   EVP_PKEY_fromdata), OpenSSL's point equal to ours; a random 32-byte digest; OpenSSL signs it
//   with RFC 6979's nonce over SHA-256 (the parameters `nonce-type` 1 and `digest` "SHA256",
//   OpenSSL 3.2 and later), and its DER signature through codecs::decode of formats::der, made low
//   S by low_s, equals the bytes of sign(ecdsa_sha256, prehashed{digest}), which signs low S;
//   OpenSSL verifies codecs::encode(formats::der, ...) of ours, and crypto::verify accepts
//   OpenSSL's as it signed it, high S or low.
// - ECDH: two random key pairs; EVP_PKEY_derive of the first with the second's public key equals
//   agree.
// - Formats: OpenSSL's compressed point (EC_POINT_point2oct, POINT_CONVERSION_COMPRESSED) is
//   compressed() and raw(compressed) of ours, decodes with raw to the key, and ours decodes in
//   OpenSSL (EC_POINT_oct2point) to its point; OpenSSL's i2d_PUBKEY, uncompressed and compressed
//   (the key's conversion form set to "compressed"), its PrivateKeyInfo (an OSSL_ENCODER, DER) and
//   their PEM (PEM_write_bio_PUBKEY, PEM_write_bio_PrivateKey) decode with spki, spki(compressed),
//   pkcs8, pem(spki) and pem(pkcs8) and encode again to the same bytes; ours load in OpenSSL
//   (d2i_PUBKEY, d2i_AutoPrivateKey, PEM_read_bio_PUBKEY, PEM_read_bio_PrivateKey) to the same key,
//   its public point by EVP_PKEY_eq and its scalar compared on its own, since EVP_PKEY_eq compares
//   the public components alone.
//
// A case agrees when every check of it holds. The program prints `oracle ok <n>`, the cases that
// agree, and passes when n is 600 and OpenSSL's error queue is empty at the end. Then OpenSSL
// decodes the compressed points crypto decodes and refuses the ones it refuses, with the same
// point: Wycheproof's ecdh_secp256r1_ecpoint_test.json's eight (tcId 2 the compressed form of
// tcId 1's point, the seven others no point), and Review Focus 2's four (x not below p, x^3 -
// 3x + b no square, prefix 02 or 03 with 65 bytes, 04 with 33), on BearSSL's square root and
// OpenSSL's own decompression.

#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/test/exit_status.hpp>

#include "support/hex.hpp"
#include "support/p256_data.hpp"
#include "support/test_data.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/json.hpp>
#include <boost/system/error_code.hpp>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace crypto = webcpp::crypto;
namespace codecs = webcpp::codecs;
namespace formats = webcpp::crypto::formats;
namespace p256 = webcpp::crypto::curves::p256;
namespace test = webcpp::test;

namespace {

// The cases per group, and the seed that makes a failure reproducible.
constexpr std::size_t cases = 200;
constexpr std::uint64_t generator_seed = 0x5032353673736cULL;

using bytes = std::vector<std::uint8_t>;
using scalar_bytes = std::array<std::uint8_t, p256::secret_key_size>;

// The size of the compressed point, raw(compressed)'s.
constexpr std::size_t compressed_size =
    formats::max_encoded_size<formats::raw_t<formats::compressed_t>, p256::public_key>;

/** Frees an EVP_PKEY. */
struct pkey_free {
    void operator()(EVP_PKEY* key) const noexcept { EVP_PKEY_free(key); }
};

/** Frees an EVP_PKEY_CTX. */
struct pkey_ctx_free {
    void operator()(EVP_PKEY_CTX* context) const noexcept { EVP_PKEY_CTX_free(context); }
};

/** Frees a BIGNUM that held a secret, clearing it. */
struct bn_free {
    void operator()(BIGNUM* number) const noexcept { BN_clear_free(number); }
};

/** Frees an OSSL_PARAM_BLD. */
struct param_bld_free {
    void operator()(OSSL_PARAM_BLD* builder) const noexcept { OSSL_PARAM_BLD_free(builder); }
};

/** Frees an OSSL_PARAM array that a builder made. */
struct params_free {
    void operator()(OSSL_PARAM* params) const noexcept { OSSL_PARAM_free(params); }
};

/** Frees an OSSL_ENCODER_CTX. */
struct encoder_free {
    void operator()(OSSL_ENCODER_CTX* context) const noexcept { OSSL_ENCODER_CTX_free(context); }
};

/** Frees what OpenSSL allocated with OPENSSL_malloc. */
struct openssl_free {
    void operator()(unsigned char* data) const noexcept { OPENSSL_free(data); }
};

// OpenSSL's selection of a key's private and public parts, for fromdata and the encoder.
// NOLINTNEXTLINE(bugprone-signed-bitwise): OpenSSL's selection macro ORs signed flags
constexpr int keypair_selection = EVP_PKEY_KEYPAIR;

using pkey_ptr = std::unique_ptr<EVP_PKEY, pkey_free>;
using pkey_ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free>;

/** A scalar our key pair takes: 32 bytes of the seeded generator, drawn again until 0 < d < n. */
scalar_bytes drawn_scalar(std::mt19937_64& generator) {
    for (;;) {
        scalar_bytes scalar{};
        for (auto& b : scalar) {
            b = static_cast<std::uint8_t>(generator() & 0xffU);
        }
        if (p256::keypair::from_secret(scalar)) {
            return scalar;
        }
    }
}

/** 32 bytes of the seeded generator: a digest. */
std::array<std::uint8_t, p256::digest_size> drawn_digest(std::mt19937_64& generator) {
    std::array<std::uint8_t, p256::digest_size> digest{};
    for (auto& b : digest) {
        b = static_cast<std::uint8_t>(generator() & 0xffU);
    }
    return digest;
}

/** Frees an EC_GROUP. */
struct group_free {
    void operator()(EC_GROUP* group) const noexcept { EC_GROUP_free(group); }
};

/** Frees an EC_POINT. */
struct point_free {
    void operator()(EC_POINT* point) const noexcept { EC_POINT_free(point); }
};

/**
 * OpenSSL's P-256 key from a scalar: OpenSSL computes its public point d * G itself (EC_POINT_mul,
 * since EVP_PKEY_fromdata does not compute it from the private key), and the key takes both.
 */
pkey_ptr openssl_key(std::span<std::uint8_t const, p256::secret_key_size> scalar) {
    std::unique_ptr<BIGNUM, bn_free> const number{
        BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), nullptr)};
    std::unique_ptr<EC_GROUP, group_free> const group{
        EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)};
    std::unique_ptr<EC_POINT, point_free> const point{group ? EC_POINT_new(group.get()) : nullptr};
    std::array<unsigned char, p256::public_key_size> encoded{};
    if (!number || !point ||
        EC_POINT_mul(group.get(), point.get(), number.get(), nullptr, nullptr, nullptr) != 1 ||
        EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED, encoded.data(),
                           encoded.size(), nullptr) != encoded.size()) {
        return {};
    }
    std::unique_ptr<OSSL_PARAM_BLD, param_bld_free> const builder{OSSL_PARAM_BLD_new()};
    if (!builder ||
        OSSL_PARAM_BLD_push_utf8_string(builder.get(), OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) !=
            1 ||
        OSSL_PARAM_BLD_push_BN(builder.get(), OSSL_PKEY_PARAM_PRIV_KEY, number.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(builder.get(), OSSL_PKEY_PARAM_PUB_KEY, encoded.data(),
                                         encoded.size()) != 1) {
        return {};
    }
    std::unique_ptr<OSSL_PARAM, params_free> const params{OSSL_PARAM_BLD_to_param(builder.get())};
    pkey_ctx_ptr const context{EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr)};
    EVP_PKEY* key = nullptr;
    if (!params || !context || EVP_PKEY_fromdata_init(context.get()) != 1 ||
        EVP_PKEY_fromdata(context.get(), &key, keypair_selection, params.get()) != 1) {
        return {};
    }
    return pkey_ptr{key};
}

/** OpenSSL's uncompressed public point of a key. */
bytes openssl_point(EVP_PKEY const* key) {
    bytes point(p256::public_key_size);
    std::size_t size = 0;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(),
                                        &size) != 1 ||
        size != point.size()) {
        return {};
    }
    return point;
}

/** OpenSSL's DER signature of a digest, its nonce RFC 6979's over SHA-256. */
bytes openssl_sign(EVP_PKEY* key, std::span<std::uint8_t const, p256::digest_size> digest) {
    pkey_ctx_ptr const context{EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr)};
    unsigned int nonce_type = 1;
    std::array<char, 7> digest_name{"SHA256"};
    std::array<OSSL_PARAM, 3> const params{
        OSSL_PARAM_construct_uint(OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest_name.data(), 0),
        OSSL_PARAM_construct_end(),
    };
    std::size_t size = 0;
    if (!context || EVP_PKEY_sign_init_ex(context.get(), params.data()) != 1 ||
        EVP_PKEY_sign(context.get(), nullptr, &size, digest.data(), digest.size()) != 1) {
        return {};
    }
    bytes der(size);
    if (EVP_PKEY_sign(context.get(), der.data(), &size, digest.data(), digest.size()) != 1) {
        return {};
    }
    der.resize(size);
    return der;
}

/** Whether OpenSSL verifies a DER signature of a digest. */
bool openssl_verifies(EVP_PKEY* key, std::span<std::uint8_t const> der,
                      std::span<std::uint8_t const, p256::digest_size> digest) {
    pkey_ctx_ptr const context{EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr)};
    return context && EVP_PKEY_verify_init(context.get()) == 1 &&
           EVP_PKEY_verify(context.get(), der.data(), der.size(), digest.data(), digest.size()) ==
               1;
}

/** OpenSSL's ECDH of a key with a peer's: the shared x. */
bytes openssl_derive(EVP_PKEY* key, EVP_PKEY* peer) {
    pkey_ctx_ptr const context{EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr)};
    std::size_t size = 0;
    if (!context || EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_derive_set_peer(context.get(), peer) != 1 ||
        EVP_PKEY_derive(context.get(), nullptr, &size) != 1) {
        return {};
    }
    bytes shared(size);
    if (EVP_PKEY_derive(context.get(), shared.data(), &size) != 1) {
        return {};
    }
    shared.resize(size);
    return shared;
}

/** OpenSSL's SPKI of a key, i2d_PUBKEY. */
bytes openssl_spki(EVP_PKEY const* key) {
    int const size = i2d_PUBKEY(key, nullptr);
    if (size <= 0) {
        return {};
    }
    bytes der(static_cast<std::size_t>(size));
    unsigned char* at = der.data();
    if (i2d_PUBKEY(key, &at) != size) {
        return {};
    }
    return der;
}

/** OpenSSL's PKCS#8 of a key, its encoder's DER PrivateKeyInfo. */
bytes openssl_pkcs8(EVP_PKEY const* key) {
    std::unique_ptr<OSSL_ENCODER_CTX, encoder_free> const encoder{
        OSSL_ENCODER_CTX_new_for_pkey(key, keypair_selection, "DER", "PrivateKeyInfo", nullptr)};
    unsigned char* data = nullptr;
    std::size_t size = 0;
    if (!encoder || OSSL_ENCODER_CTX_get_num_encoders(encoder.get()) == 0 ||
        OSSL_ENCODER_to_data(encoder.get(), &data, &size) != 1) {
        return {};
    }
    std::unique_ptr<unsigned char, openssl_free> const owned{data};
    return {data, data + size};
}

/** The key OpenSSL reads from an SPKI, the whole input consumed. */
pkey_ptr openssl_read_spki(std::span<std::uint8_t const> spki) {
    unsigned char const* at = spki.data();
    pkey_ptr key{d2i_PUBKEY(nullptr, &at, static_cast<long>(spki.size()))};
    return at == spki.data() + spki.size() ? std::move(key) : pkey_ptr{};
}

/** The key OpenSSL reads from a PKCS#8, the whole input consumed. */
pkey_ptr openssl_read_pkcs8(std::span<std::uint8_t const> pkcs8) {
    unsigned char const* at = pkcs8.data();
    pkey_ptr key{d2i_AutoPrivateKey(nullptr, &at, static_cast<long>(pkcs8.size()))};
    return at == pkcs8.data() + pkcs8.size() ? std::move(key) : pkey_ptr{};
}

/**
 * The scalar OpenSSL holds in a key, as 32 big-endian bytes in a `secret`: `EVP_PKEY_eq` compares
 * public components alone, so the scalar a PKCS#8 loads is compared on its own. OpenSSL's copy is
 * a BIGNUM freed with BN_clear_free.
 */
webcpp::secure::secret<p256::secret_key_size> openssl_scalar(EVP_PKEY const* key) {
    webcpp::secure::secret<p256::secret_key_size> scalar;
    BIGNUM* number = nullptr;
    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &number) != 1) {
        return scalar;
    }
    std::unique_ptr<BIGNUM, bn_free> const owned{number};
    auto const out = scalar.writable();
    if (BN_bn2binpad(owned.get(), out.data(), static_cast<int>(out.size())) !=
        static_cast<int>(out.size())) {
        std::ranges::fill(out, std::uint8_t{0});
    }
    return scalar;
}

template <std::size_t N>
bytes bytes_of(std::array<std::uint8_t, N> const& array) {
    return {array.begin(), array.end()};
}

/** One signature case: true when OpenSSL agrees with it. */
bool signature_case(std::mt19937_64& generator, std::size_t index) {
    auto const scalar = drawn_scalar(generator);
    auto const digest = drawn_digest(generator);
    auto const pair = p256::keypair::from_secret(scalar);
    auto const public_key = pair ? pair->public_key() : webcpp::crypto::error::backend_failure;
    auto const ours = pair ? pair->sign(webcpp::crypto::signing_schemes::ecdsa_sha256,
                                        webcpp::crypto::signing_schemes::prehashed{digest})
                           : webcpp::crypto::error::backend_failure;
    pkey_ptr const key = openssl_key(scalar);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(ours.has_value()) || !BOOST_TEST(key)) {
        return false;
    }
    bool const same_point =
        BOOST_TEST(openssl_point(key.get()) == bytes_of(public_key->uncompressed()));
    bytes const theirs_der = openssl_sign(key.get(), digest);
    auto const theirs = codecs::decode<p256::ecdsa_signature>(formats::der, theirs_der);
    auto const theirs_low = theirs ? theirs->low_s() : theirs;
    bool const same_signature =
        BOOST_TEST(theirs_low.has_value()) && BOOST_TEST(*theirs_low == *ours);
    std::array<std::uint8_t, formats::max_encoded_size<formats::der_t, p256::ecdsa_signature>>
        der{};
    auto const der_size = codecs::encode(formats::der, *ours, std::span(der));
    bool const openssl_verifies_ours =
        BOOST_TEST(der_size.has_value()) &&
        BOOST_TEST(openssl_verifies(key.get(), std::span(der).first(*der_size), digest));
    bool const we_verify_theirs =
        BOOST_TEST(theirs && webcpp::crypto::verify(
                                 webcpp::crypto::signing_schemes::ecdsa_sha256,
                                 webcpp::crypto::verification_policies::any_s, *theirs,
                                 webcpp::crypto::signing_schemes::prehashed{digest}, *public_key)
                                 .has_value());
    bool const agrees = same_point && same_signature && openssl_verifies_ours && we_verify_theirs;
    if (!agrees) {
        static_cast<void>(std::fprintf(stderr,
                                       "signature case %zu: OpenSSL disagrees: scalar %s, digest "
                                       "%s\n",
                                       index, test::to_hex(scalar).c_str(),
                                       test::to_hex(digest).c_str()));
    }
    return agrees;
}

/** One ECDH case: true when OpenSSL agrees with it. */
bool ecdh_case(std::mt19937_64& generator, std::size_t index) {
    auto const scalar = drawn_scalar(generator);
    auto const peer_scalar = drawn_scalar(generator);
    auto const pair = p256::keypair::from_secret(scalar);
    auto const peer = p256::keypair::from_secret(peer_scalar);
    auto const peer_public_key = peer ? peer->public_key() : webcpp::crypto::error::backend_failure;
    auto const shared = pair && peer_public_key ? pair->agree(*peer_public_key)
                                                : webcpp::crypto::error::backend_failure;
    pkey_ptr const key = openssl_key(scalar);
    pkey_ptr const peer_key = openssl_key(peer_scalar);
    if (!BOOST_TEST(shared.has_value()) || !BOOST_TEST(key) || !BOOST_TEST(peer_key)) {
        return false;
    }
    auto const ours = shared->bytes();
    bool const agrees =
        BOOST_TEST(openssl_derive(key.get(), peer_key.get()) == bytes(ours.begin(), ours.end()));
    if (!agrees) {
        static_cast<void>(std::fprintf(stderr, "ECDH case %zu: OpenSSL disagrees: scalars %s, %s\n",
                                       index, test::to_hex(scalar).c_str(),
                                       test::to_hex(peer_scalar).c_str()));
    }
    return agrees;
}

/** Frees a BIO. */
struct bio_free {
    void operator()(BIO* bio) const noexcept { BIO_free(bio); }
};

using bio_ptr = std::unique_ptr<BIO, bio_free>;

/** What a memory BIO holds, as a text. */
std::string bio_text(BIO* bio) {
    char* data = nullptr;
    // BIO_get_mem_data's own call, without the macro's C-style cast.
    long const size = BIO_ctrl(bio, BIO_CTRL_INFO, 0, static_cast<void*>(&data));
    return size > 0 ? std::string(data, static_cast<std::size_t>(size)) : std::string{};
}

/** OpenSSL's PEM of a key's SPKI, PEM_write_bio_PUBKEY. */
std::string openssl_public_pem(EVP_PKEY const* key) {
    bio_ptr const bio{BIO_new(BIO_s_mem())};
    if (!bio || PEM_write_bio_PUBKEY(bio.get(), key) != 1) {
        return {};
    }
    return bio_text(bio.get());
}

/** OpenSSL's PEM of a key's PKCS#8, PEM_write_bio_PrivateKey, unencrypted. */
std::string openssl_private_pem(EVP_PKEY const* key) {
    bio_ptr const bio{BIO_new(BIO_s_mem())};
    if (!bio ||
        PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        return {};
    }
    return bio_text(bio.get());
}

/** The key OpenSSL reads from a public PEM. */
pkey_ptr openssl_read_public_pem(std::string_view text) {
    bio_ptr const bio{BIO_new_mem_buf(text.data(), static_cast<int>(text.size()))};
    return pkey_ptr{bio ? PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr) : nullptr};
}

/** The key OpenSSL reads from a private PEM. */
pkey_ptr openssl_read_private_pem(std::string_view text) {
    bio_ptr const bio{BIO_new_mem_buf(text.data(), static_cast<int>(text.size()))};
    return pkey_ptr{bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr};
}

/**
 * OpenSSL's decoding of an encoded point, EC_POINT_oct2point, its compressed forms decompressed by
 * OpenSSL itself: the uncompressed point, or nothing when OpenSSL refuses it.
 */
bytes openssl_decoded_point(std::span<std::uint8_t const> encoded) {
    std::unique_ptr<EC_GROUP, group_free> const group{
        EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)};
    std::unique_ptr<EC_POINT, point_free> const point{group ? EC_POINT_new(group.get()) : nullptr};
    bytes uncompressed(p256::public_key_size);
    if (!point ||
        EC_POINT_oct2point(group.get(), point.get(), encoded.data(), encoded.size(), nullptr) !=
            1 ||
        EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED,
                           uncompressed.data(), uncompressed.size(),
                           nullptr) != uncompressed.size()) {
        // Its refusal raised errors: they are this call's, popped.
        ERR_clear_error();
        return {};
    }
    return uncompressed;
}

/** OpenSSL's compressed point of a key's public point. */
bytes openssl_compressed(EVP_PKEY const* key) {
    std::unique_ptr<EC_GROUP, group_free> const group{
        EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)};
    std::unique_ptr<EC_POINT, point_free> const point{group ? EC_POINT_new(group.get()) : nullptr};
    bytes const uncompressed = openssl_point(key);
    bytes compressed(compressed_size);
    if (!point ||
        EC_POINT_oct2point(group.get(), point.get(), uncompressed.data(), uncompressed.size(),
                           nullptr) != 1 ||
        EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_COMPRESSED, compressed.data(),
                           compressed.size(), nullptr) != compressed.size()) {
        return {};
    }
    return compressed;
}

/** OpenSSL's SPKI of a key whose point is written compressed, the key's conversion form set. */
bytes openssl_compressed_spki(EVP_PKEY* key) {
    if (EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                       "compressed") != 1) {
        return {};
    }
    bytes spki = openssl_spki(key);
    if (EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                       "uncompressed") != 1) {
        return {};
    }
    return spki;
}

/** The bytes of a crypto encoding, or nothing. */
template <class Format, class Value>
bytes ours(Format const& format, Value const& value) {
    auto const encoded = codecs::encode(format, value);
    if (!BOOST_TEST(encoded.has_value())) {
        return {};
    }
    bytes out;
    for (auto const element : encoded->view()) {
        out.push_back(static_cast<std::uint8_t>(element));
    }
    return out;
}

/** The compressed point both ways: OpenSSL's, ours, and each decoded by the other. */
bool compressed_agrees(EVP_PKEY const* key, p256::public_key const& public_key) {
    bytes const theirs = openssl_compressed(key);
    auto const own = public_key.compressed();
    auto const decoded = codecs::decode<p256::public_key>(formats::raw, theirs);
    return BOOST_TEST(theirs == bytes_of(own)) &&
           BOOST_TEST(ours(formats::raw(formats::compressed), public_key) == theirs) &&
           BOOST_TEST(decoded.has_value() && *decoded == public_key) &&
           BOOST_TEST(openssl_decoded_point(own) == bytes_of(public_key.uncompressed()));
}

/** OpenSSL's DER and PEM decode in crypto, and encode again to the same bytes. */
bool theirs_decode(EVP_PKEY* key) {
    bytes const their_spki = openssl_spki(key);
    bytes const their_compressed_spki = openssl_compressed_spki(key);
    bytes const their_pkcs8 = openssl_pkcs8(key);
    std::string const their_public_pem = openssl_public_pem(key);
    std::string const their_private_pem = openssl_private_pem(key);
    auto const from_spki = codecs::decode<p256::public_key>(formats::spki, their_spki);
    auto const from_compressed_spki =
        codecs::decode<p256::public_key>(formats::spki(formats::compressed), their_compressed_spki);
    auto const from_pkcs8 = codecs::decode<p256::keypair>(formats::pkcs8, their_pkcs8);
    auto const from_public_pem =
        codecs::decode<p256::public_key>(formats::pem(formats::spki), their_public_pem);
    auto const from_private_pem =
        codecs::decode<p256::keypair>(formats::pem(formats::pkcs8), their_private_pem);
    auto const text_of = [](bytes const& encoded) {
        return std::string(encoded.begin(), encoded.end());
    };
    return BOOST_TEST_EQ(their_compressed_spki.size(), 59U) &&
           BOOST_TEST(from_spki.has_value() && ours(formats::spki, *from_spki) == their_spki) &&
           BOOST_TEST(from_compressed_spki.has_value() &&
                      ours(formats::spki(formats::compressed), *from_compressed_spki) ==
                          their_compressed_spki) &&
           BOOST_TEST(from_pkcs8.has_value() && ours(formats::pkcs8, *from_pkcs8) == their_pkcs8) &&
           BOOST_TEST(from_public_pem.has_value() &&
                      text_of(ours(formats::pem(formats::spki), *from_public_pem)) ==
                          their_public_pem) &&
           BOOST_TEST(from_private_pem.has_value() &&
                      text_of(ours(formats::pem(formats::pkcs8), *from_private_pem)) ==
                          their_private_pem);
}

/** Ours load in OpenSSL to the same key: its public point by EVP_PKEY_eq, its scalar on its own. */
bool ours_load(EVP_PKEY const* key, p256::keypair const& pair, p256::public_key const& public_key,
               scalar_bytes const& scalar) {
    bytes const spki = ours(formats::spki, public_key);
    bytes const compressed_spki = ours(formats::spki(formats::compressed), public_key);
    bytes const pkcs8 = ours(formats::pkcs8, pair);
    bytes const public_pem = ours(formats::pem(formats::spki), public_key);
    bytes const private_pem = ours(formats::pem(formats::pkcs8), pair);
    pkey_ptr const from_spki = openssl_read_spki(spki);
    pkey_ptr const from_compressed_spki = openssl_read_spki(compressed_spki);
    pkey_ptr const from_pkcs8 = openssl_read_pkcs8(pkcs8);
    pkey_ptr const from_public_pem = openssl_read_public_pem(
        std::string_view(reinterpret_cast<char const*>(public_pem.data()), public_pem.size()));
    pkey_ptr const from_private_pem = openssl_read_private_pem(
        std::string_view(reinterpret_cast<char const*>(private_pem.data()), private_pem.size()));
    auto const same_scalar = [&scalar](pkey_ptr const& loaded) {
        if (!loaded) {
            return false;
        }
        auto const loaded_scalar = openssl_scalar(loaded.get());
        return webcpp::secure::constant_time_equal(loaded_scalar.bytes(), scalar);
    };
    return BOOST_TEST(from_spki && EVP_PKEY_eq(from_spki.get(), key) == 1) &&
           BOOST_TEST(from_compressed_spki && EVP_PKEY_eq(from_compressed_spki.get(), key) == 1) &&
           BOOST_TEST(from_public_pem && EVP_PKEY_eq(from_public_pem.get(), key) == 1) &&
           BOOST_TEST(from_pkcs8 && EVP_PKEY_eq(from_pkcs8.get(), key) == 1) &&
           BOOST_TEST(from_private_pem && EVP_PKEY_eq(from_private_pem.get(), key) == 1) &&
           BOOST_TEST(same_scalar(from_pkcs8)) && BOOST_TEST(same_scalar(from_private_pem));
}

/** One formats case: true when OpenSSL agrees with it. */
bool formats_case(std::mt19937_64& generator, std::size_t index) {
    auto const scalar = drawn_scalar(generator);
    auto const pair = p256::keypair::from_secret(scalar);
    auto const public_key = pair ? pair->public_key() : crypto::error::backend_failure;
    pkey_ptr const key = openssl_key(scalar);
    if (!BOOST_TEST(public_key.has_value()) || !BOOST_TEST(key)) {
        return false;
    }
    bool const agrees = compressed_agrees(key.get(), *public_key) && theirs_decode(key.get()) &&
                        ours_load(key.get(), *pair, *public_key, scalar);
    if (!agrees) {
        static_cast<void>(std::fprintf(stderr, "formats case %zu: OpenSSL disagrees: scalar %s\n",
                                       index, test::to_hex(scalar).c_str()));
    }
    return agrees;
}

/** The point crypto decodes from an encoded point, uncompressed, or nothing when it refuses it. */
bytes crypto_decoded_point(std::span<std::uint8_t const> encoded) {
    auto const decoded = codecs::decode<p256::public_key>(formats::raw, encoded);
    if (!decoded) {
        BOOST_TEST(decoded.error() == crypto::error::invalid_public_key);
        return {};
    }
    return bytes_of(decoded->uncompressed());
}

/** The text of a JSON string. */
std::string str(boost::json::value const& value) {
    return std::string(std::string_view(value.as_string()));
}

/**
 * Wycheproof's compressed points and Review Focus 2's four: crypto on BearSSL, its own square
 * root, and OpenSSL's decompression give the same point or both refuse (ruling F23).
 */
void compressed_points() {
    auto const document_text = test::read_file(std::string(WEBCPP_TEST_WYCHEPROOF) +
                                               "/testvectors_v1/ecdh_secp256r1_ecpoint_test.json");
    boost::system::error_code parse_error;
    auto const document = boost::json::parse(document_text, parse_error);
    if (!BOOST_TEST(!parse_error)) {
        return;
    }
    int decoded_by_both = 0;
    int refused_by_both = 0;
    for (auto const& group : document.at("testGroups").as_array()) {
        for (auto const& test_case : group.at("tests").as_array()) {
            auto const input = test::from_hex(str(test_case.at("public")));
            if (input.size() != compressed_size) {
                continue;
            }
            bytes const by_crypto = crypto_decoded_point(input);
            bytes const by_openssl = openssl_decoded_point(input);
            if (!BOOST_TEST(by_crypto == by_openssl)) {
                static_cast<void>(
                    std::fprintf(stderr, "ecpoint tcId %lld: OpenSSL disagrees\n",
                                 static_cast<long long>(test_case.at("tcId").as_int64())));
            }
            ++(by_crypto.empty() ? refused_by_both : decoded_by_both);
        }
    }
    BOOST_TEST_EQ(decoded_by_both, 1);
    BOOST_TEST_EQ(refused_by_both, 7);
}

/**
 * Review Focus 2's four compressed points that are no point (x not below p, x^3 - 3x + b no
 * square, prefix 02 with 65 bytes, 04 with 33) refused by both, and both parities of the RFC's x
 * decoded by both to the same point.
 */
void points_that_are_none() {
    namespace data = webcpp::test::p256;
    auto const with_prefix = [](std::uint8_t prefix, std::span<std::uint8_t const> rest) {
        bytes out{prefix};
        out.insert(out.end(), rest.begin(), rest.end());
        return out;
    };
    bytes x_one(32);
    x_one.back() = 1;
    auto const x_not_below_p = with_prefix(0x02, data::field_prime);
    auto const no_square = with_prefix(0x03, x_one);
    auto const long_compressed = with_prefix(0x02, std::span(data::rfc6979_public).subspan(1));
    auto const short_uncompressed =
        with_prefix(0x04, std::span(data::rfc6979_public).subspan(1, 32));
    for (auto const& point : {x_not_below_p, no_square, long_compressed, short_uncompressed}) {
        BOOST_TEST(crypto_decoded_point(point).empty());
        BOOST_TEST(openssl_decoded_point(point).empty());
    }
    // Both parities of the RFC's x, through both.
    for (std::uint8_t const prefix : {std::uint8_t{0x02}, std::uint8_t{0x03}}) {
        auto const point = with_prefix(prefix, std::span(data::rfc6979_public).subspan(1, 32));
        bytes const by_crypto = crypto_decoded_point(point);
        BOOST_TEST(!by_crypto.empty() && by_crypto == openssl_decoded_point(point));
    }
}

}  // namespace

int main() {
    std::printf("p256 openssl oracle: seed %llu, %s\n",
                static_cast<unsigned long long>(generator_seed), OpenSSL_version(OPENSSL_VERSION));
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    std::mt19937_64 generator(generator_seed);
    std::size_t agreed = 0;
    for (std::size_t i = 0; i < cases; ++i) {
        agreed += signature_case(generator, i) ? 1 : 0;
    }
    for (std::size_t i = 0; i < cases; ++i) {
        agreed += ecdh_case(generator, i) ? 1 : 0;
    }
    for (std::size_t i = 0; i < cases; ++i) {
        agreed += formats_case(generator, i) ? 1 : 0;
    }
    std::printf("oracle ok %zu\n", agreed);
    BOOST_TEST_EQ(agreed, 3 * cases);
    compressed_points();
    points_that_are_none();
    // OpenSSL's error queue holds nothing of this program's calls.
    BOOST_TEST_EQ(ERR_peek_error(), 0UL);
    return test::exit_status(boost::report_errors());
}
