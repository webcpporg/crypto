// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 secp256k1's formats on libsecp256k1, registered into webcpp::codecs (design D4, D5, D6, D11,
 D12): a public key's `formats::raw`, SEC 1's uncompressed point, 65 bytes, or with
 `formats::compressed` its compressed point, 33 bytes, Bitcoin's, and with `formats::xonly` its
 BIP340 x-only key, 32 bytes, to encode only (an x-only key decodes into an `xonly_public_key`);
 `formats::spki`, RFC 5480's SPKI with the secp256k1 OID, 88 bytes around the uncompressed point,
 which OpenSSL's `i2d_PUBKEY` and node write, or 56 around the compressed one; an x-only key's
 `formats::raw`, its 32 bytes, BIP340's lift of x; a key pair's `formats::raw`, its secret key,
 and `formats::pkcs8`, RFC 5208 around RFC 5915's ECPrivateKey with its uncompressed public key
 and no parameters, 135 bytes, as OpenSSL writes it, both secret; `formats::pem` of either DER,
 through codecs' `basic_armor`, its label in its type; an ECDSA signature's `formats::raw`, r then
 s, 64 bytes, and `formats::der`, strict DER (BIP66), 8 to 72 bytes, through libsecp256k1's own
 encoder and parser; and the recoverable signature's and the BIP340 signature's `formats::raw`, 65
 and 64 bytes. Each is a `codecs::value_codec`, which codecs' verbs, `codecs::encode` and
 `codecs::decode`, and the types' members `encode` and `decode`, defined here, call.

 Each decoder accepts exactly what its encoder writes (design D30); a format named without a point
 form decodes both forms, so that an SPKI stored compressed, the former default, still decodes
 (design R1). A key pair decoded takes its signing context from `std::pmr::get_default_resource()`,
 as `basic_keypair::from_secret` without a resource does, and its decodes are not `noexcept`: that
 resource's allocation may throw. `basic_keypair::decode(format, input, memory_resource)`, defined
 here too, takes it from the caller's resource instead, through the same detail decode as the value
 codec's (design R2).

 @see "Keys in files: SPKI, PKCS#8 and PEM", in the guide's secp256k1 chapter.
*/
#ifndef WEBCPP_CRYPTO_CURVES_SECP256K1_FORMATS_HPP
#define WEBCPP_CRYPTO_CURVES_SECP256K1_FORMATS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory_resource>
#include <ranges>
#include <span>
#include <string_view>
#include <type_traits>

namespace webcpp::crypto::detail {

/**
 * RFC 5480's SPKI before an uncompressed secp256k1 point: the SEQUENCE, the AlgorithmIdentifier
 * (id-ecPublicKey 1.2.840.10045.2.1, secp256k1 1.3.132.0.10), then a BIT STRING of 66 bytes whose
 * first, the unused bits, is 0.
 */
inline constexpr std::array<std::uint8_t, 23> secp256k1_spki_uncompressed_prefix{
    0x30, 0x56,                                            // SEQUENCE, 86 bytes
    0x30, 0x10,                                            // AlgorithmIdentifier, 16 bytes
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,  // id-ecPublicKey
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a,              // secp256k1
    0x03, 0x42, 0x00,                                      // BIT STRING, 66 bytes, no unused bits
};

/**
 * RFC 5480's SPKI before a compressed secp256k1 point: the uncompressed prefix's
 * AlgorithmIdentifier, the outer SEQUENCE of 54 bytes and a BIT STRING of 34.
 */
inline constexpr std::array<std::uint8_t, 23> secp256k1_spki_compressed_prefix{
    0x30, 0x36,                                            // SEQUENCE, 54 bytes
    0x30, 0x10,                                            // AlgorithmIdentifier, 16 bytes
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,  // id-ecPublicKey
    0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a,              // secp256k1
    0x03, 0x22, 0x00,                                      // BIT STRING, 34 bytes, no unused bits
};

/**
 * PKCS#8 before the secret, in OpenSSL's form: version 0, the AlgorithmIdentifier as the SPKI's,
 * and an OCTET STRING holding RFC 5915's ECPrivateKey (version 1, then its 32-byte OCTET STRING),
 * with no [0] parameters.
 */
inline constexpr std::array<std::uint8_t, 33> secp256k1_pkcs8_prefix{
    0x30, 0x81, 0x84, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x0a, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
};

/** PKCS#8 between the secret and the uncompressed public point: ECPrivateKey's [1] BIT STRING. */
inline constexpr std::array<std::uint8_t, 5> secp256k1_pkcs8_infix{0xa1, 0x44, 0x03, 0x42, 0x00};

/** The size of a secp256k1 point, uncompressed. */
inline constexpr std::size_t secp256k1_uncompressed_size =
    curves::secp256k1::point_size<curves::secp256k1::point_form::uncompressed>;

/** The size of a secp256k1 point, compressed. */
inline constexpr std::size_t secp256k1_compressed_size =
    curves::secp256k1::point_size<curves::secp256k1::point_form::compressed>;

/** The size of secp256k1's SPKI around the uncompressed point. */
inline constexpr std::size_t secp256k1_spki_size =
    secp256k1_spki_uncompressed_prefix.size() + secp256k1_uncompressed_size;

/** The size of secp256k1's SPKI around the compressed point. */
inline constexpr std::size_t secp256k1_spki_compressed_size =
    secp256k1_spki_compressed_prefix.size() + secp256k1_compressed_size;

/** The size of secp256k1's PKCS#8: the prefix, the secret, the infix and the public point. */
inline constexpr std::size_t secp256k1_pkcs8_size =
    secp256k1_pkcs8_prefix.size() + curves::secp256k1::keypair::secret_key_size +
    secp256k1_pkcs8_infix.size() + secp256k1_uncompressed_size;

static_assert(secp256k1_spki_size == 88 && secp256k1_spki_compressed_size == 56 &&
              secp256k1_pkcs8_size == 135);

/**
 * The point form a secp256k1 value codec of `raw` or `spki` writes and reads as SEC 1 bytes: the
 * default and `uncompressed_t` the uncompressed point, `compressed_t` the compressed one.
 *
 * @tparam Form The point form.
 */
template <class Form>
inline constexpr bool secp256k1_point_form_v =
    std::is_same_v<Form, formats::default_form_t> || std::is_same_v<Form, formats::compressed_t> ||
    std::is_same_v<Form, formats::uncompressed_t>;

/**
 * The form an x-only key's `raw` takes: the default and `xonly_t`, its 32 bytes either way.
 *
 * @tparam Form The point form.
 */
template <class Form>
inline constexpr bool secp256k1_xonly_form_v =
    std::is_same_v<Form, formats::default_form_t> || std::is_same_v<Form, formats::xonly_t>;

/**
 * The size of a DER INTEGER's content for a big-endian unsigned number: its significant bytes,
 * one at least, and a leading zero when the top bit of the first is set, as DER's minimal two's
 * complement has it.
 *
 * @param number_bytes The number, big-endian.
 * @return The content's size, 1 to 33.
 */
[[nodiscard]] constexpr std::size_t secp256k1_der_integer_size(
    std::span<std::uint8_t const, 32> number_bytes) noexcept {
    std::size_t first_significant = 0;
    while (first_significant + 1 < number_bytes.size() && number_bytes[first_significant] == 0) {
        ++first_significant;
    }
    std::size_t const significant_size = number_bytes.size() - first_significant;
    return significant_size + ((number_bytes[first_significant] & 0x80U) != 0 ? 1 : 0);
}

/**
 * The exact size of a signature's strict DER: the SEQUENCE's tag and length, then each INTEGER's
 * tag, length and content, 6 + len(r) + len(s), 8 to 72.
 *
 * @param signature_bytes r then s, big-endian.
 * @return The size.
 */
[[nodiscard]] constexpr std::size_t secp256k1_der_size_of(
    std::span<std::uint8_t const, 64> signature_bytes) noexcept {
    return 6 + secp256k1_der_integer_size(signature_bytes.first<32>()) +
           secp256k1_der_integer_size(signature_bytes.last<32>());
}

/**
 * The longest strict DER of a secp256k1 ECDSA signature: `secp256k1_der_size_of` of an r and an s
 * of 32 significant bytes whose top bit is set, each INTEGER then 33 bytes with its leading zero,
 * 2 + 2 * (2 + 33).
 */
inline constexpr std::size_t secp256k1_der_size = [] {
    std::array<std::uint8_t, 64> top_bits_set{};
    top_bits_set.fill(0x80);
    return secp256k1_der_size_of(top_bits_set);
}();

static_assert(secp256k1_der_size == 72);

/**
 * The key pair of a secret key, its signing context from `memory_resource`: the decode of a key
 * pair's `formats::raw`, which its value codec runs with `std::pmr::get_default_resource()` and
 * `basic_keypair::decode` with a resource with the caller's (design R2), one implementation.
 *
 * @tparam Backend The key pair's backend.
 * @param input_bytes The secret key.
 * @param memory_resource The resource of the signing context; it must outlive the key pair.
 * @return The key pair; `from_secret`'s errors. A failed allocation is the resource's to report.
 */
template <class Backend>
[[nodiscard]] boost::system::result<curves::secp256k1::basic_keypair<Backend>>
secp256k1_keypair_of_raw(std::span<std::uint8_t const> input_bytes,
                         std::pmr::memory_resource* memory_resource) {
    secure::timing_guard const timing_scope;
    return curves::secp256k1::basic_keypair<Backend>::from_secret(input_bytes, memory_resource);
}

/**
 * Whether `Format` is `formats::pem(formats::pkcs8)`, its intermediate's allocator whichever: the
 * PEM `basic_keypair::decode` with a resource decodes through its armor.
 *
 * @tparam Format The format's type.
 */
template <class Format>
inline constexpr bool secp256k1_pem_pkcs8_v = false;

/** codecs' armor with PKCS#8's label in its type over `formats::pkcs8`. */
template <class Allocator>
inline constexpr bool secp256k1_pem_pkcs8_v<codecs::over<
    codecs::formats::basic_armor<pem_label<formats::pkcs8_t>>, formats::pkcs8_t, Allocator>> = true;

/**
 * Whether `Input` is a text a PEM decodes from, as codecs takes one: a type that converts to
 * `std::string_view`, or a contiguous sized range of `char` (`std::span<char const>`,
 * `std::vector<char>`).
 *
 * @tparam Input The input's type.
 */
template <class Input>
inline constexpr bool secp256k1_pem_text_v =
    std::is_convertible_v<Input const&, std::string_view> ||
    (std::ranges::contiguous_range<Input const&> && std::ranges::sized_range<Input const&> &&
     std::is_same_v<std::remove_cv_t<std::ranges::range_value_t<Input const&>>, char>);

/**
 * Whether `basic_keypair::decode` with a resource takes `Format`: `formats::raw`,
 * `formats::pkcs8` or `formats::pem(formats::pkcs8)`, the formats whose detail decode takes the
 * resource. A composition codecs converts, as `codecs::over{codecs::formats::base64,
 * formats::pkcs8}`, is not one of them.
 *
 * @tparam Format The format's type.
 */
template <class Format>
inline constexpr bool secp256k1_resource_format_v =
    std::is_same_v<Format, formats::raw_t<>> || std::is_same_v<Format, formats::pkcs8_t> ||
    secp256k1_pem_pkcs8_v<Format>;

/**
 * The key pair of a PKCS#8 that is exactly what a key pair's `formats::pkcs8` writes for its
 * secret, its signing context from `memory_resource`: the decode of `formats::pkcs8`, which its
 * value codec runs with `std::pmr::get_default_resource()` and `basic_keypair::decode` with a
 * resource with the caller's (design R2), one implementation. The secret it reads is copied into a
 * `secure::secret`, wiped when it goes, on every path, an exception's included.
 *
 * @tparam Backend The key pair's backend.
 * @param input_bytes The DER, exactly: nothing may follow it.
 * @param memory_resource The resource of the signing context; it must outlive the key pair.
 * @return The key pair; `invalid_encoding` for any other bytes (another version, another curve, no
 * public key, [0] parameters inside the ECPrivateKey, a compressed public key, a secret 0 or not
 * below n, a public key that is not the secret's); `entropy_unavailable` and `backend_failure` as
 * `from_secret` reports them. A failed allocation is the resource's to report.
 */
template <class Backend>
[[nodiscard]] boost::system::result<curves::secp256k1::basic_keypair<Backend>>
secp256k1_keypair_of_pkcs8(std::span<std::uint8_t const> input_bytes,
                           std::pmr::memory_resource* memory_resource) {
    using keypair_type = curves::secp256k1::basic_keypair<Backend>;
    secure::timing_guard const timing_scope;
    constexpr std::size_t prefix_size = secp256k1_pkcs8_prefix.size();
    constexpr std::size_t infix_at = prefix_size + keypair_type::secret_key_size;
    constexpr std::size_t point_at = infix_at + secp256k1_pkcs8_infix.size();
    if (input_bytes.size() != secp256k1_pkcs8_size) {
        return error::invalid_encoding;
    }
    // Whether the layout is the format's is public, since it is reported: marked so for the
    // constant-time checks, for an encoding read from a secret text (a PKCS#8's PEM), whose
    // fixed bytes carry the text's secrecy through its base64.
    // Not const: the branch reads it again after the mark (secure::declassify's tip).
    // NOLINTNEXTLINE(misc-const-correctness): see above
    bool layout_matches =
        secure::constant_time_equal(input_bytes.first(prefix_size), secp256k1_pkcs8_prefix) &&
        secure::constant_time_equal(input_bytes.subspan(infix_at, secp256k1_pkcs8_infix.size()),
                                    secp256k1_pkcs8_infix);
    secure::declassify(layout_matches);
    if (!layout_matches) {
        return error::invalid_encoding;
    }
    // The secret's copy is a secret, wiped when it goes, on every path.
    secure::secret<keypair_type::secret_key_size> secret_bytes;
    std::ranges::copy(input_bytes.subspan(prefix_size, keypair_type::secret_key_size),
                      secret_bytes.writable().begin());
    auto made_pair = keypair_type::from_secret(secret_bytes.bytes(), memory_resource);
    if (!made_pair) {
        if (made_pair.error() == error::invalid_secret_key) {
            return error::invalid_encoding;
        }
        return made_pair.error();
    }
    auto const public_point = made_pair.unsafe_value().public_key();
    if (!public_point) {
        return public_point.error();
    }
    // The point is d * G, computed from the secret; whether the input's is the same is public.
    // Not const: the branch reads it again after the mark (secure::declassify's tip).
    // NOLINTNEXTLINE(misc-const-correctness): see above
    bool is_same = secure::constant_time_equal(public_point.unsafe_value().uncompressed(),
                                               input_bytes.subspan(point_at));
    secure::declassify(is_same);
    if (!is_same) {
        return error::invalid_encoding;
    }
    return made_pair;
}

/**
 * A secp256k1 public key has `raw`, `spki` and `pem(spki)`.
 */
template <>
struct formats_of<curves::secp256k1::public_key> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pem_t<formats::spki_t<>>>;
};

/**
 * A secp256k1 public key's `raw` takes the uncompressed point, by default and named, the
 * compressed one, and, to encode only, the x-only key (design D4, D5).
 */
template <>
struct forms_of<formats::raw_t<>, curves::secp256k1::public_key> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::compressed_t, formats::uncompressed_t,
                           formats::xonly_t>;
};

/**
 * A secp256k1 public key's `spki` takes the SEC 1 forms of its `raw`; `pem(spki(form))` follows
 * it.
 */
template <>
struct forms_of<formats::spki_t<>, curves::secp256k1::public_key> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::compressed_t, formats::uncompressed_t>;
};

/**
 * `raw(xonly)` encodes a public key's x-only key; decoded, 32 bytes are an `xonly_public_key`
 * (design D3, ruling F14).
 */
template <>
inline constexpr refusal_reason
    decode_refusal_reason_v<formats::raw_t<formats::xonly_t>, curves::secp256k1::public_key> =
        refusal_reason::xonly_into_public_key;

/** A BIP340 x-only key has `raw` (design D12). */
template <>
struct formats_of<curves::secp256k1::xonly_public_key> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>>;
};

/** An x-only key's `raw` is its 32 bytes, by default and as `raw(xonly)`. */
template <>
struct forms_of<formats::raw_t<>, curves::secp256k1::xonly_public_key> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::xonly_t>;
};

/**
 * A secp256k1 key pair has `raw`, `pkcs8` and `pem(pkcs8)`, private formats each.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct formats_of<curves::secp256k1::basic_keypair<Backend>> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::pkcs8_t, formats::pem_t<formats::pkcs8_t>>;
};

/** A secp256k1 ECDSA signature has `raw`, r then s, and `der` (design D6). */
template <>
struct formats_of<curves::secp256k1::ecdsa_signature> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>, formats::der_t>;
};

/** A recoverable signature has `raw`, r, s and the recovery id. */
template <>
struct formats_of<curves::secp256k1::recoverable_signature> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>>;
};

/** A BIP340 signature has `raw`, its 64 bytes. */
template <>
struct formats_of<curves::secp256k1::schnorr_signature> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>>;
};

/** A BIP340 signature has no DER form: its 64 bytes are the signature (design D3). */
template <>
inline constexpr refusal_reason
    refusal_reason_v<formats::der_t, curves::secp256k1::schnorr_signature> =
        refusal_reason::no_der_ed25519_bip340;

/** A recoverable signature has no DER form (design D3). */
template <>
inline constexpr refusal_reason
    refusal_reason_v<formats::der_t, curves::secp256k1::recoverable_signature> =
        refusal_reason::no_der_recoverable;

}  // namespace webcpp::crypto::detail

namespace webcpp::codecs {

/**
 * A secp256k1 public key's `formats::raw` in a SEC 1 point form: the uncompressed point, 65 bytes,
 * by default and as `formats::uncompressed`, or the compressed point, 33 bytes, as
 * `formats::compressed`: `uncompressed()` and `compressed()` under the format's name. The decode
 * is `public_key::from_bytes`, with its errors: the default form takes the uncompressed and the
 * compressed point, a named form its own size alone, any other size being `invalid_public_key` as
 * `from_bytes` refuses it. Each call holds `secure::timing_guard`: libsecp256k1 serializes and
 * parses the point.
 *
 * @tparam Form The point form.
 */
template <class Form>
    requires(crypto::detail::secp256k1_point_form_v<Form>)
struct value_codec<crypto::formats::raw_t<Form>, crypto::curves::secp256k1::public_key> {
    /** The key's type. */
    using key_type = crypto::curves::secp256k1::public_key;
    /** Whether the form written is the compressed point. */
    static constexpr bool compressed_form = std::is_same_v<Form, crypto::formats::compressed_t>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The point's size, 65 bytes, or 33 compressed. */
    static constexpr std::size_t max_encoded_size =
        compressed_form ? crypto::detail::secp256k1_compressed_size
                        : crypto::detail::secp256k1_uncompressed_size;
    /** The decode takes at most the form's size: the default form's 65 bytes or 33. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 65, or 33 compressed.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<Form> const& /*format*/,
                                    key_type const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's point in the form.
     *
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 65, or 33 compressed; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<Form> const& /*format*/,
                                                    key_type const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (compressed_form) {
            return crypto::detail::write_encoding(key.compressed(), output_bytes);
        } else {
            return crypto::detail::write_encoding(key.uncompressed(), output_bytes);
        }
    }

    /**
     * The key of a point in the form, `from_bytes`.
     *
     * @param input_bytes The point.
     * @return The key; `invalid_public_key` for a size the form does not have and for every point
     * `from_bytes` refuses.
     */
    [[nodiscard]] static result<key_type> decode(
        crypto::formats::raw_t<Form> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!std::is_same_v<Form, crypto::formats::default_form_t>) {
            if (input_bytes.size() != max_encoded_size) {
                return crypto::error::invalid_public_key;
            }
        }
        return key_type::from_bytes(input_bytes);
    }
};

/**
 * A secp256k1 public key's `formats::raw(formats::xonly)`: its BIP340 x-only key's 32 bytes,
 * `xonly().bytes()` under the format's name, to encode only: 32 bytes decode into a
 * `curves::secp256k1::xonly_public_key`, and `codecs::decode` of this pair stops the build saying
 * so (design D3, D4). It holds `secure::timing_guard`: libsecp256k1 drops the parity of y.
 */
template <>
struct value_codec<crypto::formats::raw_t<crypto::formats::xonly_t>,
                   crypto::curves::secp256k1::public_key> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** x, 32 bytes. */
    static constexpr std::size_t max_encoded_size =
        crypto::curves::secp256k1::xonly_public_key::size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<crypto::formats::xonly_t> const& /*format*/,
        crypto::curves::secp256k1::public_key const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's x-only key.
     *
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 32; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<crypto::formats::xonly_t> const& /*format*/,
        crypto::curves::secp256k1::public_key const& key,
        std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        return crypto::detail::write_encoding(key.xonly().bytes(), output_bytes);
    }
};

/**
 * A secp256k1 public key's `formats::spki` in a SEC 1 point form: RFC 5480's SPKI, the secp256k1
 * OID around the uncompressed point, 88 bytes, by default and as `formats::uncompressed`, or around
 * the compressed point, 56 bytes, as `formats::compressed`. Each call holds `secure::timing_guard`.
 * The decode takes exactly the layout the form's encoder writes (the default form either layout, so
 * that an SPKI stored compressed decodes, design R1) and checks the point as `from_bytes` does; it
 * refuses any other bytes with `invalid_encoding`: another curve, explicit curve parameters, a long
 * form where DER has the short one, a hybrid point, a point off the curve, an x that is no point's.
 *
 * @tparam Form The point form.
 */
template <class Form>
    requires(crypto::detail::secp256k1_point_form_v<Form>)
struct value_codec<crypto::formats::spki_t<Form>, crypto::curves::secp256k1::public_key> {
    /** The key's type. */
    using key_type = crypto::curves::secp256k1::public_key;
    /** Whether the form written is the compressed point. */
    static constexpr bool compressed_form = std::is_same_v<Form, crypto::formats::compressed_t>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The SPKI's size, 88 bytes, or 56 compressed. */
    static constexpr std::size_t max_encoded_size =
        compressed_form ? crypto::detail::secp256k1_spki_compressed_size
                        : crypto::detail::secp256k1_spki_size;
    /** The decode takes at most the form's size: the default form's 88 bytes or 56. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 88, or 56 compressed.
     */
    static std::size_t encoded_size(crypto::formats::spki_t<Form> const& /*format*/,
                                    key_type const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's SPKI in the form.
     *
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 88, or 56 compressed; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::spki_t<Form> const& /*format*/,
                                                    key_type const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        if constexpr (compressed_form) {
            auto const write_cursor =
                std::ranges::copy(crypto::detail::secp256k1_spki_compressed_prefix,
                                  output_bytes.begin())
                    .out;
            std::ranges::copy(key.compressed(), write_cursor);
        } else {
            auto const write_cursor =
                std::ranges::copy(crypto::detail::secp256k1_spki_uncompressed_prefix,
                                  output_bytes.begin())
                    .out;
            std::ranges::copy(key.uncompressed(), write_cursor);
        }
        return max_encoded_size;
    }

    /**
     * The public key of an SPKI that is exactly what the form's encoder writes.
     *
     * @param input_bytes The DER, exactly: nothing may follow it.
     * @return The key; `invalid_encoding` for any other bytes.
     */
    [[nodiscard]] static result<key_type> decode(
        crypto::formats::spki_t<Form> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        constexpr bool takes_uncompressed = !compressed_form;
        constexpr bool takes_compressed = !std::is_same_v<Form, crypto::formats::uncompressed_t>;
        constexpr std::size_t prefix_size =
            crypto::detail::secp256k1_spki_uncompressed_prefix.size();
        static_assert(crypto::detail::secp256k1_spki_compressed_prefix.size() == prefix_size);
        bool layout_matches = false;
        if constexpr (takes_uncompressed) {
            if (input_bytes.size() == crypto::detail::secp256k1_spki_size) {
                layout_matches =
                    secure::constant_time_equal(input_bytes.first(prefix_size),
                                                crypto::detail::secp256k1_spki_uncompressed_prefix);
            }
        }
        if constexpr (takes_compressed) {
            if (input_bytes.size() == crypto::detail::secp256k1_spki_compressed_size) {
                layout_matches =
                    secure::constant_time_equal(input_bytes.first(prefix_size),
                                                crypto::detail::secp256k1_spki_compressed_prefix);
            }
        }
        if (!layout_matches) {
            return crypto::error::invalid_encoding;
        }
        // 33 bytes parse only with the prefix 02 or 03, and 65 only with 04.
        auto decoded_key = key_type::from_bytes(input_bytes.subspan(prefix_size));
        if (!decoded_key) {
            if (decoded_key.error() == crypto::error::invalid_public_key) {
                return crypto::error::invalid_encoding;
            }
            return decoded_key.error();
        }
        return decoded_key;
    }
};

/**
 * A BIP340 x-only key's `formats::raw`, by default and as `formats::raw(formats::xonly)`: its 32
 * bytes, `bytes()` and `xonly_public_key::from_bytes` (BIP340's lift of x, the point of even y)
 * under the format's name, with its errors: `invalid_public_key` for another size and for 32
 * bytes that are no point's x. Each call holds `secure::timing_guard`.
 *
 * @tparam Form The form, the default or `formats::xonly_t`.
 */
template <class Form>
    requires(crypto::detail::secp256k1_xonly_form_v<Form>)
struct value_codec<crypto::formats::raw_t<Form>, crypto::curves::secp256k1::xonly_public_key> {
    /** The key's type. */
    using key_type = crypto::curves::secp256k1::xonly_public_key;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** x, 32 bytes. */
    static constexpr std::size_t max_encoded_size = key_type::size;
    /** The decode takes the 32 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<Form> const& /*format*/,
                                    key_type const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's 32 bytes.
     *
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 32; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<Form> const& /*format*/,
                                                    key_type const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        return crypto::detail::write_encoding(key.bytes(), output_bytes);
    }

    /**
     * The x-only key of 32 bytes, `from_bytes`.
     *
     * @param input_bytes x.
     * @return The key; `invalid_public_key`.
     */
    [[nodiscard]] static result<key_type> decode(
        crypto::formats::raw_t<Form> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        return key_type::from_bytes(input_bytes);
    }
};

/**
 * A secp256k1 key pair's `formats::raw`: its secret key, `secret()` and `from_secret` under the
 * format's name (design R2), secret. Each call holds `secure::timing_guard`; the encode of a key
 * pair moved from is `invalid_state`, with nothing written, and the decode's errors are
 * `from_secret`'s (`invalid_key_size` for another size than 32 bytes, `invalid_secret_key` for a
 * secret 0 or not below n). The decode takes the key pair's signing context from
 * `std::pmr::get_default_resource()`, whose allocation may throw.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::secp256k1::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::secp256k1::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The secret key. */
    static constexpr bool secret = true;
    /** The secret key's 32 bytes. */
    static constexpr std::size_t max_encoded_size = keypair_type::secret_key_size;
    /** The decode takes the 32 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    keypair_type const& /*key_pair*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key pair's secret key.
     *
     * @param key_pair The key pair.
     * @param output_bytes The caller's output.
     * @return 32; `invalid_state` moved from; `output_too_small`; nothing is written on an error.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    keypair_type const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        // The value's fault before the size's, as codecs orders an encode's faults.
        auto const secret_bytes = key_pair.secret();
        if (!secret_bytes) {
            return secret_bytes.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the error was returned above.
        return crypto::detail::write_encoding(secret_bytes.unsafe_value().bytes(), output_bytes);
    }

    /**
     * The key pair of a secret key, `from_secret`, its context from the default resource
     * (`crypto::detail::secp256k1_keypair_of_raw`, which `basic_keypair::decode` with a resource
     * runs with the caller's).
     *
     * @param input_bytes The secret key.
     * @return The key pair; `invalid_key_size`; `invalid_secret_key`; `entropy_unavailable` and
     * `backend_failure` as `from_secret` reports them.
     */
    [[nodiscard]] static result<keypair_type> decode(crypto::formats::raw_t<> const& /*format*/,
                                                     std::span<std::uint8_t const> input_bytes) {
        secure::timing_guard const timing_scope;
        return crypto::detail::secp256k1_keypair_of_raw<Backend>(input_bytes,
                                                                 std::pmr::get_default_resource());
    }
};

/**
 * A secp256k1 key pair's `formats::pkcs8`: version 0, and RFC 5915's ECPrivateKey of version 1
 * with the uncompressed public key and no parameters inside, 135 bytes, the form OpenSSL writes,
 * secret. Each call holds `secure::timing_guard`; the encode of a key pair moved from is
 * `invalid_state`, with nothing written; the decode makes the key pair as `from_secret` makes it,
 * its context from `std::pmr::get_default_resource()`, refuses any other bytes with
 * `invalid_encoding` (another version, another curve, no public key, [0] parameters inside the
 * ECPrivateKey, a compressed public key, a secret 0 or not below n, a public key that is not the
 * secret's) and wipes the secret it read.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct value_codec<crypto::formats::pkcs8_t, crypto::curves::secp256k1::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::secp256k1::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A PKCS#8 holds the secret key. */
    static constexpr bool secret = true;
    /** The 135 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::secp256k1_pkcs8_size;
    /** The decode takes the 135 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 135.
     */
    static std::size_t encoded_size(crypto::formats::pkcs8_t const& /*format*/,
                                    keypair_type const& /*key_pair*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key pair's PKCS#8.
     *
     * @param key_pair The key pair.
     * @param output_bytes The caller's output.
     * @return 135; `invalid_state` moved from; `output_too_small`; nothing is written on an error.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::pkcs8_t const& /*format*/,
                                                    keypair_type const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        // The value's fault before the size's, as codecs orders an encode's faults.
        auto const public_point = key_pair.public_key();
        if (!public_point) {
            return public_point.error();
        }
        auto const secret_bytes = key_pair.secret();
        if (!secret_bytes) {
            return secret_bytes.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the errors were returned above.
        auto write_cursor =
            std::ranges::copy(crypto::detail::secp256k1_pkcs8_prefix, output_bytes.begin()).out;
        write_cursor = std::ranges::copy(secret_bytes.unsafe_value().bytes(), write_cursor).out;
        write_cursor = std::ranges::copy(crypto::detail::secp256k1_pkcs8_infix, write_cursor).out;
        std::ranges::copy(public_point.unsafe_value().uncompressed(), write_cursor);
        return max_encoded_size;
    }

    /**
     * The key pair of a PKCS#8 that is exactly what `encode` writes for its secret, its context
     * from the default resource (`crypto::detail::secp256k1_keypair_of_pkcs8`, which
     * `basic_keypair::decode` with a resource runs with the caller's).
     *
     * @param input_bytes The DER, exactly: nothing may follow it.
     * @return The key pair; `invalid_encoding`; `entropy_unavailable` and `backend_failure` as
     * `from_secret` reports them.
     */
    [[nodiscard]] static result<keypair_type> decode(crypto::formats::pkcs8_t const& /*format*/,
                                                     std::span<std::uint8_t const> input_bytes) {
        secure::timing_guard const timing_scope;
        return crypto::detail::secp256k1_keypair_of_pkcs8<Backend>(
            input_bytes, std::pmr::get_default_resource());
    }
};

/**
 * A secp256k1 ECDSA signature's `formats::raw`: its 64 bytes, r then s (libsecp256k1's compact
 * form). Its decode is `ecdsa_signature::from_bytes` under the format's name, which checks the size
 * alone: another size is `invalid_signature`. It calls no backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::secp256k1::ecdsa_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The signature's 64 bytes. */
    static constexpr std::size_t max_encoded_size =
        crypto::curves::secp256k1::ecdsa_signature::size;
    /** The decode takes the 64 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 64.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::ecdsa_signature const& /*signature*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the signature's bytes.
     *
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return 64; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::ecdsa_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::write_encoding(signature.bytes(), output_bytes);
    }

    /**
     * The signature of 64 bytes.
     *
     * @param input_bytes The bytes.
     * @return The signature; `invalid_signature` for another size.
     */
    [[nodiscard]] static result<crypto::curves::secp256k1::ecdsa_signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::secp256k1::ecdsa_signature::from_bytes(input_bytes);
    }
};

/**
 * A secp256k1 ECDSA signature's `formats::der`: strict DER (BIP66), the ECDSA-Sig-Value SEQUENCE of
 * two INTEGERs that Bitcoin's scripts and X.509 carry, 8 to 72 bytes, its exact size computed from
 * r and s before any write (design D6, R34), written by `secp256k1_ecdsa_signature_serialize_der`
 * and read by `secp256k1_ecdsa_signature_parse_der` with libsecp256k1's static context. Each call
 * holds `secure::timing_guard`, reads the canary and runs the self-test. The encode refuses r or s
 * 0 or not below n with `invalid_signature` before the output's size; the decode accepts only the
 * DER that encoding gives again.
 */
template <>
struct value_codec<crypto::formats::der_t, crypto::curves::secp256k1::ecdsa_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The longest strict DER, 72 bytes: r and s each of 33 bytes with their leading zero. */
    static constexpr std::size_t max_encoded_size = crypto::detail::secp256k1_der_size;
    /** The decode takes at most the longest strict DER. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's exact size, from r and s: 6 + len(r) + len(s), each len the minimal
     * big-endian length plus a leading zero when its top bit is set.
     *
     * @param signature The signature.
     * @return 8 to 72.
     */
    static std::size_t encoded_size(
        crypto::formats::der_t const& /*format*/,
        crypto::curves::secp256k1::ecdsa_signature const& signature) noexcept {
        return crypto::detail::secp256k1_der_size_of(
            std::span<std::uint8_t const, 64>(signature.bytes()));
    }

    /**
     * Writes the signature's strict DER.
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return The size written, `encoded_size`'s; `invalid_signature` when r or s is 0 or not
     * below n; `output_too_small`; nothing is written on an error.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::secp256k1>>
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::der_t const& /*format*/,
        crypto::curves::secp256k1::ecdsa_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            crypto::detail::secp256k1_refuses_others<crypto::families::secp256k1, Backend>);
        crypto::detail::read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_selftest();
        std::span<std::uint8_t const, 64> const signature_bytes(signature.bytes());
        // The value's fault before the size's, as codecs orders an encode's faults.
        secp256k1_ecdsa_signature parsed_value{};
        if (!crypto::detail::secp256k1_parse_compact(signature_bytes, parsed_value)) {
            return crypto::error::invalid_signature;
        }
        std::size_t const der_size = crypto::detail::secp256k1_der_size_of(signature_bytes);
        if (output_bytes.size() < der_size) {
            return error::output_too_small;
        }
        std::array<std::uint8_t, max_encoded_size> der_bytes{};
        std::size_t written_size = der_bytes.size();
        if (secp256k1_ecdsa_signature_serialize_der(secp256k1_context_static, der_bytes.data(),
                                                    &written_size, &parsed_value) == 0 ||
            written_size != der_size) {
            return crypto::error::backend_failure;  // strict DER has one size: never reached
        }
        std::ranges::copy(std::span<std::uint8_t const>(der_bytes).first(der_size),
                          output_bytes.begin());
        return der_size;
    }

    /**
     * The signature of a strict DER encoding.
     *
     * @tparam Backend The backend, `backends::secp256k1`.
     * @param input_bytes The DER, exactly: nothing may follow it.
     * @return The signature, r then s; `invalid_signature` for anything that is not strict DER (a
     * needless zero byte, a long length where a short one holds it, a negative integer, bytes after
     * it, nothing, more than 72 bytes), and for an r or an s that is 0 or not below n.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::secp256k1>>
    [[nodiscard]] static result<crypto::curves::secp256k1::ecdsa_signature> decode(
        crypto::formats::der_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        static_assert(
            crypto::detail::secp256k1_refuses_others<crypto::families::secp256k1, Backend>);
        if (input_bytes.empty() || input_bytes.size() > max_decode_input_size) {
            return crypto::error::invalid_signature;
        }
        crypto::detail::read_canary(WEBCPP_CRYPTO_DETAIL_SECP256K1_CANARY);
        secp256k1_selftest();
        secp256k1_ecdsa_signature parsed_value{};
        std::array<std::uint8_t, 64> signature_bytes{};
        if (secp256k1_ecdsa_signature_parse_der(secp256k1_context_static, &parsed_value,
                                                input_bytes.data(), input_bytes.size()) == 0 ||
            !crypto::detail::secp256k1_compact_of(parsed_value, signature_bytes)) {
            return crypto::error::invalid_signature;
        }
        return crypto::detail::signature_access::of<crypto::curves::secp256k1::ecdsa_signature>(
            signature_bytes);
    }
};

/**
 * A secp256k1 recoverable signature's `formats::raw`: its 65 bytes, r, s and the recovery id. Its
 * decode is `recoverable_signature::from_bytes` under the format's name, which checks the size
 * alone: another size is `invalid_signature`; `recover` judges the id. It calls no backend and
 * holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::secp256k1::recoverable_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The signature's 65 bytes. */
    static constexpr std::size_t max_encoded_size =
        crypto::curves::secp256k1::recoverable_signature::size;
    /** The decode takes the 65 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 65.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::recoverable_signature const& /*signature*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the signature's bytes.
     *
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return 65; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::recoverable_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::write_encoding(signature.bytes(), output_bytes);
    }

    /**
     * The signature of 65 bytes.
     *
     * @param input_bytes The bytes.
     * @return The signature; `invalid_signature` for another size.
     */
    [[nodiscard]] static result<crypto::curves::secp256k1::recoverable_signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::secp256k1::recoverable_signature::from_bytes(input_bytes);
    }
};

/**
 * A BIP340 signature's `formats::raw`: its 64 bytes, R's x then s. Its decode is
 * `schnorr_signature::from_bytes` under the format's name, which checks the size alone: another
 * size is `invalid_signature`. It calls no backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::secp256k1::schnorr_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The signature's 64 bytes. */
    static constexpr std::size_t max_encoded_size =
        crypto::curves::secp256k1::schnorr_signature::size;
    /** The decode takes the 64 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 64.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::schnorr_signature const& /*signature*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the signature's bytes.
     *
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return 64; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::secp256k1::schnorr_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::write_encoding(signature.bytes(), output_bytes);
    }

    /**
     * The signature of 64 bytes.
     *
     * @param input_bytes The bytes.
     * @return The signature; `invalid_signature` for another size.
     */
    [[nodiscard]] static result<crypto::curves::secp256k1::schnorr_signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::secp256k1::schnorr_signature::from_bytes(input_bytes);
    }
};

}  // namespace webcpp::codecs

// Beside the formats_of declarations: every listed format is one of the library's, and each pair
// that decodes, a PEM's aside (whose bound is its inner format's) and raw(xonly) of a public key
// (which encodes only), states its decode bound, equal to max_encoded_size (design R37, owner
// decision 23), in every point form.
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::secp256k1::public_key>>);
static_assert(::webcpp::crypto::detail::known_formats_v<::webcpp::crypto::detail::formats_of_t<
                  ::webcpp::crypto::curves::secp256k1::xonly_public_key>>);
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::secp256k1::keypair>>);
static_assert(::webcpp::crypto::detail::known_formats_v<::webcpp::crypto::detail::formats_of_t<
                  ::webcpp::crypto::curves::secp256k1::ecdsa_signature>>);
static_assert(::webcpp::crypto::detail::known_formats_v<::webcpp::crypto::detail::formats_of_t<
                  ::webcpp::crypto::curves::secp256k1::recoverable_signature>>);
static_assert(::webcpp::crypto::detail::known_formats_v<::webcpp::crypto::detail::formats_of_t<
                  ::webcpp::crypto::curves::secp256k1::schnorr_signature>>);
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                           ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<::webcpp::crypto::formats::compressed_t>,
              ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<::webcpp::crypto::formats::uncompressed_t>,
              ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::spki_t<>,
                                           ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::spki_t<::webcpp::crypto::formats::compressed_t>,
              ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::spki_t<::webcpp::crypto::formats::uncompressed_t>,
              ::webcpp::crypto::curves::secp256k1::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>,
              ::webcpp::crypto::curves::secp256k1::xonly_public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<::webcpp::crypto::formats::xonly_t>,
              ::webcpp::crypto::curves::secp256k1::xonly_public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>, ::webcpp::crypto::curves::secp256k1::keypair>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::pkcs8_t, ::webcpp::crypto::curves::secp256k1::keypair>());
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                           ::webcpp::crypto::curves::secp256k1::ecdsa_signature>());
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::der_t,
                                           ::webcpp::crypto::curves::secp256k1::ecdsa_signature>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>,
              ::webcpp::crypto::curves::secp256k1::recoverable_signature>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>,
              ::webcpp::crypto::curves::secp256k1::schnorr_signature>());

namespace webcpp::crypto::curves::secp256k1 {

/**
 * Encodes the key in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Format>
auto public_key::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, public_key>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a public key from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<public_key>(format, input)` returns.
 */
template <class Format, class Input>
auto public_key::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<public_key, Format, Input>()) {
    return codecs::decode<public_key>(format, input);
}

/**
 * Encodes the x-only key in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Format>
auto xonly_public_key::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, xonly_public_key>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes an x-only key from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<xonly_public_key>(format, input)` returns.
 */
template <class Format, class Input>
auto xonly_public_key::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<xonly_public_key, Format, Input>()) {
    return codecs::decode<xonly_public_key>(format, input);
}

/**
 * Encodes the key pair in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Backend>
template <class Format>
auto basic_keypair<Backend>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_keypair>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a key pair from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<basic_keypair>(format, input)` returns.
 */
template <class Backend>
template <class Format, class Input>
auto basic_keypair<Backend>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_keypair, Format, Input>()) {
    return codecs::decode<basic_keypair>(format, input);
}

/**
 * Decodes a key pair from `input` in `format`, its signing context from `memory_resource`: the
 * pair checked by `codecs::check_conversion`, with the diagnostics of codecs' verbs (crypto's
 * sentence, or codecs' message with the type's list), a composition codecs converts refused with
 * crypto's sentence that names the three formats it takes, then the detail decode the value codec
 * runs with the default resource (design R2, R13), run with the caller's.
 *
 * An input longer than the pair's decode bound, `formats::max_decode_input_size`, is
 * `codecs::error::input_too_long`, as `codecs::decode` gives it, before the detail decode reads a
 * byte. A PEM is decoded by codecs' typed decode of its armor, `format.outer`, whose label is the
 * inner format's, into a `codecs::secret_bytes` of the PKCS#8's decode bound (no heap, wiped when
 * it goes, the armor's errors first, a payload past the bound `input_too_long`), then the detail
 * decode of its DER. An input the format does not read stops the build with crypto's sentence
 * that names what it takes: bytes for `formats::raw` and `formats::pkcs8`, a text for the PEM.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @param memory_resource The resource of the signing context.
 * @return The key pair, or the error.
 */
template <class Backend>
template <class Format, class Input>
auto basic_keypair<Backend>::decode(Format const& format, Input const& input,
                                    std::pmr::memory_resource* memory_resource) {
    using result_type = boost::system::result<basic_keypair>;
    secure::timing_guard const timing_scope;
    codecs::check_conversion<codecs::direction::decode, basic_keypair, Format>();
    if constexpr (!codecs::decodable<basic_keypair, Format>) {
        // Unreachable once the check stops the build: an error, never a value.
        return result_type{error::invalid_encoding};
    } else if constexpr (!detail::secp256k1_resource_format_v<Format>) {
        static_assert(detail::secp256k1_resource_format_v<Format>,
                      "webcpp::crypto: a key pair decodes with a memory resource from "
                      "formats::raw, formats::pkcs8 or formats::pem(formats::pkcs8)");
        return result_type{error::invalid_encoding};
    } else if constexpr (detail::secp256k1_pem_pkcs8_v<Format> &&
                         !detail::secp256k1_pem_text_v<Input>) {
        static_assert(detail::secp256k1_pem_text_v<Input>,
                      "webcpp::crypto: a PEM decodes from a text: a std::string_view, or a "
                      "contiguous sized range of char");
        return result_type{error::invalid_encoding};
    } else if constexpr (detail::secp256k1_pem_pkcs8_v<Format>) {
        constexpr std::size_t bound =
            formats::max_decode_input_size<formats::pkcs8_t, basic_keypair>;
        auto const der_bytes = codecs::decode<codecs::secret_bytes<bound>>(format.outer, input);
        if (!der_bytes) {
            // A payload past the bound does not fit: the error over gives past the same bound.
            if (der_bytes.error() == codecs::error::output_too_small) {
                return result_type{codecs::error::input_too_long};
            }
            return result_type{der_bytes.error()};
        }
        // Read unchecked: the error was returned above.
        return detail::secp256k1_keypair_of_pkcs8<Backend>(der_bytes.unsafe_value().view(),
                                                           memory_resource);
    } else {
        static_assert(std::is_convertible_v<Input const&, std::span<std::uint8_t const>>,
                      "webcpp::crypto: a key pair decodes from bytes: a "
                      "std::span<std::uint8_t const>, or what converts to one");
        if constexpr (!std::is_convertible_v<Input const&, std::span<std::uint8_t const>>) {
            return result_type{error::invalid_encoding};
        } else {
            std::span<std::uint8_t const> const input_bytes = input;
            if (input_bytes.size() > formats::max_decode_input_size<Format, basic_keypair>) {
                return result_type{codecs::error::input_too_long};
            }
            if constexpr (std::is_same_v<Format, formats::pkcs8_t>) {
                return detail::secp256k1_keypair_of_pkcs8<Backend>(input_bytes, memory_resource);
            } else {
                return detail::secp256k1_keypair_of_raw<Backend>(input_bytes, memory_resource);
            }
        }
    }
}

}  // namespace webcpp::crypto::curves::secp256k1

#endif  // WEBCPP_CRYPTO_CURVES_SECP256K1_FORMATS_HPP
