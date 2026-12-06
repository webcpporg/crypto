// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 P-256's formats, registered into webcpp::codecs (design D4, D5, D6, D11): a public key's
 `formats::raw`, SEC 1's uncompressed point, 65 bytes, as WebCrypto's `exportKey("raw")` writes
 it, or with `formats::compressed` its compressed point, 33 bytes, and `formats::spki`, RFC 5480's
 91 bytes, which OpenSSL's `i2d_PUBKEY` and WebCrypto's `exportKey("spki")` write, or 59 around the
 compressed point; a key pair's `formats::raw`, its secret scalar, and `formats::pkcs8`, RFC 5208
 around RFC 5915's ECPrivateKey with its public key and no parameters, 138 bytes, both secret;
 `formats::pem` of either DER, through codecs' `basic_armor`, its label in its type; and a
 signature's `formats::raw`, r then s, 64 bytes, and `formats::der`, strict DER, 8 to 72 bytes. Each
 is a `codecs::value_codec`, which codecs' verbs, `codecs::encode` and `codecs::decode`, and the
 types' members `encode` and `decode`, defined here, call.

 Each decoder accepts exactly what its encoder writes (design D30); a format named without a point
 form decodes both forms, the uncompressed and the compressed. A compressed point is decoded
 by `basic_public_key::from_bytes`: on BearSSL, which decodes uncompressed points alone, its own
 internal big integers compute y, a square root modulo p on public data, and the point is then
 checked as every point is (design R16, as the owner amended it on 2026-12-01).

 The key pair's private formats exist on a backend whose secret is in the program. On a backend
 that imports secret keys and lets none leave, the browser's, they decode, `from_secret` under the
 format's name, and codecs' verbs refuse to encode them with the text of the backend's trait,
 `exports_secret_keys_v` (design D10, D16 of browser-backend). A signature, which names no
 backend, is converted to and from DER on the family's default, BearSSL on every target.

 @see "Keys in files: SPKI, PKCS#8 and PEM", in the guide's P-256 chapter.
*/
#ifndef WEBCPP_CRYPTO_CURVES_P256_FORMATS_HPP
#define WEBCPP_CRYPTO_CURVES_P256_FORMATS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/p256.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/detail/rfc5915.hpp>
#include <webcpp/crypto/detail/secret_keys.hpp>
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
#include <span>
#include <type_traits>

namespace webcpp::crypto::detail {

/**
 * RFC 5480's SPKI before an uncompressed P-256 point: the SEQUENCE, the AlgorithmIdentifier
 * (id-ecPublicKey 1.2.840.10045.2.1, secp256r1 1.2.840.10045.3.1.7), then a BIT STRING of 66
 * bytes whose first, the unused bits, is 0.
 */
inline constexpr std::array<std::uint8_t, 26> p256_spki_prefix{
    0x30, 0x59,                                                  // SEQUENCE, 89 bytes
    0x30, 0x13,                                                  // AlgorithmIdentifier, 19 bytes
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,        // id-ecPublicKey
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,  // secp256r1
    0x03, 0x42, 0x00,  // BIT STRING, 66 bytes, no unused bits
};

/**
 * RFC 5480's SPKI before a compressed P-256 point: the uncompressed prefix's AlgorithmIdentifier,
 * the outer SEQUENCE of 57 bytes and a BIT STRING of 34.
 */
inline constexpr std::array<std::uint8_t, 26> p256_spki_compressed_prefix{
    0x30, 0x39,                                                  // SEQUENCE, 57 bytes
    0x30, 0x13,                                                  // AlgorithmIdentifier, 19 bytes
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,        // id-ecPublicKey
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,  // secp256r1
    0x03, 0x22, 0x00,  // BIT STRING, 34 bytes, no unused bits
};

/** The size of P-256's SPKI around the uncompressed point. */
inline constexpr std::size_t p256_spki_size =
    p256_spki_prefix.size() + curves::p256::public_key_size;

/** The size of P-256's SPKI around the compressed point. */
inline constexpr std::size_t p256_spki_compressed_size =
    p256_spki_compressed_prefix.size() + 1 + curves::p256::coordinate_size;

static_assert(p256_spki_size == 91 && p256_spki_compressed_size == 59 && p256_pkcs8_size == 138);

/** The longest strict DER of a P-256 signature: 2 + 2 * (2 + 33). */
inline constexpr std::size_t p256_der_size = p_curve_traits<families::p256>::max_der_size;

/**
 * Whether a secret key enters `Backend`'s P-256 key pairs, as a private format's decode does: the
 * backend's `imports_secret_keys_v`, for an engine its header specialises (design D3's amendment).
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool p256_secret_enters_v =
    secret_keys_enter_v<p_curve_engine<families::p256, Backend>, Backend>;

/**
 * Whether a secret key leaves `Backend`'s P-256 key pairs, as a private format's encode does: the
 * backend's `exports_secret_keys_v`, for an engine its header specialises.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool p256_secret_leaves_v =
    secret_keys_leave_v<p_curve_engine<families::p256, Backend>, Backend>;

/**
 * Whether a key pair of `Backend` has P-256's private formats, decoded at least: a secret key
 * enters its backend, and its synchronous forms run there (the browser's wait by suspension,
 * design D4 of browser-backend). Whether they encode too is `p256_secret_leaves_v`: on a backend
 * that imports its keys and lets none leave, the browser's, the decode is `from_secret` under the
 * format's name and the encode is refused (design D10, D16 of browser-backend).
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool p256_private_formats_v =
    p256_secret_enters_v<Backend> && waits_synchronously_v<Backend>;

/**
 * Why a key pair of `Backend` has no private format: its backend keeps its keys, which is said
 * first, for `raw` apart from `pkcs8` and `pem(pkcs8)`, or its synchronous forms do not run there.
 *
 * @tparam Backend The key pair's backend, one without P-256's private formats.
 * @tparam Raw Whether the format is `raw`.
 */
template <class Backend, bool Raw>
inline constexpr refusal_reason p256_private_refusal_v =
    p256_secret_enters_v<Backend> ? refusal_reason::private_on_asynchronous
                                  : private_kept_reason_v<Raw>;

/**
 * Whether a key pair of `Backend` decodes its private formats and refuses to encode them: its
 * backend imports secret keys and lets none leave (design D16 of browser-backend).
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool p256_private_decode_only_v =
    p256_private_formats_v<Backend> && !p256_secret_leaves_v<Backend>;

/**
 * Whether the P-256 engine `Engine` converts a signature to and from DER (design D9): true for the
 * family's primary engine, whose generated refusal speaks, and for a test's unmarked stand-in,
 * taken at its word; for an engine a backend's header specialises (`specialized_engine_v`),
 * `backend::ecdsa_der`, asserted by a message that names it. A function template per engine, so
 * that `encode` and `decode` say a refusal once.
 *
 * @tparam Engine The P-256 engine of the backend.
 * @return Whether the codec may call the engine.
 */
template <class Engine>
constexpr bool p256_der_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        static_assert(
            backend::ecdsa_der<Engine>,
            "webcpp::crypto: this backend has P-256 but not crypto::capabilities::p256_ecdsa_der: "
            "a signature's formats::der is not available on it.");
        return backend::ecdsa_der<Engine>;
    }
}

/**
 * The point form a P-256 value codec of `raw` or `spki` writes and reads: the default and
 * `uncompressed_t` the uncompressed point, `compressed_t` the compressed one.
 *
 * @tparam Form The point form.
 */
template <class Form>
inline constexpr bool p256_point_form_v =
    std::is_same_v<Form, formats::default_form_t> || std::is_same_v<Form, formats::compressed_t> ||
    std::is_same_v<Form, formats::uncompressed_t>;

/**
 * The size of a DER INTEGER's content for a big-endian unsigned number: its significant bytes,
 * one at least, and a leading zero when the top bit of the first is set, as DER's minimal
 * two's complement has it.
 *
 * @param number_bytes The number, big-endian.
 * @return The content's size, 1 to 33.
 */
[[nodiscard]] constexpr std::size_t p256_der_integer_size(
    std::span<std::uint8_t const, curves::p256::coordinate_size> number_bytes) noexcept {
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
[[nodiscard]] constexpr std::size_t p256_der_size_of(
    std::span<std::uint8_t const, curves::p256::signature_size> signature_bytes) noexcept {
    return 6 + p256_der_integer_size(signature_bytes.first<curves::p256::coordinate_size>()) +
           p256_der_integer_size(signature_bytes.last<curves::p256::coordinate_size>());
}

/**
 * A P-256 public key has `raw`, `spki` and `pem(spki)`.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct formats_of<curves::p256::basic_public_key<Backend>> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pem_t<formats::spki_t<>>>;
};

/**
 * A P-256 public key's `raw` takes the uncompressed point, by default and named, and the
 * compressed one (design D5).
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct forms_of<formats::raw_t<>, curves::p256::basic_public_key<Backend>> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::compressed_t, formats::uncompressed_t>;
};

/**
 * A P-256 public key's `spki` takes the forms of its `raw`; `pem(spki(form))` follows it.
 *
 * @tparam Backend The key's backend.
 */
template <class Backend>
struct forms_of<formats::spki_t<>, curves::p256::basic_public_key<Backend>> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::compressed_t, formats::uncompressed_t>;
};

/**
 * A P-256 key pair has `raw`, `pkcs8` and `pem(pkcs8)`, private formats each.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct formats_of<curves::p256::basic_keypair<Backend>> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::pkcs8_t, formats::pem_t<formats::pkcs8_t>>;
};

/** A P-256 ECDSA signature has `raw`, r then s, and `der` (design D6). */
template <>
struct formats_of<curves::p256::ecdsa_signature> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>, formats::der_t>;
};

/**
 * A key pair whose backend keeps its keys, or whose secret lives in WebCrypto, has no `raw`
 * (design D3's amendment, D7).
 *
 * @tparam Backend The key pair's backend, one without private formats.
 */
template <class Backend>
    requires(!p256_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::raw_t<>, curves::p256::basic_keypair<Backend>> =
        p256_private_refusal_v<Backend, true>;

/**
 * A key pair whose backend keeps its keys, or whose secret lives in WebCrypto, has no `pkcs8`
 * (design D3's amendment, D7).
 *
 * @tparam Backend The key pair's backend, one without private formats.
 */
template <class Backend>
    requires(!p256_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pkcs8_t, curves::p256::basic_keypair<Backend>> =
        p256_private_refusal_v<Backend, false>;

/**
 * A key pair whose backend keeps its keys, or whose secret lives in WebCrypto, has no `pem(pkcs8)`
 * (design D3's amendment, D7).
 *
 * @tparam Backend The key pair's backend, one without private formats.
 */
template <class Backend>
    requires(!p256_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pem_t<formats::pkcs8_t>, curves::p256::basic_keypair<Backend>> =
        p256_private_refusal_v<Backend, false>;

/**
 * A key pair whose backend imports its secret keys and lets none leave encodes no `raw`,
 * `pkcs8` or `pem(pkcs8)`, which it decodes (design D10, D16 of browser-backend).
 *
 * @tparam Backend The key pair's backend, the browser's.
 */
template <class Backend>
    requires(p256_private_decode_only_v<Backend>)
inline constexpr refusal_reason
    encode_refusal_reason_v<formats::raw_t<>, curves::p256::basic_keypair<Backend>> =
        refusal_reason::private_export_kept;

/**
 * As `raw`'s, for `pkcs8`.
 *
 * @tparam Backend The key pair's backend, the browser's.
 */
template <class Backend>
    requires(p256_private_decode_only_v<Backend>)
inline constexpr refusal_reason
    encode_refusal_reason_v<formats::pkcs8_t, curves::p256::basic_keypair<Backend>> =
        refusal_reason::private_export_kept;

/**
 * As `raw`'s, for `pem(pkcs8)`.
 *
 * @tparam Backend The key pair's backend, the browser's.
 */
template <class Backend>
    requires(p256_private_decode_only_v<Backend>)
inline constexpr refusal_reason encode_refusal_reason_v<formats::pem_t<formats::pkcs8_t>,
                                                        curves::p256::basic_keypair<Backend>> =
    refusal_reason::private_export_kept;

}  // namespace webcpp::crypto::detail

namespace webcpp::codecs {

/**
 * A P-256 public key's `formats::raw` in a point form: SEC 1's uncompressed point, 65 bytes, by
 * default and as `formats::uncompressed`, or its compressed point, 33 bytes, as
 * `formats::compressed`: `uncompressed()` and `compressed()` under the format's name. The decode
 * is `basic_public_key::from_bytes`, with its errors: the default form takes the uncompressed and
 * the compressed point, a named form its own size alone, any other size being
 * `invalid_public_key` as `from_bytes` refuses it. The encode calls no backend and holds no guard.
 *
 * @tparam Form The point form.
 * @tparam Backend The key's backend.
 */
template <class Form, class Backend>
    requires(crypto::detail::p256_point_form_v<Form>)
struct value_codec<crypto::formats::raw_t<Form>, crypto::curves::p256::basic_public_key<Backend>> {
    /** The key's type. */
    using key_type = crypto::curves::p256::basic_public_key<Backend>;
    /** Whether the form written is the compressed point. */
    static constexpr bool compressed_form = std::is_same_v<Form, crypto::formats::compressed_t>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The point's size, 65 bytes, or 33 compressed. */
    static constexpr std::size_t max_encoded_size =
        compressed_form ? 1 + key_type::coordinate_size : key_type::public_key_size;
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
 * A P-256 public key's `formats::spki` in a point form: RFC 5480's SPKI, the secp256r1 OID around
 * the uncompressed point, 91 bytes, by default and as `formats::uncompressed`, or around the
 * compressed point, 59 bytes, as `formats::compressed`. The encode copies the key's bytes, with
 * no backend call. The decode holds `secure::timing_guard`, takes exactly the layout the form's
 * encoder writes (the default form either layout) and checks the point as `from_bytes` does; it
 * refuses any other bytes with `invalid_encoding`: another curve, explicit curve parameters, a
 * long form where DER has the short one, a hybrid point, a point off the curve, a coordinate not
 * below p, an x that is no point's.
 *
 * @tparam Form The point form.
 * @tparam Backend The key's backend.
 */
template <class Form, class Backend>
    requires(crypto::detail::p256_point_form_v<Form>)
struct value_codec<crypto::formats::spki_t<Form>, crypto::curves::p256::basic_public_key<Backend>> {
    /** The key's type. */
    using key_type = crypto::curves::p256::basic_public_key<Backend>;
    /** Whether the form written is the compressed point. */
    static constexpr bool compressed_form = std::is_same_v<Form, crypto::formats::compressed_t>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The SPKI's size, 91 bytes, or 59 compressed. */
    static constexpr std::size_t max_encoded_size = compressed_form
                                                        ? crypto::detail::p256_spki_compressed_size
                                                        : crypto::detail::p256_spki_size;
    /** The decode takes at most the form's size: the default form's 91 bytes or 59. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 91, or 59 compressed.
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
     * @return 91, or 59 compressed; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::spki_t<Form> const& /*format*/,
                                                    key_type const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        if constexpr (compressed_form) {
            auto const write_cursor =
                std::ranges::copy(crypto::detail::p256_spki_compressed_prefix, output_bytes.begin())
                    .out;
            std::ranges::copy(key.compressed(), write_cursor);
        } else {
            auto const write_cursor =
                std::ranges::copy(crypto::detail::p256_spki_prefix, output_bytes.begin()).out;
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
        constexpr std::size_t prefix_size = crypto::detail::p256_spki_prefix.size();
        static_assert(crypto::detail::p256_spki_compressed_prefix.size() == prefix_size);
        bool layout_matches = false;
        if constexpr (takes_uncompressed) {
            if (input_bytes.size() == crypto::detail::p256_spki_size) {
                layout_matches = secure::constant_time_equal(input_bytes.first(prefix_size),
                                                             crypto::detail::p256_spki_prefix);
            }
        }
        if constexpr (takes_compressed) {
            if (input_bytes.size() == crypto::detail::p256_spki_compressed_size) {
                layout_matches = secure::constant_time_equal(
                    input_bytes.first(prefix_size), crypto::detail::p256_spki_compressed_prefix);
            }
        }
        if (!layout_matches) {
            return crypto::error::invalid_encoding;
        }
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
 * A P-256 key pair's `formats::raw`: its secret scalar, `secret()` and `from_secret` under the
 * format's name (design R2), secret. Each call holds `secure::timing_guard`; the encode of a key
 * pair moved from is `invalid_state`, with nothing written, and the decode's errors are
 * `from_secret`'s (`invalid_key_size` for another size than 32 bytes, `invalid_secret_key` for a
 * scalar 0 or not below n).
 *
 * @tparam Backend The key pair's backend, one whose private formats decode.
 */
template <class Backend>
    requires(crypto::detail::p256_private_formats_v<Backend>)
struct value_codec<crypto::formats::raw_t<>, crypto::curves::p256::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::p256::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The secret scalar. */
    static constexpr bool secret = true;
    /** The scalar's 32 bytes. */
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
     * Writes the key pair's secret scalar.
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
        auto const scalar_bytes = key_pair.secret();
        if (!scalar_bytes) {
            return scalar_bytes.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the error was returned above.
        return crypto::detail::write_encoding(scalar_bytes.unsafe_value().bytes(), output_bytes);
    }

    /**
     * The key pair of a secret scalar, `from_secret`.
     *
     * @param input_bytes The scalar.
     * @return The key pair; `invalid_key_size`; `invalid_secret_key`; `backend_failure`.
     */
    [[nodiscard]] static result<keypair_type> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        return keypair_type::from_secret(input_bytes);
    }
};

/**
 * A P-256 key pair's `formats::pkcs8`: version 0, and RFC 5915's ECPrivateKey of version 1 with the
 * uncompressed public key and no parameters inside, 138 bytes, the form OpenSSL's and BearSSL's
 * encoders write, secret. The encode copies what the key pair holds, with no backend call; the
 * decode makes the key pair as `from_secret` makes it. Each call holds `secure::timing_guard`; the
 * encode of a key pair moved from is `invalid_state`, with nothing written; the decode refuses any
 * other bytes with `invalid_encoding` (another version, another curve, no public key, [0]
 * parameters inside the ECPrivateKey, a scalar 0 or not below n, a public key that is not the
 * scalar's) and wipes the scalar it read.
 *
 * @tparam Backend The key pair's backend, one whose private formats decode.
 */
template <class Backend>
    requires(crypto::detail::p256_private_formats_v<Backend>)
struct value_codec<crypto::formats::pkcs8_t, crypto::curves::p256::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::p256::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A PKCS#8 holds the secret scalar. */
    static constexpr bool secret = true;
    /** The 138 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::p256_pkcs8_size;
    /** The decode takes the 138 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 138.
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
     * @return 138; `invalid_state` moved from; `output_too_small`; nothing is written on an error.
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
        auto const scalar_bytes = key_pair.secret();
        if (!scalar_bytes) {
            return scalar_bytes.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the errors were returned above.
        crypto::detail::write_p256_pkcs8(scalar_bytes.unsafe_value().bytes(),
                                         public_point.unsafe_value().uncompressed(),
                                         output_bytes.first<max_encoded_size>());
        return max_encoded_size;
    }

    /**
     * The key pair of a PKCS#8 that is exactly what `encode` writes for its scalar.
     *
     * @param input_bytes The DER, exactly: nothing may follow it.
     * @return The key pair; `invalid_encoding`; `backend_failure` as `from_secret` reports it.
     */
    [[nodiscard]] static result<keypair_type> decode(
        crypto::formats::pkcs8_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        constexpr std::size_t prefix_size = crypto::detail::p256_pkcs8_prefix.size();
        constexpr std::size_t infix_at = prefix_size + keypair_type::secret_key_size;
        constexpr std::size_t point_at = infix_at + crypto::detail::p256_pkcs8_infix.size();
        if (input_bytes.size() != max_decode_input_size) {
            return crypto::error::invalid_encoding;
        }
        // Whether the layout is the format's is public, since it is reported: marked so for the
        // constant-time checks, for an encoding read from a secret text (a PKCS#8's PEM), whose
        // fixed bytes carry the text's secrecy through its base64.
        // Not const: the branch reads it again after the mark (secure::declassify's tip).
        // NOLINTNEXTLINE(misc-const-correctness): see above
        bool layout_matches =
            secure::constant_time_equal(input_bytes.first(prefix_size),
                                        crypto::detail::p256_pkcs8_prefix) &&
            secure::constant_time_equal(
                input_bytes.subspan(infix_at, crypto::detail::p256_pkcs8_infix.size()),
                crypto::detail::p256_pkcs8_infix);
        secure::declassify(layout_matches);
        if (!layout_matches) {
            return crypto::error::invalid_encoding;
        }
        // The scalar's copy is a secret, wiped when it goes, on every path.
        secure::secret<keypair_type::secret_key_size> scalar_bytes;
        std::ranges::copy(input_bytes.subspan(prefix_size, keypair_type::secret_key_size),
                          scalar_bytes.writable().begin());
        auto made_pair = keypair_type::from_secret(scalar_bytes.bytes());
        if (!made_pair) {
            if (made_pair.error() == crypto::error::invalid_secret_key) {
                return crypto::error::invalid_encoding;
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
            return crypto::error::invalid_encoding;
        }
        return made_pair;
    }
};

/**
 * A P-256 ECDSA signature's `formats::raw`: its 64 bytes, r then s (IEEE P1363, WebCrypto's form).
 * Its decode is `ecdsa_signature::from_bytes` under the format's name, which checks the size
 * alone: another size is `invalid_signature`. It calls no backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::p256::ecdsa_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The signature's 64 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::curves::p256::signature_size;
    /** The decode takes the 64 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 64.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::p256::ecdsa_signature const& /*signature*/) noexcept {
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
        crypto::curves::p256::ecdsa_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::write_encoding(signature.bytes(), output_bytes);
    }

    /**
     * The signature of 64 bytes.
     *
     * @param input_bytes The bytes.
     * @return The signature; `invalid_signature` for another size.
     */
    [[nodiscard]] static result<crypto::curves::p256::ecdsa_signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::p256::ecdsa_signature::from_bytes(input_bytes);
    }
};

/**
 * A P-256 ECDSA signature's `formats::der`: strict DER, the ECDSA-Sig-Value SEQUENCE of two
 * INTEGERs that X.509 and OpenSSL carry, 8 to 72 bytes, its exact size computed from r and s before
 * any write (design D6, R34), on the family's default backend. Each call holds
 * `secure::timing_guard`. The encode refuses r or s 0 or not below n with `invalid_signature`
 * before the output's size; the decode accepts only the DER that encoding gives again.
 */
template <>
struct value_codec<crypto::formats::der_t, crypto::curves::p256::ecdsa_signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The longest strict DER, 72 bytes: r and s each of 33 bytes with their leading zero. */
    static constexpr std::size_t max_encoded_size = crypto::detail::p256_der_size;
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
        crypto::curves::p256::ecdsa_signature const& signature) noexcept {
        return crypto::detail::p256_der_size_of(
            std::span<std::uint8_t const, crypto::curves::p256::signature_size>(signature.bytes()));
    }

    /**
     * Writes the signature's strict DER.
     *
     * @tparam Backend The backend whose engine writes it: the family's default, a template
     * parameter so that a program that never converts a signature needs no backend linked.
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return The size written, `encoded_size`'s; `invalid_signature` when r or s is 0 or not
     * below n; `output_too_small`; nothing is written on an error.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::p256>>
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::der_t const& /*format*/,
        crypto::curves::p256::ecdsa_signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        using engine = crypto::detail::p_curve_engine<crypto::families::p256, Backend>;
        if constexpr (!crypto::detail::p256_der_checked<engine>()) {
            // Never compiled into a program: the assertion of p256_der_checked stopped the build.
            return crypto::error::backend_failure;
        } else {
            std::span<std::uint8_t const, crypto::curves::p256::signature_size> const
                signature_bytes(signature.bytes());
            // The value's fault before the size's, as codecs orders an encode's faults.
            if (!crypto::detail::p_curve_signature_in_range<crypto::families::p256>(
                    signature_bytes)) {
                return crypto::error::invalid_signature;
            }
            std::size_t const der_size = crypto::detail::p256_der_size_of(signature_bytes);
            if (output_bytes.size() < der_size) {
                return error::output_too_small;
            }
            std::array<std::uint8_t, max_encoded_size> der_bytes{};
            if (engine::to_der(signature_bytes, der_bytes) != der_size) {
                return crypto::error::backend_failure;  // strict DER has one size: never reached
            }
            std::ranges::copy(std::span<std::uint8_t const>(der_bytes).first(der_size),
                              output_bytes.begin());
            return der_size;
        }
    }

    /**
     * The signature of a strict DER encoding.
     *
     * @tparam Backend The backend whose engine reads it: the family's default, as `encode`'s.
     * @param input_bytes The DER, exactly: nothing may follow it.
     * @return The signature, r then s; `invalid_signature` for anything that is not strict DER (a
     * needless zero byte, a long length where a short one holds it, a negative integer, bytes after
     * it, nothing), and for an r or an s that is 0 or not below n.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::p256>>
    [[nodiscard]] static result<crypto::curves::p256::ecdsa_signature> decode(
        crypto::formats::der_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        using engine = crypto::detail::p_curve_engine<crypto::families::p256, Backend>;
        if constexpr (!crypto::detail::p256_der_checked<engine>()) {
            // Never compiled into a program: the assertion of p256_der_checked stopped the build.
            return crypto::error::invalid_signature;
        } else {
            if (input_bytes.empty() || input_bytes.size() > max_decode_input_size) {
                return crypto::error::invalid_signature;
            }
            std::array<std::uint8_t, crypto::curves::p256::signature_size> signature_bytes{};
            if (!engine::from_der(input_bytes, signature_bytes) ||
                !crypto::detail::p_curve_signature_in_range<crypto::families::p256>(
                    signature_bytes)) {
                return crypto::error::invalid_signature;
            }
            return crypto::detail::signature_access::of<crypto::curves::p256::ecdsa_signature>(
                signature_bytes);
        }
    }
};

}  // namespace webcpp::codecs

// Beside the formats_of declarations: every listed format is one of the library's, and each pair
// that decodes, a PEM's aside (whose bound is its inner format's), states its decode bound, equal
// to max_encoded_size (design R37, owner decision 23), in every point form.
static_assert(::webcpp::crypto::detail::known_formats_v<
              ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::p256::public_key>>);
static_assert(::webcpp::crypto::detail::known_formats_v<
              ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::p256::keypair>>);
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::p256::ecdsa_signature>>);
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                                     ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<::webcpp::crypto::formats::compressed_t>,
              ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<::webcpp::crypto::formats::uncompressed_t>,
              ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::spki_t<>,
                                                     ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::spki_t<::webcpp::crypto::formats::compressed_t>,
              ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::spki_t<::webcpp::crypto::formats::uncompressed_t>,
              ::webcpp::crypto::curves::p256::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                                     ::webcpp::crypto::curves::p256::keypair>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::pkcs8_t,
                                                     ::webcpp::crypto::curves::p256::keypair>());
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                           ::webcpp::crypto::curves::p256::ecdsa_signature>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::der_t, ::webcpp::crypto::curves::p256::ecdsa_signature>());

namespace webcpp::crypto::curves::p256 {

/**
 * Encodes the key in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Backend>
template <class Format>
auto basic_public_key<Backend>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_public_key>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a public key from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<basic_public_key>(format, input)` returns.
 */
template <class Backend>
template <class Format, class Input>
auto basic_public_key<Backend>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_public_key, Format, Input>()) {
    return codecs::decode<basic_public_key>(format, input);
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

}  // namespace webcpp::crypto::curves::p256

#endif  // WEBCPP_CRYPTO_CURVES_P256_FORMATS_HPP
