// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 HPKE's key derivations (RFC 9180 section 7.2): `hpke::key_derivation::hkdf_sha256` and
 `hkdf_sha512`, the tags a suite names, and their concept `hpke::key_derivation_function`.

 The derivation is webcpp::hash's HKDF over input pieces: RFC 9180's `LabeledExtract` and
 `LabeledExpand` give `"HPKE-v1"`, the suite identifier, the label and the input to
 `hash::hkdf_extract` and `hash::hkdf_expand` as pieces, so that no input is copied, capped or
 allocated (design D4, ruling R1). It calls no backend of crypto's.

 @see "HPKE (RFC 9180)", in the guide.
*/
#ifndef WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_DERIVATION_HPP
#define WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_DERIVATION_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/error.hpp>
#include <webcpp/hash/hkdf.hpp>
#include <webcpp/hash/hmac.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::public_key_encryption::hpke {

/**
 * Whether `KeyDerivation` is an HPKE key derivation (RFC 9180's KDF): `KeyDerivation::id`, its
 * identifier, `KeyDerivation::hash_size` (`Nh`), and `typename KeyDerivation::hmac_type`, a
 * webcpp::hash HMAC whose result is `hash_size` bytes, over which `hash::hkdf_extract` and
 * `hash::hkdf_expand` take pieces.
 *
 * Only `key_derivation::hkdf_sha256` and `hkdf_sha512` are tested and supported (ruling R11).
 *
 * @tparam KeyDerivation A tag type.
 */
template <class KeyDerivation>
concept key_derivation_function = requires {
    { KeyDerivation::id } -> std::convertible_to<std::uint16_t>;
    { KeyDerivation::hash_size } -> std::convertible_to<std::size_t>;
    typename KeyDerivation::hmac_type;
    requires(typename KeyDerivation::hmac_type::result_type().size() == KeyDerivation::hash_size);
};

/** HPKE's key derivations, the second parameter of a suite (RFC 9180 section 7.2). */
namespace key_derivation {

/** HKDF-SHA256, RFC 9180's KDF 0x0001. */
struct hkdf_sha256 {
    /** The identifier, `kdf_id`. */
    static constexpr std::uint16_t id = 0x0001;
    /** The size of SHA-256's digest, `Nh`. */
    static constexpr std::size_t hash_size = 32;
    /** The HMAC webcpp::hash's HKDF runs over. */
    using hmac_type = hash::hmac_sha2_256;
};

/** HKDF-SHA512, RFC 9180's KDF 0x0003. */
struct hkdf_sha512 {
    /** The identifier, `kdf_id`. */
    static constexpr std::uint16_t id = 0x0003;
    /** The size of SHA-512's digest, `Nh`. */
    static constexpr std::size_t hash_size = 64;
    /** The HMAC webcpp::hash's HKDF runs over. */
    using hmac_type = hash::hmac_sha2_512;
};

}  // namespace key_derivation

static_assert(key_derivation_function<key_derivation::hkdf_sha256>);
static_assert(key_derivation_function<key_derivation::hkdf_sha512>);

}  // namespace webcpp::crypto::public_key_encryption::hpke

namespace webcpp::crypto::detail {

/** RFC 9180's version label, `"HPKE-v1"`, the first piece of every labeled input. */
inline constexpr std::array<std::uint8_t, 7> hpke_version_label{'H', 'P', 'K', 'E', '-', 'v', '1'};

/**
 * A label of RFC 9180, as the bytes of its text without the terminating zero.
 *
 * @tparam N The size of the text with its terminating zero.
 * @param label_text A string literal.
 * @return Its bytes.
 */
template <std::size_t N>
// NOLINTNEXTLINE(modernize-avoid-c-arrays): a string literal's array keeps its length in its type
[[nodiscard]] consteval std::array<std::uint8_t, N - 1> hpke_label(char const (&label_text)[N]) {
    std::array<std::uint8_t, N - 1> label_bytes{};
    for (std::size_t index = 0; index + 1 < N; ++index) {
        label_bytes[index] = static_cast<std::uint8_t>(label_text[index]);
    }
    return label_bytes;
}

/**
 * RFC 9180's `LabeledExtract(salt, label, ikm)`, `Extract(salt, "HPKE-v1" || suite_id || label ||
 * ikm)`, by webcpp::hash's HKDF over pieces; the extracted key is copied into a secret and wiped.
 *
 * @tparam KeyDerivation The key derivation.
 * @param salt The salt, empty for RFC 9180's `""`.
 * @param suite_identifier The suite identifier.
 * @param label The label.
 * @param input_key_material The input keying material, of any length.
 * @return The pseudorandom key; `backend_failure` when webcpp::hash fails, which it cannot for
 * these sizes.
 */
template <class KeyDerivation>
[[nodiscard]] boost::system::result<secure::secret<KeyDerivation::hash_size>> hpke_labeled_extract(
    std::span<std::uint8_t const> salt, std::span<std::uint8_t const> suite_identifier,
    std::span<std::uint8_t const> label,
    std::span<std::uint8_t const> input_key_material) noexcept {
    auto extracted = hash::hkdf_extract<typename KeyDerivation::hmac_type>(
        salt, {hpke_version_label, suite_identifier, label, input_key_material});
    if (!extracted) {
        return error::backend_failure;
    }
    secure::secret<KeyDerivation::hash_size> pseudorandom_key;
    std::copy_n(extracted.unsafe_value().data(), KeyDerivation::hash_size,
                pseudorandom_key.writable().begin());
    secure::erase_secret(
        std::span<std::uint8_t>(extracted.unsafe_value().data(), extracted.unsafe_value().size()));
    return pseudorandom_key;
}

/**
 * RFC 9180's `LabeledExpand(prk, label, info, L)`, `Expand(prk, I2OSP(L, 2) || "HPKE-v1" ||
 * suite_id || label || info, L)`, by webcpp::hash's HKDF over pieces, `L` the output's size.
 *
 * @tparam KeyDerivation The key derivation.
 * @param pseudorandom_key `hash_size` bytes.
 * @param suite_identifier The suite identifier.
 * @param label The label.
 * @param application_info The info, of any length.
 * @param output_key_material 1 to `255 * hash_size` bytes, which the caller has checked.
 * @return Nothing, the output written; `backend_failure` when webcpp::hash fails, which it cannot
 * for these sizes, the output zeroed.
 */
template <class KeyDerivation>
[[nodiscard]] boost::system::result<void> hpke_labeled_expand(
    std::span<std::uint8_t const, KeyDerivation::hash_size> pseudorandom_key,
    std::span<std::uint8_t const> suite_identifier, std::span<std::uint8_t const> label,
    std::span<std::uint8_t const> application_info,
    std::span<std::uint8_t> output_key_material) noexcept {
    // I2OSP(L, 2): the output is at most 255 * 64 bytes, which two bytes hold. Public.
    std::array<std::uint8_t, 2> const length_bytes{
        static_cast<std::uint8_t>(output_key_material.size() >> 8U),
        static_cast<std::uint8_t>(output_key_material.size() & 0xffU),
    };
    auto const expanded = hash::hkdf_expand<typename KeyDerivation::hmac_type>(
        output_key_material, pseudorandom_key,
        {length_bytes, hpke_version_label, suite_identifier, label, application_info});
    if (!expanded) {
        secure::erase_secret(output_key_material);
        return error::backend_failure;
    }
    return {};
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_DERIVATION_HPP
