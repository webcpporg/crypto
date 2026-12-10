// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 HPKE's key encapsulations (RFC 9180 section 4.1, DHKEM): `hpke::key_encapsulation::
 x25519_hkdf_sha256` and `p256_hkdf_sha256`, the tags a suite names, their encapsulated keys and
 their `derive_from_seed` (RFC 9180's `DeriveKeyPair`), and their concept
 `hpke::key_encapsulation_mechanism`.

 The encapsulation is an agreement of crypto's typed key pairs, `curves::x25519` and
 `curves::p256`, hashed by the key encapsulation's own key derivation (design D3); its validation
 is the typed keys': a P-256 point is on the curve when it is made, and an X25519 agreement that
 is all zero is `weak_public_key`.

 @see "HPKE (RFC 9180)", in the guide.
*/
#ifndef WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_ENCAPSULATION_HPP
#define WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_ENCAPSULATION_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/keypair.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/key_derivation.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace webcpp::crypto::detail {

/** The seam of HPKE's tests and the maker of its contexts (`hpke.hpp`). */
struct hpke_access;

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::public_key_encryption::hpke {

/**
 * The encapsulated key of a key encapsulation (RFC 9180's `enc`): the bytes of the sender's
 * ephemeral public key, which travel with the ciphertexts.
 *
 * It is a type of its own per key encapsulation, `KeyEncapsulation::encapsulated_key`, not the
 * curve's public key type, so that it cannot be given where a recipient's key is expected (ruling
 * R5). `from_bytes` checks its size alone; `begin_receiving` validates it as a public key. It holds
 * nothing secret and is copied freely: a regular value type.
 *
 * @tparam KeyEncapsulation The key encapsulation whose key it is.
 */
template <class KeyEncapsulation>
class basic_encapsulated_key {
public:
    /** Its size in bytes, `Nenc`. */
    static constexpr std::size_t size = KeyEncapsulation::encapsulated_key_size;

    /**
     * Makes an encapsulated key from its bytes, as they came with the ciphertexts.
     *
     * @param key_bytes `size` bytes; nothing else is checked here.
     * @return The encapsulated key; `invalid_input_size` for another size.
     */
    [[nodiscard]] static boost::system::result<basic_encapsulated_key> from_bytes(
        std::span<std::uint8_t const> key_bytes) noexcept {
        if (key_bytes.size() != size) {
            return error::invalid_input_size;
        }
        basic_encapsulated_key made_key;
        std::ranges::copy(key_bytes, made_key.bytes_.begin());
        return made_key;
    }

    /**
     * The bytes to send.
     *
     * @return `size` bytes.
     */
    [[nodiscard]] std::array<std::uint8_t, size> const& bytes() const noexcept { return bytes_; }

    /** Zero bytes: the value a sender context moved from holds, which no recipient accepts. */
    basic_encapsulated_key() noexcept = default;

    /**
     * Compares two encapsulated keys.
     *
     * @param other_key The other key.
     * @return True for the same bytes.
     */
    [[nodiscard]] bool operator==(basic_encapsulated_key const& other_key) const noexcept = default;

private:
    std::array<std::uint8_t, size> bytes_{};
};

/**
 * Whether `KeyEncapsulation` is an HPKE key encapsulation (RFC 9180's KEM): its identifier `id`;
 * its sizes `shared_secret_size` (`Nsecret`), `encapsulated_key_size` (`Nenc`), `public_key_size`
 * (`Npk`) and `secret_key_size` (`Nsk`); its own `key_derivation_type`, a
 * `key_derivation_function`; its curve's `family_type`; its `encapsulated_key`; and the templates
 * `keypair_type<Backend>` and `public_key_type<Backend>`, the key pair a
 * `crypto::agreement_keypair` whose `agree` takes the public key.
 *
 * Only `key_encapsulation::x25519_hkdf_sha256` and `p256_hkdf_sha256` are tested and supported
 * (ruling R11).
 *
 * @tparam KeyEncapsulation A tag type.
 */
template <class KeyEncapsulation>
concept key_encapsulation_mechanism = requires {
    { KeyEncapsulation::id } -> std::convertible_to<std::uint16_t>;
    { KeyEncapsulation::shared_secret_size } -> std::convertible_to<std::size_t>;
    { KeyEncapsulation::encapsulated_key_size } -> std::convertible_to<std::size_t>;
    { KeyEncapsulation::public_key_size } -> std::convertible_to<std::size_t>;
    { KeyEncapsulation::secret_key_size } -> std::convertible_to<std::size_t>;
    typename KeyEncapsulation::key_derivation_type;
    requires key_derivation_function<typename KeyEncapsulation::key_derivation_type>;
    typename KeyEncapsulation::family_type;
    typename KeyEncapsulation::encapsulated_key;
    typename KeyEncapsulation::template keypair_type<
        default_backend_t<typename KeyEncapsulation::family_type>>;
    typename KeyEncapsulation::template public_key_type<
        default_backend_t<typename KeyEncapsulation::family_type>>;
    requires agreement_keypair<typename KeyEncapsulation::template keypair_type<
        default_backend_t<typename KeyEncapsulation::family_type>>>;
};

}  // namespace webcpp::crypto::public_key_encryption::hpke

namespace webcpp::crypto::detail {

/**
 * A key encapsulation's suite identifier, `"KEM" || I2OSP(kem_id, 2)` (RFC 9180 section 4.1).
 *
 * @tparam KeyEncapsulation The key encapsulation.
 */
template <class KeyEncapsulation>
inline constexpr std::array<std::uint8_t, 5> hpke_kem_suite_identifier{
    'K',
    'E',
    'M',
    static_cast<std::uint8_t>(KeyEncapsulation::id >> 8U),
    static_cast<std::uint8_t>(KeyEncapsulation::id & 0xffU),
};

/**
 * RFC 9180's `SerializePublicKey`: X25519's 32 bytes, P-256's uncompressed point.
 *
 * @tparam PublicKey An X25519 or a P-256 public key.
 * @param public_key The key.
 * @return Its bytes, a copy.
 */
template <class PublicKey>
[[nodiscard]] auto hpke_serialized(PublicKey const& public_key) noexcept {
    if constexpr (requires { public_key.uncompressed(); }) {
        return public_key.uncompressed();
    } else {
        return public_key.bytes();
    }
}

/**
 * The key pair type of a key encapsulation on a backend.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Backend The key pair's backend.
 */
template <class KeyEncapsulation, class Backend>
using hpke_keypair_t = KeyEncapsulation::template keypair_type<Backend>;

/**
 * RFC 9180's DHKEM over a curve's typed key pairs on a backend (design D3): the encapsulation
 * and the decapsulation, and their authenticated forms, without a guard of their own (the public
 * function that calls them holds it).
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Backend The key pairs' backend.
 */
template <class KeyEncapsulation, class Backend>
struct hpke_dhkem {
    /** The key pair's type. */
    using keypair_type = KeyEncapsulation::template keypair_type<Backend>;
    /** The public key's type. */
    using public_key_type = KeyEncapsulation::template public_key_type<Backend>;
    /** The encapsulated key's type. */
    using encapsulated_key_type = KeyEncapsulation::encapsulated_key;
    /** The size of the shared secret. */
    static constexpr std::size_t shared_secret_size = KeyEncapsulation::shared_secret_size;
    /** The size of one agreement's result, `Ndh`. */
    static constexpr std::size_t agreement_size =
        decltype(std::declval<keypair_type const&>().agree(
            std::declval<public_key_type const&>()))::value_type::size();
    /** The size of a serialized public key. */
    static constexpr std::size_t public_key_size = KeyEncapsulation::public_key_size;

    /** An encapsulation's results: the shared secret and the key to send. */
    struct encapsulation {
        /** The shared secret, `shared_secret`. */
        secure::secret<shared_secret_size> shared_secret;
        /** The encapsulated key, `enc`. */
        encapsulated_key_type encapsulated_key;
    };

    /**
     * RFC 9180's `ExtractAndExpand(dh, kem_context)`: `LabeledExpand(LabeledExtract("",
     * "eae_prk", dh), "shared_secret", kem_context, Nsecret)`, under the key encapsulation's own
     * key derivation.
     *
     * @param agreement_bytes The agreements, one or two.
     * @param kem_context The encapsulated key and the serialized public keys.
     * @return The shared secret; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<secure::secret<shared_secret_size>>
    extract_and_expand(std::span<std::uint8_t const> agreement_bytes,
                       std::span<std::uint8_t const> kem_context) noexcept {
        using key_derivation = KeyEncapsulation::key_derivation_type;
        constexpr auto eae_prk_label = hpke_label("eae_prk");
        constexpr auto shared_secret_label = hpke_label("shared_secret");
        auto const pseudorandom_key = hpke_labeled_extract<key_derivation>(
            {}, hpke_kem_suite_identifier<KeyEncapsulation>, eae_prk_label, agreement_bytes);
        if (!pseudorandom_key) {
            return pseudorandom_key.error();
        }
        secure::secret<shared_secret_size> shared_secret;
        auto const expanded = hpke_labeled_expand<key_derivation>(
            pseudorandom_key.unsafe_value().bytes(), hpke_kem_suite_identifier<KeyEncapsulation>,
            shared_secret_label, kem_context, shared_secret.writable());
        if (!expanded) {
            return expanded.error();
        }
        return shared_secret;
    }

    /**
     * RFC 9180's `Encap` and, with a sender's key pair, `AuthEncap`, with the ephemeral key pair
     * given.
     *
     * @param recipient_public_key The recipient's public key.
     * @param ephemeral_keypair The ephemeral key pair.
     * @param sender_keypair The sender's key pair, or null.
     * @return The shared secret and the encapsulated key; `weak_public_key` for an X25519
     * recipient's key of small order; `invalid_state` for a key pair moved from;
     * `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<encapsulation> encapsulate(
        public_key_type const& recipient_public_key, keypair_type const& ephemeral_keypair,
        keypair_type const* sender_keypair) noexcept {
        auto const ephemeral_public_key = ephemeral_keypair.public_key();
        if (!ephemeral_public_key) {
            return ephemeral_public_key.error();
        }
        auto const encapsulated_bytes = hpke_serialized(ephemeral_public_key.unsafe_value());
        auto const made_key = encapsulated_key_type::from_bytes(encapsulated_bytes);
        if (!made_key) {
            return made_key.error();
        }
        std::array<std::span<std::uint8_t const>, 3> context_parts{encapsulated_bytes, {}, {}};
        auto const recipient_bytes = hpke_serialized(recipient_public_key);
        context_parts[1] = recipient_bytes;
        std::array<std::uint8_t, public_key_size> sender_bytes{};
        if (sender_keypair != nullptr) {
            auto const sender_public_key = sender_keypair->public_key();
            if (!sender_public_key) {
                return sender_public_key.error();
            }
            sender_bytes = hpke_serialized(sender_public_key.unsafe_value());
            context_parts[2] = sender_bytes;
        }
        auto shared_secret = agreed(ephemeral_keypair, recipient_public_key, sender_keypair,
                                    &recipient_public_key, context_parts);
        if (!shared_secret) {
            return shared_secret.error();
        }
        return encapsulation{std::move(shared_secret).unsafe_value(), made_key.unsafe_value()};
    }

    /**
     * RFC 9180's `Decap` and, with a sender's public key, `AuthDecap`.
     *
     * @param encapsulated_key The encapsulated key received.
     * @param recipient_keypair The recipient's key pair.
     * @param sender_public_key The sender's public key, or null.
     * @return The shared secret; `invalid_public_key` for a P-256 encapsulated key that is not a
     * point of the curve; `weak_public_key` for an X25519 one of small order (or a sender's key);
     * `invalid_state` for a key pair moved from; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<secure::secret<shared_secret_size>> decapsulate(
        encapsulated_key_type const& encapsulated_key, keypair_type const& recipient_keypair,
        public_key_type const* sender_public_key) noexcept {
        auto const ephemeral_public_key = public_key_type::from_bytes(encapsulated_key.bytes());
        if (!ephemeral_public_key) {
            return ephemeral_public_key.error();
        }
        auto const recipient_public_key = recipient_keypair.public_key();
        if (!recipient_public_key) {
            return recipient_public_key.error();
        }
        auto const recipient_bytes = hpke_serialized(recipient_public_key.unsafe_value());
        std::array<std::span<std::uint8_t const>, 3> context_parts{
            encapsulated_key.bytes(),
            recipient_bytes,
            {},
        };
        std::array<std::uint8_t, public_key_size> sender_bytes{};
        if (sender_public_key != nullptr) {
            sender_bytes = hpke_serialized(*sender_public_key);
            context_parts[2] = sender_bytes;
        }
        return agreed(recipient_keypair, ephemeral_public_key.unsafe_value(),
                      sender_public_key != nullptr ? &recipient_keypair : nullptr,
                      sender_public_key, context_parts);
    }

private:
    /**
     * The shared secret of one agreement, or of two in the authenticated forms, joined in a
     * secret, and of the key encapsulation's context, joined on the stack (public bytes).
     *
     * @param first_keypair The first agreement's key pair.
     * @param first_peer The first agreement's peer.
     * @param second_keypair The second agreement's key pair, or null for one agreement.
     * @param second_peer The second agreement's peer, read when `second_keypair` is not null.
     * @param context_parts `enc`, the recipient's key and, authenticated, the sender's.
     * @return The shared secret, or the first error.
     */
    [[nodiscard]] static boost::system::result<secure::secret<shared_secret_size>> agreed(
        keypair_type const& first_keypair, public_key_type const& first_peer,
        keypair_type const* second_keypair, public_key_type const* second_peer,
        std::array<std::span<std::uint8_t const>, 3> const& context_parts) noexcept {
        secure::secret<2 * agreement_size> agreement_bytes;
        auto const first_agreement = first_keypair.agree(first_peer);
        if (!first_agreement) {
            return first_agreement.error();
        }
        std::ranges::copy(first_agreement.unsafe_value().bytes(),
                          agreement_bytes.writable().begin());
        std::size_t agreement_length = agreement_size;
        if (second_keypair != nullptr) {
            auto const second_agreement = second_keypair->agree(*second_peer);
            if (!second_agreement) {
                return second_agreement.error();
            }
            std::ranges::copy(second_agreement.unsafe_value().bytes(),
                              agreement_bytes.writable().begin() + agreement_size);
            agreement_length = 2 * agreement_size;
        }
        std::array<std::uint8_t, 3 * public_key_size> context_bytes{};
        std::size_t context_length = 0;
        for (std::span<std::uint8_t const> const part : context_parts) {
            std::ranges::copy(part, context_bytes.begin() + context_length);
            context_length += part.size();
        }
        return extract_and_expand(
            agreement_bytes.bytes().first(agreement_length),
            std::span<std::uint8_t const>(context_bytes).first(context_length));
    }
};

/**
 * RFC 9180's `DeriveKeyPair` for X25519 (section 7.1.3), its secret key alone: `dkp_prk =
 * LabeledExtract("", "dkp_prk", seed)`, the secret key `LabeledExpand(dkp_prk, "sk", "", 32)`, kept
 * unclamped (ruling R7). The asynchronous derivation imports it with `async_from_secret`.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @param seed At least `secret_key_size` bytes, checked by the caller.
 * @return The secret key; `backend_failure`.
 */
template <class KeyEncapsulation>
[[nodiscard]] boost::system::result<secure::secret<KeyEncapsulation::secret_key_size>>
hpke_derived_x25519_secret(std::span<std::uint8_t const> seed) noexcept {
    using key_derivation = KeyEncapsulation::key_derivation_type;
    constexpr auto dkp_prk_label = hpke_label("dkp_prk");
    constexpr auto sk_label = hpke_label("sk");
    auto const pseudorandom_key = hpke_labeled_extract<key_derivation>(
        {}, hpke_kem_suite_identifier<KeyEncapsulation>, dkp_prk_label, seed);
    if (!pseudorandom_key) {
        return pseudorandom_key.error();
    }
    secure::secret<KeyEncapsulation::secret_key_size> secret_key;
    auto const expanded = hpke_labeled_expand<key_derivation>(
        pseudorandom_key.unsafe_value().bytes(), hpke_kem_suite_identifier<KeyEncapsulation>,
        sk_label, {}, secret_key.writable());
    if (!expanded) {
        return expanded.error();
    }
    return secret_key;
}

/**
 * RFC 9180's `DeriveKeyPair` for P-256 (section 7.1.3), its secret key alone: the first of 256
 * candidates `LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), 32)` that is neither zero nor
 * at least the group order. Whether a candidate is valid is marked public: it reveals only that an
 * event of probability 2^-32 happened (design D10). The asynchronous derivation imports it with
 * `async_from_secret`.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @param seed At least `secret_key_size` bytes, checked by the caller.
 * @return The secret key; `invalid_secret_key` when no candidate of 256 is valid (RFC 9180's
 * `DeriveKeyPairError`); `backend_failure`.
 */
template <class KeyEncapsulation>
[[nodiscard]] boost::system::result<secure::secret<KeyEncapsulation::secret_key_size>>
hpke_derived_p256_secret(std::span<std::uint8_t const> seed) noexcept {
    using key_derivation = KeyEncapsulation::key_derivation_type;
    constexpr auto dkp_prk_label = hpke_label("dkp_prk");
    constexpr auto candidate_label = hpke_label("candidate");
    auto const pseudorandom_key = hpke_labeled_extract<key_derivation>(
        {}, hpke_kem_suite_identifier<KeyEncapsulation>, dkp_prk_label, seed);
    if (!pseudorandom_key) {
        return pseudorandom_key.error();
    }
    secure::secret<KeyEncapsulation::secret_key_size> candidate;
    for (unsigned counter = 0; counter < 256; ++counter) {
        std::array<std::uint8_t, 1> const counter_byte{static_cast<std::uint8_t>(counter)};
        auto const expanded = hpke_labeled_expand<key_derivation>(
            pseudorandom_key.unsafe_value().bytes(), hpke_kem_suite_identifier<KeyEncapsulation>,
            candidate_label, counter_byte, candidate.writable());
        if (!expanded) {
            return expanded.error();
        }
        // P-256's bitmask is 0xff: the candidate is used whole.
        if (p_curve_scalar_valid(candidate.bytes(), p_curve_traits<families::p256>::order)) {
            return candidate;
        }
    }
    return error::invalid_secret_key;
}

/**
 * RFC 9180's `DeriveKeyPair`'s secret key for a key encapsulation: X25519's or P-256's.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @param seed At least `secret_key_size` bytes, checked by the caller.
 * @return The secret key; the derivation's errors.
 */
template <class KeyEncapsulation>
[[nodiscard]] boost::system::result<secure::secret<KeyEncapsulation::secret_key_size>>
hpke_derived_secret(std::span<std::uint8_t const> seed) noexcept {
    if constexpr (KeyEncapsulation::id == 0x0020) {
        return hpke_derived_x25519_secret<KeyEncapsulation>(seed);
    } else {
        return hpke_derived_p256_secret<KeyEncapsulation>(seed);
    }
}

/**
 * RFC 9180's `DeriveKeyPair` (section 7.1.3): the secret key `hpke_derived_secret` gives, imported
 * on the backend.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Backend The key pair's backend.
 * @param seed At least `secret_key_size` bytes, checked by the caller.
 * @return The key pair; the derivation's errors; `from_secret`'s.
 */
template <class KeyEncapsulation, class Backend>
[[nodiscard]] boost::system::result<hpke_keypair_t<KeyEncapsulation, Backend>> hpke_derive(
    std::span<std::uint8_t const> seed) noexcept {
    auto const secret_key = hpke_derived_secret<KeyEncapsulation>(seed);
    if (!secret_key) {
        return secret_key.error();
    }
    return hpke_keypair_t<KeyEncapsulation, Backend>::from_secret(
        secret_key.unsafe_value().bytes());
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::public_key_encryption::hpke {

/** HPKE's key encapsulations, the first parameter of a suite (RFC 9180 section 7.1). */
namespace key_encapsulation {

/**
 * DHKEM(X25519, HKDF-SHA256), RFC 9180's KEM 0x0020: an X25519 agreement with an ephemeral key
 * pair, hashed by HKDF-SHA256.
 */
struct x25519_hkdf_sha256 {
    /** The identifier, `kem_id`. */
    static constexpr std::uint16_t id = 0x0020;
    /** The size of the shared secret, `Nsecret`. */
    static constexpr std::size_t shared_secret_size = 32;
    /** The size of the encapsulated key, `Nenc`. */
    static constexpr std::size_t encapsulated_key_size = 32;
    /** The size of a public key, `Npk`. */
    static constexpr std::size_t public_key_size = 32;
    /** The size of a secret key, `Nsk`. */
    static constexpr std::size_t secret_key_size = 32;
    /** The key encapsulation's own key derivation. */
    using key_derivation_type = key_derivation::hkdf_sha256;
    /** The curve's family, whose default backend a suite's `default_backends` takes. */
    using family_type = families::x25519;
    /** The encapsulated key, 32 bytes. */
    using encapsulated_key = basic_encapsulated_key<x25519_hkdf_sha256>;
    /**
     * The key pair on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using keypair_type = curves::x25519::basic_keypair<Backend>;
    /**
     * The public key, the same on every backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using public_key_type = curves::x25519::public_key;

    /**
     * Derives a key pair from a seed (RFC 9180's `DeriveKeyPair`): the secret key is
     * `LabeledExpand(LabeledExtract("", "dkp_prk", seed), "sk", "", 32)`, kept unclamped, as
     * RFC 9180's test vectors print it; `from_secret(key_pair.secret())` gives the same key pair.
     *
     * @tparam Backend The key pair's backend; by default X25519's.
     * @param seed At least 32 bytes of entropy; no upper bound.
     * @return The key pair; `invalid_input_size` for a seed shorter than 32 bytes;
     * `backend_failure`.
     */
    template <class Backend = default_backend_t<families::x25519>>
    [[nodiscard]] static boost::system::result<keypair_type<Backend>> derive_from_seed(
        std::span<std::uint8_t const> seed) noexcept {
        secure::timing_guard const timing_scope;
        if (seed.size() < secret_key_size) {
            return error::invalid_input_size;
        }
        return detail::hpke_derive<x25519_hkdf_sha256, Backend>(seed);
    }
};

/**
 * DHKEM(P-256, HKDF-SHA256), RFC 9180's KEM 0x0010: a P-256 agreement with an ephemeral key
 * pair, its raw x coordinate hashed by HKDF-SHA256.
 */
struct p256_hkdf_sha256 {
    /** The identifier, `kem_id`. */
    static constexpr std::uint16_t id = 0x0010;
    /** The size of the shared secret, `Nsecret`. */
    static constexpr std::size_t shared_secret_size = 32;
    /** The size of the encapsulated key, `Nenc`: an uncompressed point. */
    static constexpr std::size_t encapsulated_key_size = 65;
    /** The size of a public key, `Npk`: an uncompressed point. */
    static constexpr std::size_t public_key_size = 65;
    /** The size of a secret key, `Nsk`. */
    static constexpr std::size_t secret_key_size = 32;
    /** The key encapsulation's own key derivation. */
    using key_derivation_type = key_derivation::hkdf_sha256;
    /** The curve's family, whose default backend a suite's `default_backends` takes. */
    using family_type = families::p256;
    /** The encapsulated key, 65 bytes. */
    using encapsulated_key = basic_encapsulated_key<p256_hkdf_sha256>;
    /**
     * The key pair on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using keypair_type = curves::p256::basic_keypair<Backend>;
    /**
     * The public key on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using public_key_type = curves::p256::basic_public_key<Backend>;

    /**
     * Derives a key pair from a seed (RFC 9180's `DeriveKeyPair`): the first of 256 candidates
     * `LabeledExpand(LabeledExtract("", "dkp_prk", seed), "candidate", counter, 32)` that is a
     * valid scalar.
     *
     * @tparam Backend The key pair's backend; by default P-256's.
     * @param seed At least 32 bytes of entropy; no upper bound.
     * @return The key pair; `invalid_input_size` for a seed shorter than 32 bytes;
     * `invalid_secret_key` when no candidate of 256 is a valid scalar (probability about
     * 2^-8192); `backend_failure`.
     */
    template <class Backend = default_backend_t<families::p256>>
    [[nodiscard]] static boost::system::result<keypair_type<Backend>> derive_from_seed(
        std::span<std::uint8_t const> seed) noexcept {
        secure::timing_guard const timing_scope;
        if (seed.size() < secret_key_size) {
            return error::invalid_input_size;
        }
        return detail::hpke_derive<p256_hkdf_sha256, Backend>(seed);
    }
};

}  // namespace key_encapsulation

static_assert(key_encapsulation_mechanism<key_encapsulation::x25519_hkdf_sha256>);
static_assert(key_encapsulation_mechanism<key_encapsulation::p256_hkdf_sha256>);

}  // namespace webcpp::crypto::public_key_encryption::hpke

#endif  // WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_KEY_ENCAPSULATION_HPP
