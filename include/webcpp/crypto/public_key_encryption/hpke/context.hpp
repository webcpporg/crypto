// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 HPKE's ciphers and contexts (RFC 9180 sections 5.1 to 5.3 and 7.3): the tags
 `hpke::cipher::aes128_gcm`, `aes256_gcm`, `chacha20_poly1305` and `export_only` with their
 concepts `hpke::suite_cipher` and `hpke::sealing_cipher`, and `hpke::sender_context` and
 `hpke::recipient_context`, which `begin_sending` and `begin_receiving` make.

 A context holds the AEAD keyed by the key schedule, the base nonce, the exporter secret and a
 64-bit sequence number that no member reads or sets. It is move-only, since a copy would reuse
 nonces, and wipes its secrets when it is moved from or destroyed (design D6).

 @see "HPKE (RFC 9180)", in the guide.
*/
#ifndef WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_CONTEXT_HPP
#define WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_CONTEXT_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/ciphers/aes256_gcm.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/detail/async_access.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/key_derivation.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/key_encapsulation.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/assert.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::crypto::public_key_encryption::hpke {

/** HPKE's ciphers, the third parameter of a suite (RFC 9180 section 7.3). */
namespace cipher {

/** AES-128-GCM, RFC 9180's AEAD 0x0001, `ciphers::gcm<ciphers::aes128<Backend>>`. */
struct aes128_gcm {
    /** The identifier, `aead_id`. */
    static constexpr std::uint16_t id = 0x0001;
    /** The size of the key, `Nk`. */
    static constexpr std::size_t key_size = 16;
    /** The size of the nonce, `Nn`. */
    static constexpr std::size_t nonce_size = 12;
    /** The size of the tag, `Nt`. */
    static constexpr std::size_t tag_size = 16;
    /** The AEAD's family, whose default backend a suite's `default_backends` takes. */
    using family_type = families::gcm;
    /**
     * The AEAD on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using aead_type = ciphers::gcm<ciphers::aes128<Backend>>;
};

/** AES-256-GCM, RFC 9180's AEAD 0x0002, `ciphers::gcm<ciphers::aes256<Backend>>`. */
struct aes256_gcm {
    /** The identifier, `aead_id`. */
    static constexpr std::uint16_t id = 0x0002;
    /** The size of the key, `Nk`. */
    static constexpr std::size_t key_size = 32;
    /** The size of the nonce, `Nn`. */
    static constexpr std::size_t nonce_size = 12;
    /** The size of the tag, `Nt`. */
    static constexpr std::size_t tag_size = 16;
    /** The AEAD's family, whose default backend a suite's `default_backends` takes. */
    using family_type = families::gcm;
    /**
     * The AEAD on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using aead_type = ciphers::gcm<ciphers::aes256<Backend>>;
};

/** ChaCha20-Poly1305, RFC 9180's AEAD 0x0003, `ciphers::chacha20_poly1305<Backend>`. */
struct chacha20_poly1305 {
    /** The identifier, `aead_id`. */
    static constexpr std::uint16_t id = 0x0003;
    /** The size of the key, `Nk`. */
    static constexpr std::size_t key_size = 32;
    /** The size of the nonce, `Nn`. */
    static constexpr std::size_t nonce_size = 12;
    /** The size of the tag, `Nt`. */
    static constexpr std::size_t tag_size = 16;
    /** The AEAD's family, whose default backend a suite's `default_backends` takes. */
    using family_type = families::chacha20_poly1305;
    /**
     * The AEAD on a backend.
     *
     * @tparam Backend The backend.
     */
    template <class Backend>
    using aead_type = ciphers::chacha20_poly1305<Backend>;
};

/**
 * RFC 9180's export-only AEAD, 0xFFFF: a suite that only exports secrets, with no `seal` and no
 * `open`.
 */
struct export_only {
    /** The identifier, `aead_id`. */
    static constexpr std::uint16_t id = 0xFFFF;
};

}  // namespace cipher

/**
 * Whether `Cipher` is a cipher of an HPKE suite: `cipher::export_only`, or a tag with `id`,
 * `key_size` (`Nk`), `nonce_size` (`Nn`), `tag_size` (`Nt`), a `family_type` and an
 * `aead_type<Backend>` that is a `secret_key_encryption::aead::cipher` of those sizes.
 *
 * A cipher of `crypto::ciphers` is not one: the suite's parameter wraps it. Only the tags of
 * `hpke::cipher` are tested and supported (ruling R11).
 *
 * @tparam Cipher A tag type.
 */
template <class Cipher>
concept suite_cipher = std::same_as<Cipher, cipher::export_only> || requires {
    { Cipher::id } -> std::convertible_to<std::uint16_t>;
    { Cipher::key_size } -> std::convertible_to<std::size_t>;
    { Cipher::nonce_size } -> std::convertible_to<std::size_t>;
    { Cipher::tag_size } -> std::convertible_to<std::size_t>;
    typename Cipher::family_type;
    typename Cipher::template aead_type<detail::concept_check_backend>;
    requires secret_key_encryption::aead::cipher<
        typename Cipher::template aead_type<detail::concept_check_backend>>;
    requires Cipher::template aead_type<detail::concept_check_backend>::key_size ==
                 Cipher::key_size;
    requires Cipher::template aead_type<detail::concept_check_backend>::nonce_size ==
                 Cipher::nonce_size;
    requires Cipher::template aead_type<detail::concept_check_backend>::tag_size ==
                 Cipher::tag_size;
};

/**
 * Whether `Cipher` is a `suite_cipher` that seals and opens: every one but `cipher::export_only`.
 *
 * @tparam Cipher A tag type.
 */
template <class Cipher>
concept sealing_cipher = suite_cipher<Cipher> && !std::same_as<Cipher, cipher::export_only>;

static_assert(sealing_cipher<cipher::aes128_gcm>);
static_assert(sealing_cipher<cipher::aes256_gcm>);
static_assert(sealing_cipher<cipher::chacha20_poly1305>);
static_assert(suite_cipher<cipher::export_only> && !sealing_cipher<cipher::export_only>);

/**
 * The tag of a suite's backends when it names none: each family's default backend, the key
 * encapsulation's curve's for the key pairs and the cipher's for the AEAD.
 */
struct default_backends {};

/**
 * The tag of a suite's backends when the key pairs and the AEAD have different ones, as MLS's
 * suite 0x0001 natively without OpenSSL: X25519 on libsodium, AES-128-GCM on BearSSL.
 *
 * @tparam KeyBackend The key pairs' backend.
 * @tparam CipherBackend The AEAD's backend.
 */
template <class KeyBackend, class CipherBackend>
struct backends {};

template <class Suite>
class sender_context;

template <class Suite>
class recipient_context;

}  // namespace webcpp::crypto::public_key_encryption::hpke

namespace webcpp::crypto::detail {

/**
 * The key backend and the cipher backend of a suite's `Backend` (design B1): one backend serves
 * both.
 *
 * @tparam Backend The suite's backend argument.
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Cipher The cipher.
 */
template <class Backend, class KeyEncapsulation, class Cipher>
struct hpke_backends_of {
    /** The key pairs' backend. */
    using key_backend = Backend;
    /** The AEAD's backend. */
    using cipher_backend = Backend;
};

/**
 * `default_backends`: each family's default.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Cipher The cipher.
 */
template <class KeyEncapsulation, class Cipher>
struct hpke_backends_of<public_key_encryption::hpke::default_backends, KeyEncapsulation, Cipher> {
    /** The curve's default. */
    using key_backend = default_backend_t<typename KeyEncapsulation::family_type>;
    /** The AEAD's default. */
    using cipher_backend = default_backend_t<typename Cipher::family_type>;
};

/**
 * `default_backends` of an export-only suite: no AEAD, so no cipher backend.
 *
 * @tparam KeyEncapsulation The key encapsulation.
 */
template <class KeyEncapsulation>
struct hpke_backends_of<public_key_encryption::hpke::default_backends, KeyEncapsulation,
                        public_key_encryption::hpke::cipher::export_only> {
    /** The curve's default. */
    using key_backend = default_backend_t<typename KeyEncapsulation::family_type>;
    /** None. */
    using cipher_backend = void;
};

/**
 * `backends<KeyBackend, CipherBackend>`: one for each.
 *
 * @tparam KeyBackend The key pairs' backend.
 * @tparam CipherBackend The AEAD's backend.
 * @tparam KeyEncapsulation The key encapsulation.
 * @tparam Cipher The cipher.
 */
template <class KeyBackend, class CipherBackend, class KeyEncapsulation, class Cipher>
struct hpke_backends_of<public_key_encryption::hpke::backends<KeyBackend, CipherBackend>,
                        KeyEncapsulation, Cipher> {
    /** `KeyBackend`. */
    using key_backend = KeyBackend;
    /** `CipherBackend`. */
    using cipher_backend = CipherBackend;
};

/**
 * The key backend and the cipher backend of a suite.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
using hpke_backends_t =
    hpke_backends_of<typename Suite::backend_type, typename Suite::key_encapsulation_type,
                     typename Suite::cipher_type>;

/** What an export-only context holds in place of an AEAD: nothing. */
struct hpke_no_aead {};

/**
 * The AEAD a suite's contexts hold: its cipher's `aead_type` on the suite's cipher backend, or
 * `hpke_no_aead` for an export-only suite.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_aead_of {
    /** The AEAD. */
    using type =
        Suite::cipher_type::template aead_type<typename hpke_backends_t<Suite>::cipher_backend>;
};

/**
 * An export-only suite's: none.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
    requires std::same_as<typename Suite::cipher_type,
                          public_key_encryption::hpke::cipher::export_only>
struct hpke_aead_of<Suite> {
    /** None. */
    using type = hpke_no_aead;
};

/**
 * A suite's identifier, `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`
 * (RFC 9180 section 5.1).
 *
 * @tparam Suite The suite.
 */
template <class Suite>
inline constexpr std::array<std::uint8_t, 10> hpke_suite_identifier{
    'H',
    'P',
    'K',
    'E',
    static_cast<std::uint8_t>(Suite::key_encapsulation_type::id >> 8U),
    static_cast<std::uint8_t>(Suite::key_encapsulation_type::id & 0xffU),
    static_cast<std::uint8_t>(Suite::key_derivation_type::id >> 8U),
    static_cast<std::uint8_t>(Suite::key_derivation_type::id & 0xffU),
    static_cast<std::uint8_t>(Suite::cipher_type::id >> 8U),
    static_cast<std::uint8_t>(Suite::cipher_type::id & 0xffU),
};

/**
 * The key and the base nonce of a sealing suite's key schedule.
 *
 * @tparam Cipher The cipher.
 */
template <class Cipher>
struct hpke_aead_material {
    /** `key`, `Nk` bytes. */
    secure::secret<Cipher::key_size> key;
    /** `base_nonce`, `Nn` bytes, wiped by the owner. */
    std::array<std::uint8_t, Cipher::nonce_size> base_nonce{};

    /** Wipes the base nonce; the key wipes itself. */
    ~hpke_aead_material() { secure::erase_secret(base_nonce); }

    /** Default-constructible: zeros. */
    hpke_aead_material() noexcept = default;
    /** Not copyable: secrets. */
    hpke_aead_material(hpke_aead_material const&) = delete;
    /** Not copyable: secrets. */
    hpke_aead_material& operator=(hpke_aead_material const&) = delete;

    /**
     * Moves; the source's base nonce is wiped.
     *
     * @param moved_from The source.
     */
    hpke_aead_material(hpke_aead_material&& moved_from) noexcept
        : key(std::move(moved_from.key)), base_nonce(moved_from.base_nonce) {
        secure::erase_secret(moved_from.base_nonce);
    }

    /** Not move-assignable: made once. */
    hpke_aead_material& operator=(hpke_aead_material&&) = delete;
};

/** An export-only suite's key schedule computes no key and no base nonce. */
template <>
struct hpke_aead_material<public_key_encryption::hpke::cipher::export_only> {};

/**
 * The values of RFC 9180's key schedule (section 5.1): the context, the secret, the key and the
 * base nonce (none for an export-only suite), and the exporter secret.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_schedule {
    /** The hash size, `Nh`. */
    static constexpr std::size_t hash_size = Suite::key_derivation_type::hash_size;
    /** `key_schedule_context`, `mode || psk_id_hash || info_hash`: public. */
    std::array<std::uint8_t, 1 + (2 * hash_size)> key_schedule_context{};
    /** `secret`. */
    secure::secret<hash_size> secret;
    /** `key` and `base_nonce`. */
    hpke_aead_material<typename Suite::cipher_type> aead_material;
    /** `exporter_secret`. */
    secure::secret<hash_size> exporter_secret;
};

/**
 * RFC 9180's `KeySchedule` (section 5.1) with no `VerifyPSKInputs`: the mode follows from the
 * overload that was called, and the pre-shared key was checked by it (design D5).
 *
 * @tparam Suite The suite.
 * @param mode 0x00, 0x01, 0x02 or 0x03.
 * @param shared_secret The key encapsulation's shared secret.
 * @param application_info `info`, of any length.
 * @param pre_shared_key `psk`, empty in base and auth modes.
 * @param pre_shared_key_id `psk_id`, empty in base and auth modes.
 * @return The values; `backend_failure`.
 */
template <class Suite>
[[nodiscard]] boost::system::result<hpke_schedule<Suite>> hpke_key_schedule(
    std::uint8_t mode, std::span<std::uint8_t const> shared_secret,
    std::span<std::uint8_t const> application_info, std::span<std::uint8_t const> pre_shared_key,
    std::span<std::uint8_t const> pre_shared_key_id) noexcept {
    using key_derivation = Suite::key_derivation_type;
    constexpr std::size_t hash_size = key_derivation::hash_size;
    constexpr auto psk_id_hash_label = hpke_label("psk_id_hash");
    constexpr auto info_hash_label = hpke_label("info_hash");
    constexpr auto secret_label = hpke_label("secret");
    constexpr auto key_label = hpke_label("key");
    constexpr auto base_nonce_label = hpke_label("base_nonce");
    constexpr auto exporter_label = hpke_label("exp");
    auto const& suite_identifier = hpke_suite_identifier<Suite>;
    hpke_schedule<Suite> schedule;
    auto const psk_id_hash = hpke_labeled_extract<key_derivation>(
        {}, suite_identifier, psk_id_hash_label, pre_shared_key_id);
    if (!psk_id_hash) {
        return psk_id_hash.error();
    }
    auto const info_hash = hpke_labeled_extract<key_derivation>({}, suite_identifier,
                                                                info_hash_label, application_info);
    if (!info_hash) {
        return info_hash.error();
    }
    schedule.key_schedule_context[0] = mode;
    std::ranges::copy(psk_id_hash.unsafe_value().bytes(),
                      schedule.key_schedule_context.begin() + 1);
    std::ranges::copy(info_hash.unsafe_value().bytes(),
                      schedule.key_schedule_context.begin() + 1 + hash_size);
    auto extracted = hpke_labeled_extract<key_derivation>(shared_secret, suite_identifier,
                                                          secret_label, pre_shared_key);
    if (!extracted) {
        return extracted.error();
    }
    schedule.secret = std::move(extracted).unsafe_value();
    if constexpr (public_key_encryption::hpke::sealing_cipher<typename Suite::cipher_type>) {
        auto const key_done = hpke_labeled_expand<key_derivation>(
            schedule.secret.bytes(), suite_identifier, key_label, schedule.key_schedule_context,
            schedule.aead_material.key.writable());
        if (!key_done) {
            return key_done.error();
        }
        auto const nonce_done = hpke_labeled_expand<key_derivation>(
            schedule.secret.bytes(), suite_identifier, base_nonce_label,
            schedule.key_schedule_context, schedule.aead_material.base_nonce);
        if (!nonce_done) {
            return nonce_done.error();
        }
    }
    auto const exporter_done = hpke_labeled_expand<key_derivation>(
        schedule.secret.bytes(), suite_identifier, exporter_label, schedule.key_schedule_context,
        schedule.exporter_secret.writable());
    if (!exporter_done) {
        return exporter_done.error();
    }
    return schedule;
}

/**
 * The secret an export of `Length` bytes returns, `secure::secret<Length>`; outside 1 to `Max`,
 * whose export the build refuses with its own message, one byte, so that the refusal is alone.
 *
 * @tparam Length The export's length.
 * @tparam Max The suite's longest export.
 */
template <std::size_t Length, std::size_t Max>
using hpke_export_t = secure::secret<(Length >= 1 && Length <= Max) ? Length : 1>;

/**
 * What both contexts hold and do (design D6, B11): the AEAD, the base nonce, the exporter secret
 * and the sequence number; the work of `seal`, `open` and `export_secret` without a guard (the
 * public member holds it).
 *
 * @tparam Suite The suite.
 */
template <class Suite>
class hpke_context_core {
public:
    /** The AEAD, or `hpke_no_aead`. */
    using aead_type = hpke_aead_of<Suite>::type;
    /** The cipher tag. */
    using cipher_type = Suite::cipher_type;
    /** Whether the suite seals and opens. */
    static constexpr bool sealing = public_key_encryption::hpke::sealing_cipher<cipher_type>;
    /** The hash size, `Nh`. */
    static constexpr std::size_t hash_size = Suite::key_derivation_type::hash_size;
    /** The longest export, `255 * Nh`. */
    static constexpr std::size_t max_export_size = 255 * hash_size;
    /** The base nonce's storage: `Nn` bytes, or one unused byte for an export-only suite. */
    static constexpr std::size_t nonce_storage_size = [] {
        if constexpr (sealing) {
            return cipher_type::nonce_size;
        } else {
            return std::size_t{1};
        }
    }();

    /** The last sequence number, `2^64 - 1`, at which a context refuses (RFC 9180 section 5.2). */
    static constexpr std::uint64_t last_sequence = ~std::uint64_t{0};

    /** Empty: every call refuses with `invalid_state`. */
    hpke_context_core() noexcept = default;

    /**
     * Keyed from a key schedule's values: the AEAD is made from its key, which the schedule
     * wipes; its base nonce and exporter secret are taken.
     *
     * @param schedule The key schedule's values.
     * @return The core; the AEAD's `from_key` error.
     */
    [[nodiscard]] static boost::system::result<hpke_context_core> from_schedule(
        hpke_schedule<Suite>& schedule) noexcept {
        hpke_context_core made_core;
        if constexpr (sealing) {
            auto keyed_aead = aead_type::from_key(schedule.aead_material.key.bytes());
            if (!keyed_aead) {
                return keyed_aead.error();
            }
            made_core.aead_.emplace(std::move(keyed_aead).unsafe_value());
            made_core.base_nonce_ = schedule.aead_material.base_nonce;
        }
        made_core.exporter_secret_ = std::move(schedule.exporter_secret);
        made_core.keyed_ = true;
        return made_core;
    }

    /**
     * Keyed from a key schedule's values and the AEAD already made from its key, as the
     * asynchronous setups make it (`async_from_key`): the base nonce and the exporter secret are
     * taken.
     *
     * @param schedule The key schedule's values.
     * @param keyed_aead The AEAD of the schedule's key.
     * @return The core.
     */
    [[nodiscard]] static hpke_context_core from_schedule(hpke_schedule<Suite>& schedule,
                                                         aead_type&& keyed_aead) noexcept
        requires sealing
    {
        hpke_context_core made_core;
        made_core.aead_.emplace(std::move(keyed_aead));
        made_core.base_nonce_ = schedule.aead_material.base_nonce;
        made_core.exporter_secret_ = std::move(schedule.exporter_secret);
        made_core.keyed_ = true;
        return made_core;
    }

    /**
     * Moves; the source is wiped and empty. A source whose asynchronous message is in flight must
     * not move (the message keeps it until its completion): that asserts, and with assertions off
     * this core is made empty and the source is left to its message.
     *
     * @param moved_from The source.
     */
    hpke_context_core(hpke_context_core&& moved_from) noexcept { take(moved_from); }

    /**
     * Moves over this core, wiped first; the source is wiped and empty. Neither core may have an
     * asynchronous message in flight: that asserts, and with assertions off a source in flight
     * leaves this core empty and is left to its message, and a core in flight here is left
     * as it is, with the source, to its message.
     *
     * @param moved_from The source.
     * @return This core.
     */
    hpke_context_core& operator=(hpke_context_core&& moved_from) noexcept {
        if (this == &moved_from) {
            return *this;
        }
        BOOST_ASSERT_MSG(!in_flight_,
                         "webcpp::crypto: an HPKE context moved over while its own "
                         "asynchronous message is in flight");
        if (in_flight_) {
            // The message keeps this core until its completion: neither side changes.
            return *this;
        }
        forget();
        secure::erase_secret(exporter_secret_.writable());
        sequence_ = 0;
        keyed_ = false;
        take(moved_from);
        return *this;
    }

    /** Not copyable: a copy would reuse nonces. */
    hpke_context_core(hpke_context_core const&) = delete;
    /** Not copyable: a copy would reuse nonces. */
    hpke_context_core& operator=(hpke_context_core const&) = delete;

    /** Wipes the nonces; the AEAD and the exporter secret wipe themselves. */
    ~hpke_context_core() {
        secure::erase_secret(base_nonce_);
        secure::erase_secret(pending_nonce_);
    }

    /**
     * RFC 9180's `ContextS.Seal`: seals with the nonce of the sequence number, writes the
     * ciphertext then the tag, then increments the sequence number.
     *
     * @param associated_data `aad`.
     * @param plaintext `pt`, which may be the first bytes of `ciphertext`.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @return Nothing; `invalid_state`; `invalid_input_size`, `ciphertext` untouched;
     * `message_limit_reached`, nothing written; the AEAD's errors, `ciphertext` zeroed.
     */
    [[nodiscard]] boost::system::result<void> seal(std::span<std::uint8_t const> associated_data,
                                                   std::span<std::uint8_t const> plaintext,
                                                   std::span<std::uint8_t> ciphertext) noexcept
        requires sealing
    {
        constexpr std::size_t tag_size = cipher_type::tag_size;
        if (!keyed_ || !aead_.has_value() || in_flight_) {
            return error::invalid_state;
        }
        if (plaintext.size() > ~std::size_t{0} - tag_size ||
            ciphertext.size() != plaintext.size() + tag_size) {
            return error::invalid_input_size;
        }
        if (sequence_ == last_sequence) {
            return error::message_limit_reached;
        }
        auto const message_nonce = nonce();
        auto const sealed_bytes = ciphertext.first(plaintext.size());
        if (plaintext.data() != sealed_bytes.data()) {
            std::ranges::copy(plaintext, sealed_bytes.begin());
        }
        auto const tag = aead_->seal(message_nonce, associated_data, sealed_bytes);
        if (!tag) {
            secure::erase_secret(ciphertext);
            return tag.error();
        }
        std::copy_n(tag.unsafe_value().data(), tag_size,
                    ciphertext.subspan(plaintext.size()).begin());
        ++sequence_;
        return {};
    }

    /**
     * RFC 9180's `ContextR.Open`: opens with the nonce of the sequence number and, only when it
     * opened, increments the sequence number.
     *
     * @param associated_data `aad`.
     * @param ciphertext `ct`, the ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes, which may be the first bytes of
     * `ciphertext`.
     * @return Nothing; `invalid_state`; `invalid_input_size`, `plaintext` untouched;
     * `message_limit_reached`, nothing written; `authentication_failed` and the AEAD's other
     * errors, `plaintext` zeroed and the sequence number unchanged.
     */
    [[nodiscard]] boost::system::result<void> open(std::span<std::uint8_t const> associated_data,
                                                   std::span<std::uint8_t const> ciphertext,
                                                   std::span<std::uint8_t> plaintext) noexcept
        requires sealing
    {
        constexpr std::size_t tag_size = cipher_type::tag_size;
        if (!keyed_ || !aead_.has_value() || in_flight_) {
            return error::invalid_state;
        }
        if (ciphertext.size() < tag_size || plaintext.size() != ciphertext.size() - tag_size) {
            return error::invalid_input_size;
        }
        if (sequence_ == last_sequence) {
            return error::message_limit_reached;
        }
        auto const message_nonce = nonce();
        auto const encrypted_bytes = ciphertext.first(plaintext.size());
        if (encrypted_bytes.data() != plaintext.data()) {
            std::ranges::copy(encrypted_bytes, plaintext.begin());
        }
        auto const opened =
            aead_->open(message_nonce, associated_data, plaintext, ciphertext.last(tag_size));
        if (!opened) {
            secure::erase_secret(plaintext);
            return opened.error();
        }
        ++sequence_;
        return {};
    }

    /**
     * The first half of `seal` on an AEAD that completes by itself (`async.hpp`'s HPKE on the
     * browser): `seal`'s checks, a context with a message in flight refused too; then the nonce of
     * the sequence number kept in the core until the second half, the plaintext copied into the
     * ciphertext's first bytes, and the message marked in flight.
     *
     * @param plaintext `pt`, which may be the first bytes of `ciphertext`.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @return The bytes to seal in place, `ciphertext`'s first `plaintext.size()`; `seal`'s
     * refusals, with `ciphertext` untouched.
     */
    [[nodiscard]] boost::system::result<std::span<std::uint8_t>> begin_async_seal(
        std::span<std::uint8_t const> plaintext, std::span<std::uint8_t> ciphertext) noexcept
        requires sealing
    {
        constexpr std::size_t tag_size = cipher_type::tag_size;
        if (!keyed_ || !aead_.has_value() || in_flight_) {
            return error::invalid_state;
        }
        if (plaintext.size() > ~std::size_t{0} - tag_size ||
            ciphertext.size() != plaintext.size() + tag_size) {
            return error::invalid_input_size;
        }
        if (sequence_ == last_sequence) {
            return error::message_limit_reached;
        }
        pending_nonce_ = nonce();
        auto const sealed_bytes = ciphertext.first(plaintext.size());
        if (plaintext.data() != sealed_bytes.data()) {
            std::ranges::copy(plaintext, sealed_bytes.begin());
        }
        in_flight_ = true;
        return sealed_bytes;
    }

    /**
     * The second half of the asynchronous seal: the tag after the ciphertext and the sequence
     * number incremented, or, on an error (a cancellation included), the whole ciphertext zeroed
     * and the sequence number unchanged: the abandoned ciphertext never left the program.
     *
     * @param code The AEAD's completion.
     * @param tag The tag, read when `code` is clear.
     * @param ciphertext The ciphertext of `begin_async_seal`.
     */
    void end_async_seal(boost::system::error_code code, std::span<std::uint8_t const> tag,
                        std::span<std::uint8_t> ciphertext) noexcept
        requires sealing
    {
        constexpr std::size_t tag_size = cipher_type::tag_size;
        in_flight_ = false;
        secure::erase_secret(pending_nonce_);
        if (code || tag.size() < tag_size) {
            secure::erase_secret(ciphertext);
            return;
        }
        std::copy_n(tag.data(), tag_size, ciphertext.subspan(ciphertext.size() - tag_size).begin());
        ++sequence_;
    }

    /**
     * The first half of `open` on an AEAD that completes by itself: `open`'s checks, a context
     * with a message in flight refused too; then the nonce kept, the ciphertext's encrypted bytes
     * copied into the plaintext, and the message marked in flight.
     *
     * @param ciphertext `ct`, the ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes, which may be the first bytes of
     * `ciphertext`.
     * @return The bytes to open in place, `plaintext`; `open`'s refusals, with `plaintext`
     * untouched.
     */
    [[nodiscard]] boost::system::result<std::span<std::uint8_t>> begin_async_open(
        std::span<std::uint8_t const> ciphertext, std::span<std::uint8_t> plaintext) noexcept
        requires sealing
    {
        constexpr std::size_t tag_size = cipher_type::tag_size;
        if (!keyed_ || !aead_.has_value() || in_flight_) {
            return error::invalid_state;
        }
        if (ciphertext.size() < tag_size || plaintext.size() != ciphertext.size() - tag_size) {
            return error::invalid_input_size;
        }
        if (sequence_ == last_sequence) {
            return error::message_limit_reached;
        }
        pending_nonce_ = nonce();
        auto const encrypted_bytes = ciphertext.first(plaintext.size());
        if (encrypted_bytes.data() != plaintext.data()) {
            std::ranges::copy(encrypted_bytes, plaintext.begin());
        }
        in_flight_ = true;
        return plaintext;
    }

    /**
     * The second half of the asynchronous open: the sequence number incremented, or, on an error
     * (`authentication_failed`, a cancellation), the plaintext zeroed and the sequence number
     * unchanged.
     *
     * @param code The AEAD's completion.
     * @param plaintext The plaintext of `begin_async_open`.
     */
    void end_async_open(boost::system::error_code code, std::span<std::uint8_t> plaintext) noexcept
        requires sealing
    {
        in_flight_ = false;
        secure::erase_secret(pending_nonce_);
        if (code) {
            secure::erase_secret(plaintext);
            return;
        }
        ++sequence_;
    }

    /**
     * The AEAD, keyed: what the asynchronous halves seal and open with, between them.
     *
     * @return The AEAD.
     */
    [[nodiscard]] aead_type& aead() noexcept
        requires sealing
    {
        return *aead_;
    }

    /**
     * The nonce `begin_async_seal` or `begin_async_open` kept, valid until the second half.
     *
     * @return `Nn` bytes.
     */
    [[nodiscard]] std::span<std::uint8_t const> pending_nonce() const noexcept
        requires sealing
    {
        return pending_nonce_;
    }

    /**
     * RFC 9180's `Context.Export(exporter_context, L)`: `LabeledExpand(exporter_secret, "sec",
     * purpose, L)`, `L` the output's size.
     *
     * @param purpose `exporter_context`, of any length.
     * @param output 1 to `max_export_size` bytes.
     * @return Nothing; `invalid_input_size`, `output` untouched; `invalid_state`;
     * `backend_failure`.
     */
    [[nodiscard]] boost::system::result<void> export_secret(
        std::span<std::uint8_t const> purpose, std::span<std::uint8_t> output) const noexcept {
        constexpr auto secret_label = hpke_label("sec");
        if (output.empty() || output.size() > max_export_size) {
            return error::invalid_input_size;
        }
        if (!keyed_) {
            return error::invalid_state;
        }
        return hpke_labeled_expand<typename Suite::key_derivation_type>(
            exporter_secret_.bytes(), hpke_suite_identifier<Suite>, secret_label, purpose, output);
    }

    /**
     * `export_secret` into a secret of `Length` bytes, `Length` checked at compile time: outside
     * 1 to `max_export_size`, the build stops with the bounds, and with that error alone.
     *
     * @param purpose `exporter_context`, of any length.
     * @return The secret; `invalid_state`; `backend_failure`.
     */
    template <std::size_t Length>
    [[nodiscard]] boost::system::result<hpke_export_t<Length, max_export_size>> export_fixed(
        std::span<std::uint8_t const> purpose) const noexcept {
        if constexpr (Length < 1 || Length > max_export_size) {
            static_assert(dependent_false<hpke_export_t<Length, max_export_size>>,
                          "webcpp::crypto: an HPKE export is 1 to 255 times the key derivation's "
                          "hash size bytes (Suite::max_export_size).");
            return error::invalid_input_size;
        } else {
            secure::secret<Length> exported;
            auto const done = export_secret(purpose, exported.writable());
            if (!done) {
                return done.error();
            }
            return exported;
        }
    }

    /**
     * The sequence number, for the test seam.
     *
     * @return The number of messages sealed or opened.
     */
    [[nodiscard]] std::uint64_t sequence() const noexcept { return sequence_; }

    /**
     * Sets the sequence number, for the test seam.
     *
     * @param sequence_number The number.
     */
    void set_sequence(std::uint64_t sequence_number) noexcept { sequence_ = sequence_number; }

private:
    /** The nonce of the sequence number: `base_nonce XOR I2OSP(seq, Nn)`. */
    [[nodiscard]] std::array<std::uint8_t, nonce_storage_size> nonce() const noexcept
        requires sealing
    {
        auto message_nonce = base_nonce_;
        for (std::size_t byte_index = 0; byte_index < sizeof(std::uint64_t); ++byte_index) {
            message_nonce[nonce_storage_size - 1 - byte_index] ^=
                static_cast<std::uint8_t>((sequence_ >> (8U * byte_index)) & 0xffU);
        }
        return message_nonce;
    }

    /**
     * Takes `moved_from`'s keys and sequence number, which is left wiped and empty; a source whose
     * message is in flight is left to it, and this core stays empty.
     */
    void take(hpke_context_core& moved_from) noexcept {
        BOOST_ASSERT_MSG(!moved_from.in_flight_,
                         "webcpp::crypto: an HPKE context moved while its asynchronous message is "
                         "in flight");
        if (moved_from.in_flight_) {
            return;
        }
        aead_ = std::move(moved_from.aead_);
        base_nonce_ = moved_from.base_nonce_;
        exporter_secret_ = std::move(moved_from.exporter_secret_);
        sequence_ = std::exchange(moved_from.sequence_, 0);
        keyed_ = std::exchange(moved_from.keyed_, false);
        moved_from.forget();
    }

    /** Leaves this core empty: the AEAD dropped, the base nonce wiped. */
    void forget() noexcept {
        aead_.reset();
        secure::erase_secret(base_nonce_);
    }

    std::optional<aead_type> aead_;
    std::array<std::uint8_t, nonce_storage_size> base_nonce_{};
    secure::secret<hash_size> exporter_secret_;
    std::array<std::uint8_t, nonce_storage_size> pending_nonce_{};
    std::uint64_t sequence_ = 0;
    bool keyed_ = false;
    bool in_flight_ = false;
};

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::public_key_encryption::hpke {

/**
 * The sender's context of a suite (RFC 9180's `Context<S>`), which `begin_sending` makes: it
 * seals messages in order, exports secrets, and holds the encapsulated key to send.
 *
 * It is move-only, since a copy would reuse nonces; moved from, every member refuses with
 * `invalid_state`. It wipes its secrets when moved from and destroyed. It is not thread-safe:
 * one context serves one ordered stream of messages.
 *
 * @tparam Suite The suite, a specialisation of `hpke::suite`.
 */
template <class Suite>
class sender_context {
    friend struct detail::hpke_access;
    // The asynchronous family's error completions make the empty context.
    friend struct detail::async_access;

public:
    /** The suite. */
    using suite_type = Suite;
    /** The encapsulated key's type. */
    using encapsulated_key_type = Suite::encapsulated_key_type;
    /** The longest export, `255 * Nh` bytes. */
    static constexpr std::size_t max_export_size = Suite::max_export_size;

    /**
     * Moves the context; the source is wiped and refuses every call.
     *
     * @param moved_from The context moved from.
     */
    sender_context(sender_context&& moved_from) noexcept
        : core_(std::move(moved_from.core_)),
          encapsulated_key_(std::exchange(moved_from.encapsulated_key_, encapsulated_key_type{})) {}

    /**
     * Moves over this context, wiped first; the source is wiped and refuses every call.
     *
     * @param moved_from The context moved from.
     * @return This context.
     */
    sender_context& operator=(sender_context&& moved_from) noexcept {
        if (this != &moved_from) {
            core_ = std::move(moved_from.core_);
            encapsulated_key_ =
                std::exchange(moved_from.encapsulated_key_, encapsulated_key_type{});
        }
        return *this;
    }

    /** Not copyable: a copy would reuse nonces. */
    sender_context(sender_context const&) = delete;
    /** Not copyable: a copy would reuse nonces. */
    sender_context& operator=(sender_context const&) = delete;

    /** Wipes the key, the base nonce and the exporter secret. */
    ~sender_context() = default;

    /**
     * The encapsulated key `begin_sending` produced, which the recipient's `begin_receiving`
     * takes: send it with the ciphertexts.
     *
     * @return The key; its zero value moved from.
     */
    [[nodiscard]] encapsulated_key_type const& encapsulated_key() const noexcept {
        return encapsulated_key_;
    }

    /**
     * Seals the next message (RFC 9180's `ContextS.Seal`): writes the ciphertext followed by the
     * tag, under the nonce of the context's sequence number, which it then increments.
     *
     * `plaintext` may be the first bytes of `ciphertext`, sealed in place; it overlaps
     * `ciphertext` in no other way. An export-only suite has no `seal`: the call stops the build.
     *
     * @param associated_data Authenticated, not encrypted; of any length.
     * @param plaintext The message, of any length, empty included.
     * @param ciphertext `plaintext.size() + Suite::tag_size` bytes.
     * @return Nothing; `invalid_state` moved from; `invalid_input_size` for a `ciphertext` of
     * another size, untouched; `message_limit_reached` when the context has sealed `2^64 - 1`
     * messages, nothing written; `message_too_long` and `backend_failure`, the AEAD's,
     * `ciphertext` zeroed.
     */
    [[nodiscard]] boost::system::result<void> seal(std::span<std::uint8_t const> associated_data,
                                                   std::span<std::uint8_t const> plaintext,
                                                   std::span<std::uint8_t> ciphertext) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!sealing_cipher<typename Suite::cipher_type>) {
            static_assert(detail::dependent_false<Suite>,
                          "webcpp::crypto: an export-only HPKE suite only exports: it has no seal "
                          "or open. Call export_secret, or name a cipher that seals "
                          "(hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).");
            return error::invalid_state;
        } else {
            return core_.seal(associated_data, plaintext, ciphertext);
        }
    }

    /**
     * Seals the next message, asynchronously: `seal` run when the operation is initiated, its
     * result posted to `completion_executor`; the member form of
     * `hpke::async_seal(completion_executor, sender, associated_data, plaintext, ciphertext,
     * completion_token)`, which calls it.
     *
     * On an AEAD that completes by itself (the browser's), the AEAD's `async_seal` with the nonce
     * of the sequence number; the sequence number is incremented at its completion, and an error
     * (a cancellation included) zeroes `ciphertext` and leaves the sequence number as it was. While
     * it is in flight every message call of the context refuses with `invalid_state`.
     *
     * The context and the spans' bytes are the caller's until the completion. Declared here and
     * defined in `<webcpp/crypto/async.hpp>`, which a program includes to call it, with
     * `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam CompletionToken Any completion token for the signature
     * `void(boost::system::error_code)`.
     * @param completion_executor The executor the completion is posted to.
     * @param associated_data Authenticated, not encrypted.
     * @param plaintext The message.
     * @param ciphertext `plaintext.size() + Suite::tag_size` bytes.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code)`: `seal`'s error.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_seal(Executor const& completion_executor,
                    std::span<std::uint8_t const> associated_data,
                    std::span<std::uint8_t const> plaintext, std::span<std::uint8_t> ciphertext,
                    CompletionToken&& completion_token);

    /**
     * Exports a secret of `Length` bytes (RFC 9180's `Context.Export`), which the recipient's
     * context exports too: `LabeledExpand(exporter_secret, "sec", purpose, Length)`.
     *
     * It changes nothing: the sequence number is untouched.
     *
     * @tparam Length 1 to `max_export_size`, checked at compile time.
     * @param purpose `exporter_context`: what the secret is for, of any length.
     * @return The secret; `invalid_state` moved from; `backend_failure`.
     */
    template <std::size_t Length>
    [[nodiscard]] boost::system::result<detail::hpke_export_t<Length, max_export_size>>
    export_secret(std::span<std::uint8_t const> purpose) const noexcept {
        secure::timing_guard const timing_scope;
        return core_.template export_fixed<Length>(purpose);
    }

    /**
     * Exports a secret into `output`, of a length known at run time (RFC 9180's
     * `Context.Export`, `L` the output's size).
     *
     * @param purpose `exporter_context`, of any length.
     * @param output 1 to `max_export_size` bytes.
     * @return Nothing; `invalid_input_size` for an empty or longer `output`, untouched;
     * `invalid_state` moved from; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<void> export_secret(
        std::span<std::uint8_t const> purpose, std::span<std::uint8_t> output) const noexcept {
        secure::timing_guard const timing_scope;
        return core_.export_secret(purpose, output);
    }

private:
    sender_context() noexcept = default;

    sender_context(detail::hpke_context_core<Suite>&& made_core,
                   encapsulated_key_type const& made_key) noexcept
        : core_(std::move(made_core)), encapsulated_key_(made_key) {}

    detail::hpke_context_core<Suite> core_;
    encapsulated_key_type encapsulated_key_;
};

/**
 * The recipient's context of a suite (RFC 9180's `Context<R>`), which `begin_receiving` makes: it
 * opens messages in the order they were sealed, and exports secrets.
 *
 * It is move-only; moved from, every member refuses with `invalid_state`. It wipes its secrets
 * when moved from and destroyed. It is not thread-safe. A message that does not open leaves the
 * sequence number where it was, so the next message is still expected; a lost message ends the
 * stream (RFC 9180 section 5.2).
 *
 * @tparam Suite The suite, a specialisation of `hpke::suite`.
 */
template <class Suite>
class recipient_context {
    friend struct detail::hpke_access;
    // The asynchronous family's error completions make the empty context.
    friend struct detail::async_access;

public:
    /** The suite. */
    using suite_type = Suite;
    /** The longest export, `255 * Nh` bytes. */
    static constexpr std::size_t max_export_size = Suite::max_export_size;

    /**
     * Moves the context; the source is wiped and refuses every call.
     *
     * @param moved_from The context moved from.
     */
    recipient_context(recipient_context&& moved_from) noexcept = default;

    /**
     * Moves over this context, wiped first; the source is wiped and refuses every call.
     *
     * @param moved_from The context moved from.
     * @return This context.
     */
    recipient_context& operator=(recipient_context&& moved_from) noexcept = default;

    /** Not copyable: a copy would reuse nonces. */
    recipient_context(recipient_context const&) = delete;
    /** Not copyable: a copy would reuse nonces. */
    recipient_context& operator=(recipient_context const&) = delete;

    /** Wipes the key, the base nonce and the exporter secret. */
    ~recipient_context() = default;

    /**
     * Opens the next message (RFC 9180's `ContextR.Open`): the ciphertext followed by its tag,
     * under the nonce of the context's sequence number, which it increments only when the message
     * opened.
     *
     * `plaintext` may be the first bytes of `ciphertext`, opened in place; it overlaps
     * `ciphertext` in no other way. An export-only suite has no `open`: the call stops the build.
     *
     * @param associated_data The associated data of the seal.
     * @param ciphertext The ciphertext then the tag, at least `Suite::tag_size` bytes.
     * @param plaintext `ciphertext.size() - Suite::tag_size` bytes.
     * @return Nothing; `invalid_state` moved from; `invalid_input_size` for a `ciphertext`
     * shorter than the tag or a `plaintext` of another size, untouched; `message_limit_reached`;
     * `authentication_failed` when the message, its associated data or its order differs, or
     * the context is not the sender's, `plaintext` zeroed and the sequence number unchanged.
     */
    [[nodiscard]] boost::system::result<void> open(std::span<std::uint8_t const> associated_data,
                                                   std::span<std::uint8_t const> ciphertext,
                                                   std::span<std::uint8_t> plaintext) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (!sealing_cipher<typename Suite::cipher_type>) {
            static_assert(detail::dependent_false<Suite>,
                          "webcpp::crypto: an export-only HPKE suite only exports: it has no seal "
                          "or open. Call export_secret, or name a cipher that seals "
                          "(hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).");
            return error::invalid_state;
        } else {
            return core_.open(associated_data, ciphertext, plaintext);
        }
    }

    /**
     * Opens the next message, asynchronously: `open` run when the operation is initiated, its
     * result posted to `completion_executor`; the member form of
     * `hpke::async_open(completion_executor, recipient, associated_data, ciphertext, plaintext,
     * completion_token)`, which calls it.
     *
     * On an AEAD that completes by itself (the browser's), the AEAD's `async_open` with the nonce
     * of the sequence number; the sequence number is incremented at its completion, and an error
     * (`authentication_failed`, a cancellation) zeroes `plaintext` and leaves the sequence number
     * as it was. While it is in flight every message call of the context refuses with
     * `invalid_state`.
     *
     * The context and the spans' bytes are the caller's until the completion. Declared here and
     * defined in `<webcpp/crypto/async.hpp>`, which a program includes to call it, with
     * `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam CompletionToken Any completion token for the signature
     * `void(boost::system::error_code)`.
     * @param completion_executor The executor the completion is posted to.
     * @param associated_data The associated data of the seal.
     * @param ciphertext The ciphertext then the tag.
     * @param plaintext `ciphertext.size() - Suite::tag_size` bytes.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code)`: `open`'s error.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    auto async_open(Executor const& completion_executor,
                    std::span<std::uint8_t const> associated_data,
                    std::span<std::uint8_t const> ciphertext, std::span<std::uint8_t> plaintext,
                    CompletionToken&& completion_token);

    /**
     * Exports a secret of `Length` bytes (RFC 9180's `Context.Export`), the one the sender's
     * context exports for the same purpose.
     *
     * @tparam Length 1 to `max_export_size`, checked at compile time.
     * @param purpose `exporter_context`: what the secret is for, of any length.
     * @return The secret; `invalid_state` moved from; `backend_failure`.
     */
    template <std::size_t Length>
    [[nodiscard]] boost::system::result<detail::hpke_export_t<Length, max_export_size>>
    export_secret(std::span<std::uint8_t const> purpose) const noexcept {
        secure::timing_guard const timing_scope;
        return core_.template export_fixed<Length>(purpose);
    }

    /**
     * Exports a secret into `output`, of a length known at run time.
     *
     * @param purpose `exporter_context`, of any length.
     * @param output 1 to `max_export_size` bytes.
     * @return Nothing; `invalid_input_size` for an empty or longer `output`, untouched;
     * `invalid_state` moved from; `backend_failure`.
     */
    [[nodiscard]] boost::system::result<void> export_secret(
        std::span<std::uint8_t const> purpose, std::span<std::uint8_t> output) const noexcept {
        secure::timing_guard const timing_scope;
        return core_.export_secret(purpose, output);
    }

private:
    recipient_context() noexcept = default;

    explicit recipient_context(detail::hpke_context_core<Suite>&& made_core) noexcept
        : core_(std::move(made_core)) {}

    detail::hpke_context_core<Suite> core_;
};

}  // namespace webcpp::crypto::public_key_encryption::hpke

#endif  // WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_CONTEXT_HPP
