// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 HPKE, RFC 9180's Hybrid Public Key Encryption, composed from crypto's own primitives:
 `hpke::suite<KeyEncapsulation, KeyDerivation, Cipher[, Backend]>`, whose `begin_sending` and
 `begin_receiving` make the two contexts, whose single-shot `seal` and `open` encrypt one message
 to a public key, and whose `derive_from_seed` is RFC 9180's `DeriveKeyPair`; with the free forms
 of each in `hpke`.

 The mode follows from the arguments, with no mode tag: `begin_sending(recipient_public_key,
 application_info)` is base mode; adding an `hpke::pre_shared_key{key, id}` is psk; adding the
 sender's key pair is auth; both, in that order, auth_psk. `begin_receiving` mirrors it with the
 sender's public key. An argument list that is none of those stops the build with one message
 listing them. No variable-length input has a cap (MLS puts kilobytes into `application_info`);
 nothing is allocated.

 It includes its three parts, `hpke/key_derivation.hpp`, `hpke/key_encapsulation.hpp` and
 `hpke/context.hpp`; each suite's key pairs and AEAD are their families' on their backends, whose
 headers come with the curves' and ciphers' headers when the program links the defaults.

 @code
 // exe app : app.cpp /webcpp/crypto//crypto /webcpp/crypto//x25519-default
 //     /webcpp/crypto//gcm-default ;
 namespace hpke = webcpp::crypto::public_key_encryption::hpke;
 // MLS's suite 0x0001: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM.
 using mls_suite = hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                               hpke::key_derivation::hkdf_sha256, hpke::cipher::aes128_gcm>;
 auto sender = mls_suite::begin_sending(recipient_public_key, application_info);
 // sender->encapsulated_key() goes to the recipient with each sender->seal(...)'s output.
 @endcode

 @see "HPKE (RFC 9180)", in the guide.
*/
#ifndef WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_HPP
#define WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/context.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/key_derivation.hpp>
#include <webcpp/crypto/public_key_encryption/hpke/key_encapsulation.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

namespace webcpp::crypto::public_key_encryption::hpke {

/**
 * A pre-shared key and its identifier (RFC 9180's `psk` and `psk_id`), written
 * `hpke::pre_shared_key{key, id}` at the call that sets up psk or auth_psk mode.
 *
 * It views the caller's bytes and owns nothing: the caller keeps the key and erases it with
 * `secure::erase_secret`. A key shorter than 32 bytes and an empty id are refused.
 */
struct pre_shared_key {
    /** The key, at least 32 bytes of entropy; no upper bound. */
    std::span<std::uint8_t const> key{};
    /** The key's identifier, not empty; no upper bound, any bytes. */
    std::span<std::uint8_t const> id{};
};

template <key_encapsulation_mechanism KeyEncapsulation, key_derivation_function KeyDerivation,
          suite_cipher Cipher, class Backend>
struct suite;

}  // namespace webcpp::crypto::public_key_encryption::hpke

namespace webcpp::crypto::detail {

/**
 * Whether `Type` is an `hpke::suite`.
 *
 * @tparam Type A type.
 */
template <class Type>
inline constexpr bool is_hpke_suite_v = false;

template <class KeyEncapsulation, class KeyDerivation, class Cipher, class Backend>
inline constexpr bool is_hpke_suite_v<
    public_key_encryption::hpke::suite<KeyEncapsulation, KeyDerivation, Cipher, Backend>> = true;

/**
 * The types of a call's arguments, which a catch-all's assertion names so that it fails only when
 * the catch-all is called.
 *
 * @tparam Arguments The arguments' types.
 */
template <class... Arguments>
struct hpke_arguments {};

/**
 * Whether `Type` is an HPKE context, a sender's or a recipient's.
 *
 * @tparam Type A type.
 */
template <class Type>
inline constexpr bool is_hpke_context_v = false;

template <class Suite>
inline constexpr bool is_hpke_context_v<public_key_encryption::hpke::sender_context<Suite>> = true;

template <class Suite>
inline constexpr bool is_hpke_context_v<public_key_encryption::hpke::recipient_context<Suite>> =
    true;

/**
 * The size of a suite's tag, which a suite that seals names.
 *
 * @tparam Cipher The cipher.
 */
template <class Cipher>
struct hpke_tag_size {
    /** The tag's size, `Nt`, by which a ciphertext is longer than its plaintext. */
    static constexpr std::size_t tag_size = Cipher::tag_size;
};

/** An export-only suite has no tag. */
template <>
struct hpke_tag_size<public_key_encryption::hpke::cipher::export_only> {};

/**
 * The argument lists of the four modes, declared only, which the catch-alls of `begin_sending`,
 * `begin_receiving`, `seal` and `open` test a call against (design B2).
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_forms {
    /** A view of bytes. */
    using bytes = std::span<std::uint8_t const>;
    /** A writable view of bytes. */
    using output = std::span<std::uint8_t>;
    /** The public key. */
    using public_key = Suite::public_key_type;
    /** The key pair. */
    using keypair = Suite::recipient_keypair_type;
    /** The encapsulated key. */
    using encapsulated = Suite::encapsulated_key_type;
    /** The pre-shared key. */
    using shared = public_key_encryption::hpke::pre_shared_key;

    /** Base. */
    static void sending(public_key const&, bytes);
    /** Psk. */
    static void sending(public_key const&, bytes, shared const&);
    /** Auth. */
    static void sending(public_key const&, bytes, keypair const&);
    /** Auth_psk. */
    static void sending(public_key const&, bytes, shared const&, keypair const&);
    /** Base. */
    static void receiving(encapsulated const&, keypair const&, bytes);
    /** Psk. */
    static void receiving(encapsulated const&, keypair const&, bytes, shared const&);
    /** Auth. */
    static void receiving(encapsulated const&, keypair const&, bytes, public_key const&);
    /** Auth_psk. */
    static void receiving(encapsulated const&, keypair const&, bytes, shared const&,
                          public_key const&);
    /** Base. */
    static void sealing(public_key const&, bytes, bytes, bytes, output);
    /** Psk. */
    static void sealing(public_key const&, bytes, bytes, bytes, output, shared const&);
    /** Auth. */
    static void sealing(public_key const&, bytes, bytes, bytes, output, keypair const&);
    /** Auth_psk. */
    static void sealing(public_key const&, bytes, bytes, bytes, output, shared const&,
                        keypair const&);
    /** Base. */
    static void opening(encapsulated const&, keypair const&, bytes, bytes, bytes, output);
    /** Psk. */
    static void opening(encapsulated const&, keypair const&, bytes, bytes, bytes, output,
                        shared const&);
    /** Auth. */
    static void opening(encapsulated const&, keypair const&, bytes, bytes, bytes, output,
                        public_key const&);
    /** Auth_psk. */
    static void opening(encapsulated const&, keypair const&, bytes, bytes, bytes, output,
                        shared const&, public_key const&);
};

/**
 * Whether `Arguments` are one of `begin_sending`'s four argument lists.
 *
 * @tparam Suite The suite.
 * @tparam Arguments The arguments' types.
 */
template <class Suite, class... Arguments>
concept hpke_sending_arguments = requires(Arguments&&... arguments) {
    hpke_forms<Suite>::sending(std::forward<Arguments>(arguments)...);
};

/**
 * Whether `Arguments` are one of `begin_receiving`'s four argument lists.
 *
 * @tparam Suite The suite.
 * @tparam Arguments The arguments' types.
 */
template <class Suite, class... Arguments>
concept hpke_receiving_arguments = requires(Arguments&&... arguments) {
    hpke_forms<Suite>::receiving(std::forward<Arguments>(arguments)...);
};

/**
 * Whether `Arguments` are one of the single-shot `seal`'s four argument lists.
 *
 * @tparam Suite The suite.
 * @tparam Arguments The arguments' types.
 */
template <class Suite, class... Arguments>
concept hpke_sealing_arguments = requires(Arguments&&... arguments) {
    hpke_forms<Suite>::sealing(std::forward<Arguments>(arguments)...);
};

/**
 * Whether `Arguments` are one of the single-shot `open`'s four argument lists.
 *
 * @tparam Suite The suite.
 * @tparam Arguments The arguments' types.
 */
template <class Suite, class... Arguments>
concept hpke_opening_arguments = requires(Arguments&&... arguments) {
    hpke_forms<Suite>::opening(std::forward<Arguments>(arguments)...);
};

/** The setups of a suite (defined below). */
template <class Suite>
struct hpke_setup;

/**
 * The maker of HPKE's contexts and the seam of its tests (ruling R9): the deterministic
 * ephemeral key of RFC 9180's test vectors and a context's sequence number.
 */
struct hpke_access {
    /**
     * Makes a sender's context from its core and its encapsulated key.
     *
     * @tparam Suite The suite.
     * @param made_core The keyed core.
     * @param made_key The encapsulated key.
     * @return The context.
     */
    template <class Suite>
    [[nodiscard]] static boost::system::result<public_key_encryption::hpke::sender_context<Suite>>
    made_sender(hpke_context_core<Suite>&& made_core,
                Suite::encapsulated_key_type const& made_key) noexcept {
        public_key_encryption::hpke::sender_context<Suite> made_context(std::move(made_core),
                                                                        made_key);
        return made_context;
    }

    /**
     * Makes a recipient's context from its core.
     *
     * @tparam Suite The suite.
     * @param made_core The keyed core.
     * @return The context.
     */
    template <class Suite>
    [[nodiscard]] static boost::system::result<
        public_key_encryption::hpke::recipient_context<Suite>>
    made_recipient(hpke_context_core<Suite>&& made_core) noexcept {
        public_key_encryption::hpke::recipient_context<Suite> made_context(std::move(made_core));
        return made_context;
    }

    /**
     * The test seam (ruling R9): `begin_sending` with an ephemeral key pair derived from
     * `ephemeral_seed`, as RFC 9180's test vectors give it (`ikmE`). A program that uses it reuses
     * an ephemeral key at its own peril.
     *
     * @tparam Suite The suite.
     * @param ephemeral_seed `ikmE`.
     * @param recipient_public_key `pkR`.
     * @param application_info `info`.
     * @param pre_shared_key The pre-shared key, or null.
     * @param sender_keypair `skS`, or null.
     * @return What `begin_sending` returns.
     */
    template <class Suite>
    [[nodiscard]] static boost::system::result<public_key_encryption::hpke::sender_context<Suite>>
    begin_sending_with_ephemeral_seed(
        std::span<std::uint8_t const> ephemeral_seed,
        Suite::public_key_type const& recipient_public_key,
        std::span<std::uint8_t const> application_info,
        public_key_encryption::hpke::pre_shared_key const* pre_shared_key,
        Suite::sender_keypair_type const* sender_keypair) noexcept {
        return hpke_setup<Suite>::send(recipient_public_key, application_info, pre_shared_key,
                                       sender_keypair, &ephemeral_seed);
    }

    /**
     * The test seam's asynchronous form: `begin_sending_with_ephemeral_seed` as
     * `Suite::async_begin_sending` runs it, the ephemeral key pair derived from `ephemeral_seed` in
     * C++ and imported by `async_from_secret` on a suite with a step on a backend that completes by
     * itself. Defined in `<webcpp/crypto/async.hpp>`.
     *
     * @tparam Suite The suite.
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam CompletionToken Any completion token for the signature
     * `void(boost::system::error_code, Suite::sender_context_type)`.
     * @param completion_executor The executor the completion is posted to.
     * @param ephemeral_seed `ikmE`, the caller's until the completion.
     * @param recipient_public_key `pkR`.
     * @param application_info `info`.
     * @param pre_shared_key The pre-shared key, or null.
     * @param sender_keypair `skS`, or null.
     * @param completion_token The completion token.
     * @return What the completion token's `async_result` gives.
     */
    template <class Suite, class Executor, class CompletionToken>
    static auto async_begin_sending_with_ephemeral_seed(
        Executor const& completion_executor, std::span<std::uint8_t const> ephemeral_seed,
        Suite::public_key_type const& recipient_public_key,
        std::span<std::uint8_t const> application_info,
        public_key_encryption::hpke::pre_shared_key const* pre_shared_key,
        Suite::sender_keypair_type const* sender_keypair, CompletionToken&& completion_token);

    /**
     * A context's core, which the asynchronous message of a context on an AEAD that completes by
     * itself drives (`async.hpp`).
     *
     * @tparam Context A sender's or a recipient's context.
     * @param context The context.
     * @return Its core.
     */
    template <class Context>
    [[nodiscard]] static auto& core(Context& context) noexcept {
        return context.core_;
    }

    /**
     * A context's sequence number.
     *
     * @tparam Context A sender's or a recipient's context.
     * @param context The context.
     * @return Its sequence number.
     */
    template <class Context>
    [[nodiscard]] static std::uint64_t sequence(Context const& context) noexcept {
        return context.core_.sequence();
    }

    /**
     * Sets a context's sequence number, to check the last message without 2^64 seals.
     *
     * @tparam Context A sender's or a recipient's context.
     * @param context The context.
     * @param sequence_number The number.
     */
    template <class Context>
    static void set_sequence(Context& context, std::uint64_t sequence_number) noexcept {
        context.core_.set_sequence(sequence_number);
    }
};

/**
 * The two setups of a suite (RFC 9180 section 5.1.1 to 5.1.4), every mode in one: a null
 * pre-shared key or sender's key leaves the mode without it.
 *
 * @tparam Suite The suite.
 */
template <class Suite>
struct hpke_setup {
    /** The key encapsulation. */
    using key_encapsulation = Suite::key_encapsulation_type;
    /** The key pairs' backend. */
    using key_backend = hpke_backends_t<Suite>::key_backend;
    /** The DHKEM on the key backend. */
    using dhkem = hpke_dhkem<key_encapsulation, key_backend>;
    /** The key pair. */
    using keypair_type = Suite::recipient_keypair_type;
    /** The public key. */
    using public_key_type = Suite::public_key_type;
    /** The pre-shared key. */
    using shared_key = public_key_encryption::hpke::pre_shared_key;

    /**
     * RFC 9180's lower bounds of a pre-shared key (ruling R6).
     *
     * @param pre_shared_key The pre-shared key, or null.
     * @return Nothing; `invalid_key_size` for a key shorter than 32 bytes; `invalid_input_size`
     * for an empty id.
     */
    [[nodiscard]] static boost::system::result<void> checked(
        shared_key const* pre_shared_key) noexcept {
        if (pre_shared_key == nullptr) {
            return {};
        }
        if (pre_shared_key->key.size() < 32) {
            return error::invalid_key_size;
        }
        if (pre_shared_key->id.empty()) {
            return error::invalid_input_size;
        }
        return {};
    }

    /**
     * The mode of a setup: 0x00 base, 0x01 psk, 0x02 auth, 0x03 auth_psk.
     *
     * @param with_key Whether a pre-shared key is given.
     * @param with_sender Whether the sender is authenticated.
     * @return The mode.
     */
    [[nodiscard]] static constexpr std::uint8_t mode_of(bool with_key, bool with_sender) noexcept {
        return static_cast<std::uint8_t>((with_key ? 1U : 0U) | (with_sender ? 2U : 0U));
    }

    /**
     * RFC 9180's `SetupBaseS` to `SetupAuthPSKS`: the key encapsulation with an ephemeral key pair
     * drawn by `generate()`, or derived from `ephemeral_seed` for the test seam, then the key
     * schedule.
     *
     * @param recipient_public_key `pkR`.
     * @param application_info `info`.
     * @param pre_shared_key The pre-shared key, or null.
     * @param sender_keypair `skS`, or null.
     * @param ephemeral_seed The test seam's `ikmE`, or null.
     * @return The sender's context, or the first error.
     */
    [[nodiscard]] static boost::system::result<public_key_encryption::hpke::sender_context<Suite>>
    send(public_key_type const& recipient_public_key,
         std::span<std::uint8_t const> application_info, shared_key const* pre_shared_key,
         keypair_type const* sender_keypair,
         std::span<std::uint8_t const> const* ephemeral_seed) noexcept {
        auto const key_checked = checked(pre_shared_key);
        if (!key_checked) {
            return key_checked.error();
        }
        auto const ephemeral_keypair =
            ephemeral_seed != nullptr
                ? key_encapsulation::template derive_from_seed<key_backend>(*ephemeral_seed)
                : keypair_type::generate();
        if (!ephemeral_keypair) {
            return ephemeral_keypair.error();
        }
        auto encapsulated = dhkem::encapsulate(recipient_public_key,
                                               ephemeral_keypair.unsafe_value(), sender_keypair);
        if (!encapsulated) {
            return encapsulated.error();
        }
        auto core = keyed_core(mode_of(pre_shared_key != nullptr, sender_keypair != nullptr),
                               encapsulated.unsafe_value().shared_secret.bytes(), application_info,
                               pre_shared_key);
        if (!core) {
            return core.error();
        }
        return hpke_access::made_sender<Suite>(std::move(core).unsafe_value(),
                                               encapsulated.unsafe_value().encapsulated_key);
    }

    /**
     * RFC 9180's `SetupBaseR` to `SetupAuthPSKR`: the key decapsulation, then the key schedule.
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair `skR`.
     * @param application_info `info`.
     * @param pre_shared_key The pre-shared key, or null.
     * @param sender_public_key `pkS`, or null.
     * @return The recipient's context, or the first error.
     */
    [[nodiscard]] static boost::system::result<
        public_key_encryption::hpke::recipient_context<Suite>>
    receive(Suite::encapsulated_key_type const& encapsulated_key,
            keypair_type const& recipient_keypair, std::span<std::uint8_t const> application_info,
            shared_key const* pre_shared_key, public_key_type const* sender_public_key) noexcept {
        auto const key_checked = checked(pre_shared_key);
        if (!key_checked) {
            return key_checked.error();
        }
        auto const shared_secret =
            dhkem::decapsulate(encapsulated_key, recipient_keypair, sender_public_key);
        if (!shared_secret) {
            return shared_secret.error();
        }
        auto core =
            keyed_core(mode_of(pre_shared_key != nullptr, sender_public_key != nullptr),
                       shared_secret.unsafe_value().bytes(), application_info, pre_shared_key);
        if (!core) {
            return core.error();
        }
        return hpke_access::made_recipient<Suite>(std::move(core).unsafe_value());
    }

private:
    /**
     * The key schedule and the AEAD keyed from it.
     *
     * @param mode The mode.
     * @param shared_secret The key encapsulation's shared secret.
     * @param application_info `info`.
     * @param pre_shared_key The pre-shared key, or null.
     * @return The context's core; the first error.
     */
    [[nodiscard]] static boost::system::result<hpke_context_core<Suite>> keyed_core(
        std::uint8_t mode, std::span<std::uint8_t const> shared_secret,
        std::span<std::uint8_t const> application_info, shared_key const* pre_shared_key) noexcept {
        auto schedule = hpke_key_schedule<Suite>(
            mode, shared_secret, application_info,
            pre_shared_key != nullptr ? pre_shared_key->key : std::span<std::uint8_t const>{},
            pre_shared_key != nullptr ? pre_shared_key->id : std::span<std::uint8_t const>{});
        if (!schedule) {
            return schedule.error();
        }
        return hpke_context_core<Suite>::from_schedule(schedule.unsafe_value());
    }
};

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::public_key_encryption::hpke {

/**
 * An HPKE suite (RFC 9180): a key encapsulation, a key derivation and a cipher, on their
 * backends; its static members set up the two contexts, seal and open one message, and derive a
 * key pair from a seed.
 *
 * Every combination of the parameters is RFC 9180's: `key_encapsulation::x25519_hkdf_sha256` or
 * `p256_hkdf_sha256`, `key_derivation::hkdf_sha256` or `hkdf_sha512`, and `cipher::aes128_gcm`,
 * `aes256_gcm`, `chacha20_poly1305` or `export_only`. MLS's suite 0x0001 is
 * `suite<key_encapsulation::x25519_hkdf_sha256, key_derivation::hkdf_sha256,
 * cipher::aes128_gcm>`. It is never instantiated.
 *
 * The mode follows from the arguments (design D7):
 *
 * | Mode | Sending | Receiving |
 * |---|---|---|
 * | base | `begin_sending(recipient_public_key, application_info)` | `begin_receiving(encapsulated_key, recipient_keypair, application_info)` |
 * | psk | adds `pre_shared_key` | adds `pre_shared_key` |
 * | auth | adds `sender_keypair` | adds `sender_public_key` |
 * | auth_psk | adds `pre_shared_key, sender_keypair` | adds `pre_shared_key, sender_public_key` |
 *
 * @tparam KeyEncapsulation A `key_encapsulation_mechanism`.
 * @tparam KeyDerivation A `key_derivation_function`.
 * @tparam Cipher A `suite_cipher`.
 * @tparam Backend `default_backends`, each family's default; one backend that serves the curve
 * and the cipher both (`backends::bearssl` serves P-256 and every cipher); or
 * `hpke::backends<KeyBackend, CipherBackend>`.
 */
template <key_encapsulation_mechanism KeyEncapsulation, key_derivation_function KeyDerivation,
          suite_cipher Cipher, class Backend = default_backends>
struct suite : detail::hpke_tag_size<Cipher> {
    static_assert(!std::is_same_v<typename detail::hpke_backends_of<Backend, KeyEncapsulation,
                                                                    Cipher>::cipher_backend,
                                  ::webcpp::crypto::backends::browser> ||
                      !std::is_same_v<Cipher, cipher::chacha20_poly1305>,
                  "webcpp::crypto: WebCrypto has no ChaCha20-Poly1305: use "
                  "hpke::backends<backends::browser, N> with a native N for the cipher.");

private:
    using backends_of = detail::hpke_backends_of<Backend, KeyEncapsulation, Cipher>;
    using setup = detail::hpke_setup<suite>;

public:
    /** The key encapsulation. */
    using key_encapsulation_type = KeyEncapsulation;
    /** The key derivation of the key schedule and the exports. */
    using key_derivation_type = KeyDerivation;
    /** The cipher. */
    using cipher_type = Cipher;
    /** The `Backend` argument, as given. */
    using backend_type = Backend;
    /** The recipient's key pair, `skR`: the key encapsulation's on the key backend. */
    using recipient_keypair_type =
        KeyEncapsulation::template keypair_type<typename backends_of::key_backend>;
    /** The sender's key pair, `skS`, of auth modes: the same type. */
    using sender_keypair_type = recipient_keypair_type;
    /** A public key, `pkR` or `pkS`. */
    using public_key_type =
        KeyEncapsulation::template public_key_type<typename backends_of::key_backend>;
    /** The encapsulated key, `enc`. */
    using encapsulated_key_type = KeyEncapsulation::encapsulated_key;
    /** The sender's context. */
    using sender_context_type = sender_context<suite>;
    /** The recipient's context. */
    using recipient_context_type = recipient_context<suite>;
    /** The size of the encapsulated key, `Nenc`. */
    static constexpr std::size_t encapsulated_key_size = KeyEncapsulation::encapsulated_key_size;
    /** The longest export, `255 * Nh` bytes. */
    static constexpr std::size_t max_export_size = 255 * KeyDerivation::hash_size;

    /** Never instantiated: its members are static. */
    suite() = delete;

    /**
     * Sets up a sender in base mode (RFC 9180's `SetupBaseS`): an ephemeral key pair drawn from
     * the system's generator, its agreement with the recipient's key, then the key schedule.
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`: what the messages are for, bound into every key; of any
     * length.
     * @return The sender's context, whose `encapsulated_key()` goes to the recipient;
     * `entropy_unavailable`; `weak_public_key` for an X25519 key of small order;
     * `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<sender_context_type> begin_sending(
        public_key_type const& recipient_public_key,
        std::span<std::uint8_t const> application_info) noexcept {
        secure::timing_guard const timing_scope;
        return setup::send(recipient_public_key, application_info, nullptr, nullptr, nullptr);
    }

    /**
     * Sets up a sender in psk mode (RFC 9180's `SetupPSKS`): base mode's, with a pre-shared key
     * bound into the key schedule.
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param pre_shared_key `{key, id}`: a key of at least 32 bytes and a non-empty id.
     * @return The sender's context; `invalid_key_size` for a key shorter than 32 bytes;
     * `invalid_input_size` for an empty id; base mode's errors.
     */
    [[nodiscard]] static boost::system::result<sender_context_type> begin_sending(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        hpke::pre_shared_key const& pre_shared_key) noexcept {
        secure::timing_guard const timing_scope;
        return setup::send(recipient_public_key, application_info, &pre_shared_key, nullptr,
                           nullptr);
    }

    /**
     * Sets up a sender in auth mode (RFC 9180's `SetupAuthS`): base mode's, with a second
     * agreement, of the sender's key pair with the recipient's key, which authenticates the
     * sender to a recipient that knows the sender's public key.
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param sender_keypair The sender's key pair, `skS`.
     * @return The sender's context; `invalid_state` for a key pair moved from; base mode's
     * errors.
     */
    [[nodiscard]] static boost::system::result<sender_context_type> begin_sending(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        sender_keypair_type const& sender_keypair) noexcept {
        secure::timing_guard const timing_scope;
        return setup::send(recipient_public_key, application_info, nullptr, &sender_keypair,
                           nullptr);
    }

    /**
     * Sets up a sender in auth_psk mode (RFC 9180's `SetupAuthPSKS`): auth mode's, with a
     * pre-shared key.
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param pre_shared_key `{key, id}`: a key of at least 32 bytes and a non-empty id.
     * @param sender_keypair The sender's key pair, `skS`.
     * @return The sender's context; psk mode's and auth mode's errors.
     */
    [[nodiscard]] static boost::system::result<sender_context_type> begin_sending(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        hpke::pre_shared_key const& pre_shared_key,
        sender_keypair_type const& sender_keypair) noexcept {
        secure::timing_guard const timing_scope;
        return setup::send(recipient_public_key, application_info, &pre_shared_key, &sender_keypair,
                           nullptr);
    }

    /**
     * An argument list that is none of the four: stops the build with the message that lists
     * them (design B2).
     *
     * @tparam Arguments The arguments' types.
     * @return Never: the build stops.
     */
    template <class... Arguments>
        requires(!detail::hpke_sending_arguments<suite, Arguments...>)
    [[nodiscard]] static boost::system::result<sender_context_type> begin_sending(
        Arguments&&... /*arguments*/) noexcept {
        static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                      "webcpp::crypto: hpke begin_sending takes one of four argument lists, the "
                      "mode following from them: (recipient_public_key, application_info) for "
                      "base; (recipient_public_key, application_info, pre_shared_key) for psk; "
                      "(recipient_public_key, application_info, sender_keypair) for auth; "
                      "(recipient_public_key, application_info, pre_shared_key, sender_keypair) "
                      "for auth_psk; each key of the suite's own types, the pre-shared key "
                      "written hpke::pre_shared_key{key, id}.");
        return error::invalid_state;
    }

    /**
     * Sets up a sender, asynchronously: `begin_sending` run with the arguments between the
     * executor and the token when the operation is initiated, its result posted to
     * `completion_executor`; the member form of
     * `hpke::async_begin_sending<suite>`.
     *
     * On a suite whose key pairs or AEAD are on a backend that completes by itself (the
     * browser's), it is one composed operation over the steps' asynchronous forms (design D11):
     * `async_generate`, `async_agree` (twice in auth modes), the key schedule inline,
     * `async_from_key`; it completes once, passes a cancellation to the step in flight (one
     * between steps completes with `operation_aborted`), and wipes every intermediate secret when
     * it ends.
     *
     * The keys and the bytes the arguments view are the caller's until the completion. Declared
     * here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call it, with
     * `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam Arguments One of `begin_sending`'s four argument lists, then the completion
     * token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param arguments_then_token `begin_sending`'s arguments, then the completion token, of
     * signature `void(boost::system::error_code, sender_context_type)`; on an error the context
     * is empty and refuses every call with `invalid_state`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class... Arguments>
    static auto async_begin_sending(Executor const& completion_executor,
                                    Arguments&&... arguments_then_token);

    /**
     * Sets up a recipient in base mode (RFC 9180's `SetupBaseR`): the encapsulated key's
     * agreement with the recipient's key pair, then the key schedule.
     *
     * @param encapsulated_key `enc`, as the sender's context gave it.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @return The recipient's context; `invalid_public_key` for a P-256 encapsulated key that is
     * not a point of the curve; `weak_public_key` for an X25519 one of small order;
     * `invalid_state` for a key pair moved from; `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<recipient_context_type> begin_receiving(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info) noexcept {
        secure::timing_guard const timing_scope;
        return setup::receive(encapsulated_key, recipient_keypair, application_info, nullptr,
                              nullptr);
    }

    /**
     * Sets up a recipient in psk mode (RFC 9180's `SetupPSKR`).
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param pre_shared_key `{key, id}`, the sender's.
     * @return The recipient's context; `invalid_key_size` for a key shorter than 32 bytes;
     * `invalid_input_size` for an empty id; base mode's errors. A different key or id is found
     * at `open`, as `authentication_failed`.
     */
    [[nodiscard]] static boost::system::result<recipient_context_type> begin_receiving(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        hpke::pre_shared_key const& pre_shared_key) noexcept {
        secure::timing_guard const timing_scope;
        return setup::receive(encapsulated_key, recipient_keypair, application_info,
                              &pre_shared_key, nullptr);
    }

    /**
     * Sets up a recipient in auth mode (RFC 9180's `SetupAuthR`): the messages open only if the
     * sender held the key pair of `sender_public_key`.
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param sender_public_key The sender's public key, `pkS`.
     * @return The recipient's context; `weak_public_key` for an X25519 sender's key of small
     * order; base mode's errors. Another sender is found at `open`, as `authentication_failed`.
     */
    [[nodiscard]] static boost::system::result<recipient_context_type> begin_receiving(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        public_key_type const& sender_public_key) noexcept {
        secure::timing_guard const timing_scope;
        return setup::receive(encapsulated_key, recipient_keypair, application_info, nullptr,
                              &sender_public_key);
    }

    /**
     * Sets up a recipient in auth_psk mode (RFC 9180's `SetupAuthPSKR`).
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param pre_shared_key `{key, id}`, the sender's.
     * @param sender_public_key The sender's public key, `pkS`.
     * @return The recipient's context; psk mode's and auth mode's errors.
     */
    [[nodiscard]] static boost::system::result<recipient_context_type> begin_receiving(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info, hpke::pre_shared_key const& pre_shared_key,
        public_key_type const& sender_public_key) noexcept {
        secure::timing_guard const timing_scope;
        return setup::receive(encapsulated_key, recipient_keypair, application_info,
                              &pre_shared_key, &sender_public_key);
    }

    /**
     * An argument list that is none of the four: stops the build with the message that lists
     * them (design B2).
     *
     * @tparam Arguments The arguments' types.
     * @return Never: the build stops.
     */
    template <class... Arguments>
        requires(!detail::hpke_receiving_arguments<suite, Arguments...>)
    [[nodiscard]] static boost::system::result<recipient_context_type> begin_receiving(
        Arguments&&... /*arguments*/) noexcept {
        static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                      "webcpp::crypto: hpke begin_receiving takes one of four argument lists, "
                      "the mode following from them: (encapsulated_key, recipient_keypair, "
                      "application_info) for base; (encapsulated_key, recipient_keypair, "
                      "application_info, pre_shared_key) for psk; (encapsulated_key, "
                      "recipient_keypair, application_info, sender_public_key) for auth; "
                      "(encapsulated_key, recipient_keypair, application_info, pre_shared_key, "
                      "sender_public_key) for auth_psk; each key of the suite's own types, the "
                      "pre-shared key written hpke::pre_shared_key{key, id}.");
        return error::invalid_state;
    }

    /**
     * Sets up a recipient, asynchronously: `begin_receiving` run with the arguments between the
     * executor and the token when the operation is initiated, its result posted to
     * `completion_executor`; the member form of
     * `hpke::async_begin_receiving<suite>`.
     *
     * On a suite with a step on a backend that completes by itself, the composed operation of
     * `async_begin_sending`: `async_agree` (twice in auth modes), the key schedule,
     * `async_from_key`. Declared here and defined in `<webcpp/crypto/async.hpp>`, as
     * `async_begin_sending` is.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam Arguments One of `begin_receiving`'s four argument lists, then the completion
     * token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param arguments_then_token `begin_receiving`'s arguments, then the completion token, of
     * signature `void(boost::system::error_code, recipient_context_type)`; on an error the
     * context is empty.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class... Arguments>
    static auto async_begin_receiving(Executor const& completion_executor,
                                      Arguments&&... arguments_then_token);

    /**
     * Seals one message to a public key in base mode (RFC 9180's `SealBase`):
     * `begin_sending(recipient_public_key, application_info)`, then one `seal`.
     *
     * `plaintext` may be the first bytes of `ciphertext`; it overlaps it in no other way.
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param associated_data `aad`, of any length.
     * @param plaintext The message.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @return The encapsulated key, which goes with the ciphertext; `begin_sending`'s and
     * `seal`'s errors.
     */
    [[nodiscard]] static boost::system::result<encapsulated_key_type> seal(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> plaintext,
        std::span<std::uint8_t> ciphertext) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return sealed(
            setup::send(recipient_public_key, application_info, nullptr, nullptr, nullptr),
            associated_data, plaintext, ciphertext);
    }

    /**
     * Seals one message in psk mode (RFC 9180's `SealPSK`).
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param associated_data `aad`, of any length.
     * @param plaintext The message.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @param pre_shared_key `{key, id}`.
     * @return The encapsulated key; `begin_sending`'s and `seal`'s errors.
     */
    [[nodiscard]] static boost::system::result<encapsulated_key_type> seal(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> plaintext,
        std::span<std::uint8_t> ciphertext, hpke::pre_shared_key const& pre_shared_key) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return sealed(
            setup::send(recipient_public_key, application_info, &pre_shared_key, nullptr, nullptr),
            associated_data, plaintext, ciphertext);
    }

    /**
     * Seals one message in auth mode (RFC 9180's `SealAuth`).
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param associated_data `aad`, of any length.
     * @param plaintext The message.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @param sender_keypair The sender's key pair, `skS`.
     * @return The encapsulated key; `begin_sending`'s and `seal`'s errors.
     */
    [[nodiscard]] static boost::system::result<encapsulated_key_type> seal(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> plaintext,
        std::span<std::uint8_t> ciphertext, sender_keypair_type const& sender_keypair) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return sealed(
            setup::send(recipient_public_key, application_info, nullptr, &sender_keypair, nullptr),
            associated_data, plaintext, ciphertext);
    }

    /**
     * Seals one message in auth_psk mode (RFC 9180's `SealAuthPSK`).
     *
     * @param recipient_public_key The recipient's public key, `pkR`.
     * @param application_info `info`, of any length.
     * @param associated_data `aad`, of any length.
     * @param plaintext The message.
     * @param ciphertext `plaintext.size() + tag_size` bytes.
     * @param pre_shared_key `{key, id}`.
     * @param sender_keypair The sender's key pair, `skS`.
     * @return The encapsulated key; `begin_sending`'s and `seal`'s errors.
     */
    [[nodiscard]] static boost::system::result<encapsulated_key_type> seal(
        public_key_type const& recipient_public_key, std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> plaintext,
        std::span<std::uint8_t> ciphertext, hpke::pre_shared_key const& pre_shared_key,
        sender_keypair_type const& sender_keypair) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return sealed(setup::send(recipient_public_key, application_info, &pre_shared_key,
                                  &sender_keypair, nullptr),
                      associated_data, plaintext, ciphertext);
    }

    /**
     * An argument list that is none of the four, or any call of an export-only suite: stops the
     * build with the message that lists the four, or that says an export-only suite only exports
     * (design B2, D7).
     *
     * @tparam Arguments The arguments' types.
     * @return Never: the build stops.
     */
    template <class... Arguments>
        requires(!sealing_cipher<Cipher> || !detail::hpke_sealing_arguments<suite, Arguments...>)
    [[nodiscard]] static boost::system::result<encapsulated_key_type> seal(
        Arguments&&... /*arguments*/) noexcept {
        if constexpr (!sealing_cipher<Cipher>) {
            static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                          "webcpp::crypto: an export-only HPKE suite only exports: it has no seal "
                          "or open. Call export_secret, or name a cipher that seals "
                          "(hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).");
        } else {
            static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                          "webcpp::crypto: hpke seal takes one of four argument lists, the mode "
                          "following from them: (recipient_public_key, application_info, "
                          "associated_data, plaintext, ciphertext) for base, then "
                          "pre_shared_key for psk, sender_keypair for auth, or pre_shared_key, "
                          "sender_keypair for auth_psk; each key of the suite's own types, the "
                          "pre-shared key written hpke::pre_shared_key{key, id}.");
        }
        return error::invalid_state;
    }

    /**
     * Seals one message, asynchronously: the single-shot `seal` run with the arguments between
     * the executor and the token when the operation is initiated, its result posted to
     * `completion_executor`; the member form of
     * `hpke::async_seal<suite>`.
     *
     * On a suite with a step on a backend that completes by itself, the composed operation of
     * `async_begin_sending`, then the AEAD's `async_seal`; an error after the seal started zeroes
     * `ciphertext`. Declared here and defined in `<webcpp/crypto/async.hpp>`, as
     * `async_begin_sending` is.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam Arguments One of `seal`'s four argument lists, then the completion token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param arguments_then_token `seal`'s arguments, then the completion token, of signature
     * `void(boost::system::error_code, encapsulated_key_type)`; on an error the key is zero.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class... Arguments>
    static auto async_seal(Executor const& completion_executor,
                           Arguments&&... arguments_then_token);

    /**
     * Opens one message in base mode, RFC 9180's `OpenBase`: `begin_receiving` with the
     * encapsulated key, the recipient's key pair and the application info, then one `open`.
     *
     * `plaintext` may be the first bytes of `ciphertext`; it overlaps it in no other way.
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param associated_data `aad`, the sender's.
     * @param ciphertext The ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes.
     * @return Nothing; `begin_receiving`'s and `open`'s errors.
     */
    [[nodiscard]] static boost::system::result<void> open(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> plaintext) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return opened(
            setup::receive(encapsulated_key, recipient_keypair, application_info, nullptr, nullptr),
            associated_data, ciphertext, plaintext);
    }

    /**
     * Opens one message in psk mode (RFC 9180's `OpenPSK`).
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param associated_data `aad`, the sender's.
     * @param ciphertext The ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes.
     * @param pre_shared_key `{key, id}`, the sender's.
     * @return Nothing; `begin_receiving`'s and `open`'s errors.
     */
    [[nodiscard]] static boost::system::result<void> open(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> plaintext, hpke::pre_shared_key const& pre_shared_key) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return opened(setup::receive(encapsulated_key, recipient_keypair, application_info,
                                     &pre_shared_key, nullptr),
                      associated_data, ciphertext, plaintext);
    }

    /**
     * Opens one message in auth mode (RFC 9180's `OpenAuth`).
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param associated_data `aad`, the sender's.
     * @param ciphertext The ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes.
     * @param sender_public_key The sender's public key, `pkS`.
     * @return Nothing; `begin_receiving`'s and `open`'s errors.
     */
    [[nodiscard]] static boost::system::result<void> open(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> plaintext, public_key_type const& sender_public_key) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return opened(setup::receive(encapsulated_key, recipient_keypair, application_info, nullptr,
                                     &sender_public_key),
                      associated_data, ciphertext, plaintext);
    }

    /**
     * Opens one message in auth_psk mode (RFC 9180's `OpenAuthPSK`).
     *
     * @param encapsulated_key `enc`.
     * @param recipient_keypair The recipient's key pair, `skR`.
     * @param application_info `info`, the sender's.
     * @param associated_data `aad`, the sender's.
     * @param ciphertext The ciphertext then the tag.
     * @param plaintext `ciphertext.size() - tag_size` bytes.
     * @param pre_shared_key `{key, id}`, the sender's.
     * @param sender_public_key The sender's public key, `pkS`.
     * @return Nothing; `begin_receiving`'s and `open`'s errors.
     */
    [[nodiscard]] static boost::system::result<void> open(
        encapsulated_key_type const& encapsulated_key,
        recipient_keypair_type const& recipient_keypair,
        std::span<std::uint8_t const> application_info,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> plaintext, hpke::pre_shared_key const& pre_shared_key,
        public_key_type const& sender_public_key) noexcept
        requires sealing_cipher<Cipher>
    {
        secure::timing_guard const timing_scope;
        return opened(setup::receive(encapsulated_key, recipient_keypair, application_info,
                                     &pre_shared_key, &sender_public_key),
                      associated_data, ciphertext, plaintext);
    }

    /**
     * An argument list that is none of the four, or any call of an export-only suite: stops the
     * build with the message that lists the four, or that says an export-only suite only exports.
     *
     * @tparam Arguments The arguments' types.
     * @return Never: the build stops.
     */
    template <class... Arguments>
        requires(!sealing_cipher<Cipher> || !detail::hpke_opening_arguments<suite, Arguments...>)
    [[nodiscard]] static boost::system::result<void> open(Arguments&&... /*arguments*/) noexcept {
        if constexpr (!sealing_cipher<Cipher>) {
            static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                          "webcpp::crypto: an export-only HPKE suite only exports: it has no seal "
                          "or open. Call export_secret, or name a cipher that seals "
                          "(hpke::cipher::aes128_gcm, aes256_gcm or chacha20_poly1305).");
        } else {
            static_assert(detail::dependent_false<detail::hpke_arguments<Arguments...>>,
                          "webcpp::crypto: hpke open takes one of four argument lists, the mode "
                          "following from them: (encapsulated_key, recipient_keypair, "
                          "application_info, associated_data, ciphertext, plaintext) for base, "
                          "then pre_shared_key for psk, sender_public_key for auth, or "
                          "pre_shared_key, sender_public_key for auth_psk; each key of the "
                          "suite's own types, the pre-shared key written "
                          "hpke::pre_shared_key{key, id}.");
        }
        return error::invalid_state;
    }

    /**
     * Opens one message, asynchronously: the single-shot `open` run with the arguments between
     * the executor and the token when the operation is initiated, its result posted to
     * `completion_executor`; the member form of
     * `hpke::async_open<suite>`.
     *
     * On a suite with a step on a backend that completes by itself, the composed operation of
     * `async_begin_receiving`, then the AEAD's `async_open`; an error after the open started
     * zeroes `plaintext`. Declared here and defined in `<webcpp/crypto/async.hpp>`, as
     * `async_begin_sending` is.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam Arguments One of `open`'s four argument lists, then the completion token's type.
     * @param completion_executor The executor the completion is posted to.
     * @param arguments_then_token `open`'s arguments, then the completion token, of signature
     * `void(boost::system::error_code)`.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class... Arguments>
    static auto async_open(Executor const& completion_executor,
                           Arguments&&... arguments_then_token);

    /**
     * Derives a key pair from a seed on the suite's key backend (RFC 9180's `DeriveKeyPair`), as
     * MLS derives every tree key pair: the key encapsulation's `derive_from_seed`.
     *
     * @param seed At least `KeyEncapsulation::secret_key_size` bytes of entropy; no upper bound.
     * @return The key pair; `invalid_input_size` for a shorter seed; `invalid_secret_key` (P-256,
     * probability about 2^-8192); `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<recipient_keypair_type> derive_from_seed(
        std::span<std::uint8_t const> seed) noexcept {
        secure::timing_guard const timing_scope;
        return KeyEncapsulation::template derive_from_seed<typename backends_of::key_backend>(seed);
    }

    /**
     * Derives a key pair from a seed, asynchronously: `derive_from_seed` run when the operation is
     * initiated, its result posted to `completion_executor`; the member form of
     * `hpke::async_derive_from_seed<suite>(completion_executor, seed, completion_token)`.
     *
     * On a key backend that completes by itself, the secret key is derived in C++ when the
     * operation is initiated and imported by `async_from_secret` (design D11), the seed read then.
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, as `async_begin_sending` is.
     *
     * @tparam Executor The executor's type, an Asio executor.
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param seed The seed, the caller's until the completion.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, recipient_keypair_type)`; on an error the key pair is
     * empty.
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_derive_from_seed(Executor const& completion_executor,
                                       std::span<std::uint8_t const> seed,
                                       CompletionToken&& completion_token);

private:
    /** One seal on a context just set up, which gives its encapsulated key. */
    [[nodiscard]] static boost::system::result<encapsulated_key_type> sealed(
        boost::system::result<sender_context_type>&& sender,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> plaintext,
        std::span<std::uint8_t> ciphertext) noexcept {
        if (!sender) {
            return sender.error();
        }
        auto const done = sender.unsafe_value().seal(associated_data, plaintext, ciphertext);
        if (!done) {
            return done.error();
        }
        return sender.unsafe_value().encapsulated_key();
    }

    /** One open on a context just set up. */
    [[nodiscard]] static boost::system::result<void> opened(
        boost::system::result<recipient_context_type>&& recipient,
        std::span<std::uint8_t const> associated_data, std::span<std::uint8_t const> ciphertext,
        std::span<std::uint8_t> plaintext) noexcept {
        if (!recipient) {
            return recipient.error();
        }
        return recipient.unsafe_value().open(associated_data, ciphertext, plaintext);
    }
};

/**
 * Sets up a sender of `Suite`: the free form of `Suite::begin_sending`, which it calls with the
 * same arguments, results and errors.
 *
 * @tparam Suite An `hpke::suite`.
 * @tparam Arguments One of `Suite::begin_sending`'s four argument lists.
 * @param arguments `(recipient_public_key, application_info[, pre_shared_key][,
 * sender_keypair])`.
 * @return What `Suite::begin_sending` returns.
 */
template <class Suite, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
[[nodiscard]] boost::system::result<typename Suite::sender_context_type> begin_sending(
    Arguments&&... arguments) noexcept {
    secure::timing_guard const timing_scope;
    return Suite::begin_sending(std::forward<Arguments>(arguments)...);
}

/**
 * Sets up a recipient of `Suite`: the free form of `Suite::begin_receiving`.
 *
 * @tparam Suite An `hpke::suite`.
 * @tparam Arguments One of `Suite::begin_receiving`'s four argument lists.
 * @param arguments `(encapsulated_key, recipient_keypair, application_info[, pre_shared_key][,
 * sender_public_key])`.
 * @return What `Suite::begin_receiving` returns.
 */
template <class Suite, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
[[nodiscard]] boost::system::result<typename Suite::recipient_context_type> begin_receiving(
    Arguments&&... arguments) noexcept {
    secure::timing_guard const timing_scope;
    return Suite::begin_receiving(std::forward<Arguments>(arguments)...);
}

/**
 * Seals one message to a public key with `Suite`: the free form of the single-shot
 * `Suite::seal`.
 *
 * @tparam Suite An `hpke::suite` that seals.
 * @tparam Arguments One of `Suite::seal`'s four argument lists.
 * @param arguments `(recipient_public_key, application_info, associated_data, plaintext,
 * ciphertext[, pre_shared_key][, sender_keypair])`.
 * @return What `Suite::seal` returns: the encapsulated key.
 */
template <class Suite, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
[[nodiscard]] boost::system::result<typename Suite::encapsulated_key_type> seal(
    Arguments&&... arguments) noexcept {
    secure::timing_guard const timing_scope;
    return Suite::seal(std::forward<Arguments>(arguments)...);
}

/**
 * Opens one message with `Suite`: the free form of the single-shot `Suite::open`.
 *
 * @tparam Suite An `hpke::suite` that seals.
 * @tparam Arguments One of `Suite::open`'s four argument lists.
 * @param arguments `(encapsulated_key, recipient_keypair, application_info, associated_data,
 * ciphertext, plaintext[, pre_shared_key][, sender_public_key])`.
 * @return What `Suite::open` returns.
 */
template <class Suite, class... Arguments>
    requires detail::is_hpke_suite_v<Suite>
[[nodiscard]] boost::system::result<void> open(Arguments&&... arguments) noexcept {
    secure::timing_guard const timing_scope;
    return Suite::open(std::forward<Arguments>(arguments)...);
}

/**
 * Seals the next message on a sender's context: the free form of `sender.seal`.
 *
 * @tparam Suite The context's suite, deduced.
 * @param sender The sender's context.
 * @param associated_data Authenticated, not encrypted.
 * @param plaintext The message.
 * @param ciphertext `plaintext.size() + Suite::tag_size` bytes.
 * @return What `sender.seal` returns.
 */
template <class Suite>
[[nodiscard]] boost::system::result<void> seal(sender_context<Suite>& sender,
                                               std::span<std::uint8_t const> associated_data,
                                               std::span<std::uint8_t const> plaintext,
                                               std::span<std::uint8_t> ciphertext) noexcept {
    secure::timing_guard const timing_scope;
    return sender.seal(associated_data, plaintext, ciphertext);
}

/**
 * Opens the next message on a recipient's context: the free form of `recipient.open`.
 *
 * @tparam Suite The context's suite, deduced.
 * @param recipient The recipient's context.
 * @param associated_data The associated data of the seal.
 * @param ciphertext The ciphertext then the tag.
 * @param plaintext `ciphertext.size() - Suite::tag_size` bytes.
 * @return What `recipient.open` returns.
 */
template <class Suite>
[[nodiscard]] boost::system::result<void> open(recipient_context<Suite>& recipient,
                                               std::span<std::uint8_t const> associated_data,
                                               std::span<std::uint8_t const> ciphertext,
                                               std::span<std::uint8_t> plaintext) noexcept {
    secure::timing_guard const timing_scope;
    return recipient.open(associated_data, ciphertext, plaintext);
}

/**
 * Exports a secret of `Length` bytes from a context: the free form of
 * `context.export_secret<Length>(purpose)`.
 *
 * @tparam Length 1 to the suite's `max_export_size`.
 * @tparam Context A sender's or a recipient's context, deduced.
 * @param context The context.
 * @param purpose `exporter_context`, of any length.
 * @return What `context.export_secret<Length>(purpose)` returns.
 */
template <std::size_t Length, class Context>
    requires detail::is_hpke_context_v<Context>
[[nodiscard]] boost::system::result<detail::hpke_export_t<Length, Context::max_export_size>>
export_secret(Context const& context, std::span<std::uint8_t const> purpose) noexcept {
    secure::timing_guard const timing_scope;
    return context.template export_secret<Length>(purpose);
}

/**
 * Exports a secret into `output` from a context: the free form of
 * `context.export_secret(purpose, output)`.
 *
 * @tparam Context A sender's or a recipient's context, deduced.
 * @param context The context.
 * @param purpose `exporter_context`, of any length.
 * @param output 1 to the suite's `max_export_size` bytes.
 * @return What `context.export_secret(purpose, output)` returns.
 */
template <class Context>
    requires detail::is_hpke_context_v<Context>
[[nodiscard]] boost::system::result<void> export_secret(Context const& context,
                                                        std::span<std::uint8_t const> purpose,
                                                        std::span<std::uint8_t> output) noexcept {
    secure::timing_guard const timing_scope;
    return context.export_secret(purpose, output);
}

/**
 * Derives a key pair of `Suite` from a seed: the free form of `Suite::derive_from_seed`.
 *
 * @tparam Suite An `hpke::suite`.
 * @param seed At least the key encapsulation's `secret_key_size` bytes of entropy.
 * @return What `Suite::derive_from_seed` returns.
 */
template <class Suite>
    requires detail::is_hpke_suite_v<Suite>
[[nodiscard]] boost::system::result<typename Suite::recipient_keypair_type> derive_from_seed(
    std::span<std::uint8_t const> seed) noexcept {
    secure::timing_guard const timing_scope;
    return Suite::derive_from_seed(seed);
}

}  // namespace webcpp::crypto::public_key_encryption::hpke

#endif  // WEBCPP_CRYPTO_PUBLIC_KEY_ENCRYPTION_HPKE_HPP
