// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 `authenticators::poly1305<Backend>`, RFC 8439's one-time authenticator, and its family,
 `families::poly1305`: a 16-byte tag of a message under a 32-byte key that authenticates that
 message alone (design D11, D12). It is a
 `single_use_key_authentication::single_use_key_authenticator`, whose header, which this one
 includes, holds its free forms, `single_use_key_authentication::authenticate<A>(key, message)`
 and `single_use_key_authentication::verify<A>(key, message, tag)`.

 It is an algorithm, never an object (R21): `authenticate` and `verify` are static, and the key
 enters every call. A key authenticates one message and never a second: two tags under one key let
 an attacker forge others. A protocol derives the key for each message, as ChaCha20-Poly1305 does
 from its nonce; a key used for many messages takes `webcpp::hash`'s HMAC.

 The backend is the family's default, libsodium on every target, unless the type names another,
 as OpenSSL on native, wasip2 and wasip3, whose header the program includes; this header includes
 the default's header when the program links it (`default_backend_t`). A program that uses the
 default without linking it stops where it calls it, with the Jamfile line that links it.

 On Emscripten, every function on libsodium may return `entropy_unavailable`, or
 `errc::not_supported` where there is no generator, while libsodium is not yet initialised and
 the browser's generator fails, as `backends::sodium` says.

 @see "Single-use key authentication: `webcpp::crypto::single_use_key_authentication`", in the
 guide.
*/
#ifndef WEBCPP_CRYPTO_AUTHENTICATORS_POLY1305_HPP
#define WEBCPP_CRYPTO_AUTHENTICATORS_POLY1305_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/backend/symmetric.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/families.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/secret_key_encryption/aead.hpp>  // detail::concept_check_backend
#include <webcpp/crypto/single_use_key_authentication/authenticator.hpp>  // its free forms (D13)
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/declassify.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

#if defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_POLY1305_SODIUM) && defined(WEBCPP_CRYPTO_HAS_SODIUM)
#include <webcpp/crypto/backends/sodium.hpp>
#endif

namespace webcpp::crypto::detail {

/**
 * The refusal of an authenticator family on a backend whose header does not specialise its
 * engine.
 */
template <class Family, class Backend>
struct authenticator_refusal {};

/** Poly1305's refusal, which names what the program needs (`detail/capabilities.hpp`). */
template <class Backend>
struct authenticator_refusal<families::poly1305, Backend> {
    WEBCPP_CRYPTO_DETAIL_REFUSE_POLY1305(Backend);
};

/**
 * An authenticator's engine on a backend whose header does not specialise it: the family's
 * refusal. Its function is never called: the refusal stops the build where the class is
 * instantiated, and it keeps the compiler from adding errors of its own after it; it reports
 * `backend_failure`, so that a path the refusal missed fails closed.
 */
template <class Family, class Backend>
struct authenticator_engine : authenticator_refusal<Family, Backend> {
    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> authenticate(
        Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }
};

/**
 * Whether Poly1305's engine on a backend has its capability (design D9): true for the family's
 * primary engine, whose generated refusal speaks, and for a test's unmarked stand-in, taken at its
 * word; for an engine a backend's header specialises (`specialized_engine_v`), the capability,
 * asserted by a message that names it. Each public member that calls the engine asks it first.
 *
 * @tparam Engine Poly1305's engine on the backend.
 * @return Whether the member may call the engine.
 */
template <class Engine>
constexpr bool poly1305_capability_checked() noexcept {
    if constexpr (!specialized_engine_v<Engine>) {
        return true;
    } else {
        static_assert(backend::authenticator<Engine, families::poly1305>,
                      "webcpp::crypto: this backend has Poly1305 but not "
                      "crypto::capabilities::poly1305: the authenticator is not available on it.");
        return backend::authenticator<Engine, families::poly1305>;
    }
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::authenticators {

/**
 * RFC 8439's Poly1305 on `Backend`: the 16-byte tag of a message under a 32-byte key that
 * authenticates that message alone.
 *
 * An algorithm, never an object: no object keeps a key, which enters every call, so that each
 * call shows the key's single use. Two messages under one key let an attacker forge tags; a
 * protocol derives a fresh key for each message, and a key used for many messages takes
 * `webcpp::hash`'s HMAC. A key given as a `secure::secret<32>` is given by its `bytes()`.
 *
 * @tparam Backend The backend; `poly1305<>` names the family's default, libsodium.
 */
template <class Backend = default_backend_t<families::poly1305>>
class poly1305 {
    using engine = detail::authenticator_engine<families::poly1305, Backend>;

public:
    /** The backend. */
    using backend_type = Backend;
    /** The family of the capability table, which `supports_v` reads. */
    using family_type = families::poly1305;
    /** The algorithm of the capability table: the family's own tag, its one algorithm. */
    using name_type = families::poly1305;
    /** The tag, the AEADs' and the boxes' tag type. */
    using result_type = boost::hash2::digest<families::poly1305::tag_size>;
    /** The key's size. */
    static constexpr std::size_t key_size = families::poly1305::key_size;
    /** The tag's size. */
    static constexpr std::size_t tag_size = families::poly1305::tag_size;

    /**
     * RFC 8439 section 2.5's tag of `message_bytes` under the one-time key `key_bytes`, r and s,
     * r clamped by the algorithm, not by the caller.
     *
     * The key's size is checked first, reading no byte; every message length is accepted, the
     * empty message too, whose tag is s. Nothing is written into the caller's spans, and the key
     * and the message may overlap. The key is copied nowhere by crypto; it is the caller's to
     * wipe, as a `secure::secret<32>` does.
     *
     * @param key_bytes The one-time key, `key_size` bytes, used for this message alone.
     * @param message_bytes The message, of any length.
     * @return The tag; `invalid_key_size`; the backend's error, `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<result_type> authenticate(
        std::span<std::uint8_t const> key_bytes,
        std::span<std::uint8_t const> message_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (detail::asynchronous_backend_v<Backend>) {
            // WebCrypto has no Poly1305: the refusal names the backends that have it (design D15).
            detail::refuse_on_asynchronous_backend<families::poly1305, Backend>();
            return error::backend_failure;
        } else {
            if (key_bytes.size() != key_size) {
                return error::invalid_key_size;
            }
            result_type tag_bytes{};
            auto const computed = compute(key_bytes, message_bytes, tag_bytes);
            if (!computed) {
                return computed.error();
            }
            return tag_bytes;
        }
    }

    /**
     * Verifies that `tag_bytes` is RFC 8439 section 2.5's tag of `message_bytes` under the
     * one-time key `key_bytes`.
     *
     * The guards come first, in this order, and neither reads a byte: `invalid_key_size`, then
     * `invalid_tag_size`. The tag is computed as `authenticate` computes it, compared in constant
     * time, and the computed tag wiped; the verdict is public. A backend's failure returns its
     * own error, never `authentication_failed`, so that a broken backend never reads as a forgery.
     * Nothing is written into the caller's spans, and the key, the message and the tag may
     * overlap.
     *
     * @param key_bytes The one-time key, `key_size` bytes, used for this message alone.
     * @param message_bytes The message, of any length.
     * @param tag_bytes The tag to check, `tag_size` bytes.
     * @return Nothing when the tag is the message's; `invalid_key_size`; `invalid_tag_size`;
     * `authentication_failed`; the backend's error, `backend_failure`.
     */
    [[nodiscard]] static boost::system::result<void> verify(
        std::span<std::uint8_t const> key_bytes, std::span<std::uint8_t const> message_bytes,
        std::span<std::uint8_t const> tag_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if constexpr (detail::asynchronous_backend_v<Backend>) {
            // WebCrypto has no Poly1305: the refusal names the backends that have it (design D15).
            detail::refuse_on_asynchronous_backend<families::poly1305, Backend>();
            return error::backend_failure;
        } else {
            if (key_bytes.size() != key_size) {
                return error::invalid_key_size;
            }
            if (tag_bytes.size() != tag_size) {
                return error::invalid_tag_size;
            }
            result_type computed_tag{};
            auto const computed = compute(key_bytes, message_bytes, computed_tag);
            if (!computed) {
                return computed.error();  // the tag zeroed by compute
            }
            // The verdict is public by design (a failed verification is reported): declassified
            // here, where webcpp's code first branches on it, for the constant-time checks.
            // Not const: the branch below must read the variable again after the declassifying
            // client request, whose memory clobber reaches a mutable object only.
            // NOLINTNEXTLINE(misc-const-correctness): see above
            bool tag_matches =
                secure::constant_time_equal(computed_tag, tag_bytes.first<tag_size>());
            secure::declassify(tag_matches);
            secure::erase_secret(computed_tag);
            if (!tag_matches) {
                return error::authentication_failed;
            }
            return {};
        }
    }

    /**
     * The tag of a message, asynchronously: `authenticate` run when the operation is initiated,
     * its result posted to `completion_executor`; the member form of
     * `single_use_key_authentication::async_authenticate<poly1305>(executor, key_bytes,
     * message_bytes, token)`, which calls it.
     *
     * The spans are the caller's until the completion. On a native backend only: WebCrypto has no
     * Poly1305, and on a backend that completes by itself this call stops the build, as every
     * other form does (design D15).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param key_bytes The one-time key, `key_size` bytes, used for this message alone.
     * @param message_bytes The message, of any length.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code, result_type)`; on an error the zeroed tag
     * (`authenticate`'s errors).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_authenticate(Executor const& completion_executor,
                                   std::span<std::uint8_t const> key_bytes,
                                   std::span<std::uint8_t const> message_bytes,
                                   CompletionToken&& completion_token);

    /**
     * Verifies a message's tag, asynchronously: `verify` run when the operation is initiated, its
     * result posted to `completion_executor`; the member form of
     * `single_use_key_authentication::async_verify<poly1305>(executor, key_bytes, message_bytes,
     * tag_bytes, token)`, which calls it.
     *
     * The spans are the caller's until the completion. On a native backend only (design D15).
     *
     * Declared here and defined in `<webcpp/crypto/async.hpp>`, which a program includes to call
     * it, with `<library>/webcpp/asio//asio` in its Jamfile.
     *
     * @tparam Executor The executor's type, an Asio executor (an `io_context`'s or a strand's).
     * @tparam CompletionToken Any completion token for the signature `completion_token` states.
     * @param completion_executor The executor the completion is posted to.
     * @param key_bytes The one-time key, `key_size` bytes, used for this message alone.
     * @param message_bytes The message, of any length.
     * @param tag_bytes The tag to check, `tag_size` bytes.
     * @param completion_token The completion token, of signature
     * `void(boost::system::error_code)` (`verify`'s errors).
     * @return What the completion token's `async_result` gives.
     */
    template <class Executor, class CompletionToken>
    static auto async_verify(Executor const& completion_executor,
                             std::span<std::uint8_t const> key_bytes,
                             std::span<std::uint8_t const> message_bytes,
                             std::span<std::uint8_t const> tag_bytes,
                             CompletionToken&& completion_token);

    /** An algorithm, never an object (R21): the key enters every call. */
    poly1305() = delete;

private:
    // The engine's call on checked sizes, shared by authenticate and verify, which hold the guard;
    // on a backend's failure the tag is zeroed again.
    [[nodiscard]] static boost::system::result<void> compute(
        std::span<std::uint8_t const> key_bytes, std::span<std::uint8_t const> message_bytes,
        result_type& tag_bytes) noexcept {
        if constexpr (!detail::poly1305_capability_checked<engine>()) {
            // Never compiled into a program: the capability's assertion stopped the build.
            return error::backend_failure;
        } else {
            auto const authenticated =
                engine::authenticate(key_bytes.first<key_size>(), message_bytes,
                                     std::span<std::uint8_t, tag_size>(tag_bytes.data(), tag_size));
            if (!authenticated) {
                secure::erase_secret(tag_bytes);
                return authenticated.error();
            }
            return {};
        }
    }
};

// A single-use key authenticator, which is no AEAD (design D13).
static_assert(single_use_key_authentication::single_use_key_authenticator<
              poly1305<detail::concept_check_backend>>);
static_assert(!secret_key_encryption::aead::cipher<poly1305<detail::concept_check_backend>>);

}  // namespace webcpp::crypto::authenticators

#endif  // WEBCPP_CRYPTO_AUTHENTICATORS_POLY1305_HPP
