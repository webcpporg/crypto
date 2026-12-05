// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The single-use key authenticator's contract (design D13, owner decision 6): the concept
 `single_use_key_authentication::single_use_key_authenticator`, what every authenticator whose
 key is used for one message is, and the free synchronous forms of its static members,
 `single_use_key_authentication::authenticate<A>(key, message)` and
 `single_use_key_authentication::verify<A>(key, message, tag)`, which name the algorithm as their
 template argument and call it.

 The namespace is named by the rule its reader must keep: a key authenticates one message and
 never a second, since two tags under one Poly1305 key let an attacker forge others (RFC 8439
 section 2.5); a protocol derives the key for each message, as ChaCha20-Poly1305 does from its
 nonce. A key used for many messages takes `webcpp::hash`'s HMAC. The algorithms that satisfy the
 concept stay in `authenticators` under their names; `<webcpp/crypto/authenticators/poly1305.hpp>`
 includes this header, so that a program that includes it has the free forms. It needs no backend
 and includes no algorithm. The asynchronous free forms,
 `single_use_key_authentication::async_authenticate<A>` and `async_verify<A>`, are in
 `<webcpp/crypto/async.hpp>`, with webcpp::asio.

 There is no keyed object (R21): the key enters every call, and there is no `from_key`.

 @see "Single-use key authentication: `webcpp::crypto::single_use_key_authentication`", in the
 guide.
*/
#ifndef WEBCPP_CRYPTO_SINGLE_USE_KEY_AUTHENTICATION_AUTHENTICATOR_HPP
#define WEBCPP_CRYPTO_SINGLE_USE_KEY_AUTHENTICATION_AUTHENTICATOR_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/engines.hpp>  // detail::dependent_false
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::single_use_key_authentication {

/**
 * Whether `Authenticator` is an authenticator whose key is used once, for one message (design
 * D13).
 *
 * `authenticators::poly1305<Backend>` is:
 * - `Authenticator::key_size` and `Authenticator::tag_size`, sizes in bytes, and
 *   `typename Authenticator::result_type`, the tag;
 * - `Authenticator::authenticate(key_bytes, message_bytes)`, static, gives
 *   `result<result_type>`, the tag of the message under the key;
 * - `Authenticator::verify(key_bytes, message_bytes, tag_bytes)`, static, gives `result<void>`.
 *
 * No AEAD, secret box, stream cipher or `webcpp::hash` MAC is one: none authenticates through
 * static members that take the key.
 *
 * @tparam Authenticator A type, without its reference and qualifiers.
 */
template <class Authenticator>
concept single_use_key_authenticator = requires(std::span<std::uint8_t const> const& key_bytes,
                                                std::span<std::uint8_t const> const& message_bytes,
                                                std::span<std::uint8_t const> const& tag_bytes) {
    { Authenticator::key_size } -> std::convertible_to<std::size_t>;
    { Authenticator::tag_size } -> std::convertible_to<std::size_t>;
    typename Authenticator::result_type;
    {
        Authenticator::authenticate(key_bytes, message_bytes)
    } -> std::same_as<boost::system::result<typename Authenticator::result_type>>;
    {
        Authenticator::verify(key_bytes, message_bytes, tag_bytes)
    } -> std::same_as<boost::system::result<void>>;
};

/**
 * Authenticates a message under a key used for it alone,
 * `Authenticator::authenticate(key_bytes, message_bytes)`: the free form of the authenticator's
 * static `authenticate`, which it calls, with its results and its errors.
 *
 * The key authenticates this message and never another: a protocol derives a fresh key for each
 * message. A key used for many messages takes `webcpp::hash`'s HMAC.
 *
 * @tparam Authenticator A `single_use_key_authenticator`: `authenticators::poly1305<Backend>`.
 * @param key_bytes The one-time key, the algorithm's `key_size` bytes.
 * @param message_bytes The message, of any length, empty included.
 * @return What `Authenticator::authenticate` returns: the tag, or its error
 * (`invalid_key_size`, the backend's).
 */
template <single_use_key_authenticator Authenticator>
[[nodiscard]] boost::system::result<typename Authenticator::result_type> authenticate(
    std::span<std::uint8_t const> key_bytes,
    std::span<std::uint8_t const>
        message_bytes) noexcept(noexcept(Authenticator::authenticate(key_bytes, message_bytes))) {
    secure::timing_guard const timing_scope;
    return Authenticator::authenticate(key_bytes, message_bytes);
}

/**
 * Verifies a message's tag under a key used for it alone,
 * `Authenticator::verify(key_bytes, message_bytes, tag_bytes)`: the free form of the
 * authenticator's static `verify`, which it calls, with its results and its errors.
 *
 * @tparam Authenticator A `single_use_key_authenticator`: `authenticators::poly1305<Backend>`.
 * @param key_bytes The one-time key, the algorithm's `key_size` bytes.
 * @param message_bytes The message, of any length, empty included.
 * @param tag_bytes The tag to check, the algorithm's `tag_size` bytes.
 * @return What `Authenticator::verify` returns: nothing when the tag is the message's, or its
 * error (`invalid_key_size`, `invalid_tag_size`, `authentication_failed`, the backend's).
 */
template <single_use_key_authenticator Authenticator>
[[nodiscard]] boost::system::result<void> verify(
    std::span<std::uint8_t const> key_bytes, std::span<std::uint8_t const> message_bytes,
    std::span<std::uint8_t const> tag_bytes) noexcept(noexcept(Authenticator::verify(key_bytes,
                                                                                     message_bytes,
                                                                                     tag_bytes))) {
    secure::timing_guard const timing_scope;
    return Authenticator::verify(key_bytes, message_bytes, tag_bytes);
}

/**
 * Refuses a type that is no single-use key authenticator, a `webcpp::hash` MAC or an AEAD among
 * them, with one message that says what it takes.
 *
 * @tparam Authenticator The type given.
 * @tparam Arguments The arguments' types.
 */
template <class Authenticator, class... Arguments>
    requires(!single_use_key_authenticator<Authenticator>)
void authenticate(Arguments&&... /*arguments*/) noexcept {
    static_assert(detail::dependent_false<Authenticator>,
                  "webcpp::crypto: single_use_key_authentication::authenticate takes a single-use "
                  "key authenticator (authenticators::poly1305); a reusable key's MAC is "
                  "webcpp::hash::mac (HMAC).");
}

/**
 * Refuses a type that is no single-use key authenticator, a `webcpp::hash` MAC or an AEAD among
 * them, with one message that says what it takes.
 *
 * @tparam Authenticator The type given.
 * @tparam Arguments The arguments' types.
 */
template <class Authenticator, class... Arguments>
    requires(!single_use_key_authenticator<Authenticator>)
void verify(Arguments&&... /*arguments*/) noexcept {
    static_assert(detail::dependent_false<Authenticator>,
                  "webcpp::crypto: single_use_key_authentication::verify takes a single-use key "
                  "authenticator (authenticators::poly1305); a reusable key's MAC is "
                  "webcpp::hash::mac (HMAC).");
}

}  // namespace webcpp::crypto::single_use_key_authentication

#endif  // WEBCPP_CRYPTO_SINGLE_USE_KEY_AUTHENTICATION_AUTHENTICATOR_HPP
