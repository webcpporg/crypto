// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 secp256k1's tweaks, negation and combination of secret and public keys on libsecp256k1: a
 secret key plus or times a tweak, the same on its public key, the negation of either, and the
 sum of public keys. Each tweaked or negated secret key is a `secure::secret<32>`.

 @see "Tweaks, negation and combination", in the guide's secp256k1 chapter.
*/
#ifndef WEBCPP_CRYPTO_CURVES_SECP256K1_TWEAK_HPP
#define WEBCPP_CRYPTO_CURVES_SECP256K1_TWEAK_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/** The engine of the tweaks and the sum of points (design D8). */
using secp256k1_tweak_engine = secp256k1_engine_of<backend::secp256k1_capabilities::tweak>;

/**
 * A secret key tweaked by the engine (`secret_add`, `secret_mul` or `secret_negate`), written into
 * the secret returned, which the engine writes only on success.
 *
 * @tparam Tweak A callable that runs the engine's tweak into a 32-byte output.
 * @param engine_tweak The tweak.
 * @return The secret; the engine's `invalid_secret_key`.
 */
template <class Tweak>
[[nodiscard]] boost::system::result<secure::secret<32>> secp256k1_tweaked_secret(
    Tweak const& engine_tweak) noexcept {
    secure::secret<32> tweaked_secret;
    if (auto const tweaked = engine_tweak(tweaked_secret.writable()); !tweaked) {
        return tweaked.error();
    }
    return tweaked_secret;
}

/**
 * A public key tweaked by the engine's `point_add` or `point_mul`.
 *
 * @param parsed_key The key, valid.
 * @param tweak_bytes The 32-byte tweak.
 * @param tweak_function The engine's tweak.
 * @return The key; `invalid_secret_key` for a tweak not below the group order, a zero
 * multiplier, or a result at infinity.
 */
[[nodiscard]] inline boost::system::result<curves::secp256k1::public_key> secp256k1_tweaked_key(
    curves::secp256k1::public_key const& parsed_key, std::span<std::uint8_t const, 32> tweak_bytes,
    bool (*tweak_function)(secp256k1_point&, std::span<std::uint8_t const, 32>) noexcept) noexcept {
    curves::secp256k1::public_key tweaked_key = parsed_key;
    if (!tweak_function(secp256k1_access::point(tweaked_key), tweak_bytes)) {
        return error::invalid_secret_key;
    }
    return tweaked_key;
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::curves::secp256k1 {

/**
 * The workspace `public_key_combine` needs for `key_count` keys, in bytes.
 *
 * @param key_count The number of keys combined.
 * @return One pointer per key and one `alignof(std::max_align_t)` of padding.
 */
[[nodiscard]] constexpr std::size_t combine_workspace_size(std::size_t key_count) noexcept {
    return (key_count * sizeof(webcpp::crypto::detail::secp256k1_point const*)) +
           alignof(std::max_align_t);
}

/**
 * A secret key plus a tweak modulo the group order (`secp256k1_ec_seckey_tweak_add`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param secret_key The 32-byte secret key.
 * @param tweak_bytes The 32-byte tweak, a big-endian scalar.
 * @return The tweaked secret key; `invalid_secret_key` for a secret key zero or not below the
 * group order, a tweak not below it, or a sum of zero.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<secure::secret<32>> secret_key_tweak_add(
    std::span<std::uint8_t const, 32> secret_key,
    std::span<std::uint8_t const, 32> tweak_bytes) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return webcpp::crypto::detail::secp256k1_tweaked_secret(
        [&](std::span<std::uint8_t, 32> secret_output) noexcept {
            return webcpp::crypto::detail::secp256k1_tweak_engine::secret_add(
                secret_key, tweak_bytes, secret_output);
        });
}

/**
 * A secret key times a tweak modulo the group order (`secp256k1_ec_seckey_tweak_mul`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param secret_key The 32-byte secret key.
 * @param tweak_bytes The 32-byte tweak, a big-endian scalar.
 * @return The tweaked secret key; `invalid_secret_key` for a secret key zero or not below the
 * group order, or a tweak that is zero or not below it.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<secure::secret<32>> secret_key_tweak_mul(
    std::span<std::uint8_t const, 32> secret_key,
    std::span<std::uint8_t const, 32> tweak_bytes) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return webcpp::crypto::detail::secp256k1_tweaked_secret(
        [&](std::span<std::uint8_t, 32> secret_output) noexcept {
            return webcpp::crypto::detail::secp256k1_tweak_engine::secret_mul(
                secret_key, tweak_bytes, secret_output);
        });
}

/**
 * The group order minus a secret key (`secp256k1_ec_seckey_negate`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param secret_key The 32-byte secret key.
 * @return The negated secret key; `invalid_secret_key` for a secret key zero or not below the
 * group order.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<secure::secret<32>> secret_key_negate(
    std::span<std::uint8_t const, 32> secret_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return webcpp::crypto::detail::secp256k1_tweaked_secret(
        [&](std::span<std::uint8_t, 32> secret_output) noexcept {
            return webcpp::crypto::detail::secp256k1_tweak_engine::secret_negate(secret_key,
                                                                                 secret_output);
        });
}

/**
 * A public key P plus t times the generator (`secp256k1_ec_pubkey_tweak_add`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param parsed_key The key P.
 * @param tweak_bytes The 32-byte tweak t, a big-endian scalar.
 * @return The tweaked key; `invalid_secret_key` for a tweak not below the group order, or a
 * sum at infinity.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<public_key> public_key_tweak_add(
    public_key const& parsed_key, std::span<std::uint8_t const, 32> tweak_bytes) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return webcpp::crypto::detail::secp256k1_tweaked_key(
        parsed_key, tweak_bytes, &webcpp::crypto::detail::secp256k1_tweak_engine::point_add);
}

/**
 * A public key P times t (`secp256k1_ec_pubkey_tweak_mul`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param parsed_key The key P.
 * @param tweak_bytes The 32-byte tweak t, a big-endian scalar.
 * @return The tweaked key; `invalid_secret_key` for a tweak that is zero or not below the
 * group order.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<public_key> public_key_tweak_mul(
    public_key const& parsed_key, std::span<std::uint8_t const, 32> tweak_bytes) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    return webcpp::crypto::detail::secp256k1_tweaked_key(
        parsed_key, tweak_bytes, &webcpp::crypto::detail::secp256k1_tweak_engine::point_mul);
}

/**
 * The negation -P of a public key (`secp256k1_ec_pubkey_negate`).
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param parsed_key The key P.
 * @return -P, the public key of the negated secret key; `backend_failure` should libsecp256k1
 * refuse a parsed key, which v0.8.0 does not.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<public_key> public_key_negate(
    public_key const& parsed_key) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    public_key negated_key = parsed_key;
    // A valid point always negates: libsecp256k1 returns 1 (v0.8.0), which the check keeps honest.
    if (!webcpp::crypto::detail::secp256k1_tweak_engine::point_negate(
            webcpp::crypto::detail::secp256k1_access::point(negated_key))) {
        return error::backend_failure;
    }
    return negated_key;
}

/**
 * The sum of public keys (`secp256k1_ec_pubkey_combine`), in a workspace the caller lends for
 * libsecp256k1's array of pointers.
 *
 * Tip: the sum of keys an attacker chooses is not a multisignature's key: the attacker picks
 * its key as another's negation plus its own (a rogue key), and the sum is its alone. MuSig2
 * aggregates keys safely.
 *
 * @tparam Backend The backend, `backends::secp256k1`.
 * @param parsed_keys The keys, at least one.
 * @param pointer_space At least `combine_workspace_size(parsed_keys.size())` bytes; zero when
 * the function returns, whatever it returns.
 * @return The sum; `invalid_input_size` for no keys or a short workspace; `invalid_public_key`
 * for a sum at infinity.
 */
template <class Backend = default_backend_t<families::secp256k1>>
[[nodiscard]] boost::system::result<public_key> public_key_combine(
    std::span<public_key const> parsed_keys, workspace pointer_space) noexcept {
    secure::timing_guard const timing_scope;
    static_assert(webcpp::crypto::detail::secp256k1_refuses_others<families::secp256k1, Backend>);
    // The carver first: it wipes the workspace on every return, a refusal's included.
    webcpp::crypto::detail::secp256k1_workspace pointer_carver(pointer_space);
    // libsecp256k1 checks the count with ARG_CHECK, whose callback aborts: refused first here.
    if (parsed_keys.empty() || pointer_space.size() < combine_workspace_size(parsed_keys.size())) {
        return error::invalid_input_size;
    }
    using access = webcpp::crypto::detail::secp256k1_access;
    auto* const key_pointers =
        pointer_carver.take<webcpp::crypto::detail::secp256k1_point const*>(parsed_keys.size());
    if (key_pointers == nullptr) {
        return error::invalid_input_size;
    }
    for (std::size_t key_index = 0; key_index < parsed_keys.size(); ++key_index) {
        key_pointers[key_index] = &access::point(parsed_keys[key_index]);
    }
    public_key combined_key = access::make_public_key();
    if (!webcpp::crypto::detail::secp256k1_tweak_engine::combine(
            std::span(key_pointers, parsed_keys.size()), access::point(combined_key))) {
        return error::invalid_public_key;
    }
    return combined_key;
}

}  // namespace webcpp::crypto::curves::secp256k1

#endif  // WEBCPP_CRYPTO_CURVES_SECP256K1_TWEAK_HPP
