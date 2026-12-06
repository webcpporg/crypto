// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_SYMMETRIC_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_SYMMETRIC_HPP

#include <webcpp/crypto/detail/backend/common.hpp>

#include <boost/hash2/digest.hpp>

#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>

/**
 * The symmetric capabilities (design D4): the AES block cipher, GCM, the AEADs, the secret boxes,
 * the raw stream cipher and the single-use key authenticator. Every operation is `noexcept`; one
 * that can fail returns `result<void>`; outputs are written into the caller's spans.
 */
namespace webcpp::crypto::detail::backend {

/** A keyed state's `init(state, key)`: the key's bytes, of a size the public type has checked. */
template <class Engine>
concept keyed_init =
    requires(Engine::state& engine_state, std::span<std::uint8_t const> key_bytes) {
        { Engine::init(engine_state, key_bytes) } noexcept -> fallible;
    };

/**
 * The AES block cipher: `init`, then `encrypt` and `decrypt` of one 16-byte block in place.
 *
 * The key size is not a parameter of the concept (D4 wrote `block_cipher<E, KeySize>`): `init`
 * takes the key as a dynamic span the public type has sized, so no expression could check it; the
 * engine is one class per key size, `block_engine<Backend, KeySize>`, and the table's cells assert
 * the concept per key size (STATUS.md ruling 1.1-I2).
 */
template <class Engine>
concept block_cipher = stateful_engine<Engine> && keyed_init<Engine> &&
                       requires(Engine::state& engine_state, std::span<std::uint8_t> block_bytes) {
                           { Engine::encrypt(engine_state, block_bytes) } noexcept -> fallible;
                           { Engine::decrypt(engine_state, block_bytes) } noexcept -> fallible;
                       };

/**
 * GCM over a block cipher, one-shot and incremental alike: `start(state, is_sealing, nonce,
 * associated_data)`, `run(state, data)` in place, any number of times, then `tag(state, out)` on
 * sealing or `check(state, tag)` on opening (the comparison in constant time, its verdict
 * `authentication_failed`), and `abandon(state)` for a message left unfinished.
 *
 * As for @ref block_cipher, the key size is the engine class's, not the concept's (ruling 1.1-I2).
 */
template <class Engine>
concept gcm =
    stateful_engine<Engine> && keyed_init<Engine> &&
    requires(
        Engine::state& engine_state, bool is_sealing, std::span<std::uint8_t const> nonce_bytes,
        std::span<std::uint8_t const> associated_data_bytes, std::span<std::uint8_t> data_bytes,
        boost::hash2::digest<16>& tag_output, std::array<std::uint8_t, 16> const& expected_tag) {
        {
            Engine::start(engine_state, is_sealing, nonce_bytes, associated_data_bytes)
        } noexcept -> fallible;
        { Engine::run(engine_state, data_bytes) } noexcept -> fallible;
        { Engine::tag(engine_state, tag_output) } noexcept -> fallible;
        { Engine::check(engine_state, expected_tag) } noexcept -> fallible;
        { Engine::abandon(engine_state) } noexcept -> std::same_as<void>;
    };

/**
 * GCM in one shot alone, for a backend that has no incremental GCM (WebCrypto's, design D2):
 * `seal(state, nonce, associated_data, data, tag)` encrypts the whole message in place and writes
 * the tag; `open(state, nonce, associated_data, data, tag)` checks the tag and decrypts in place
 * only when it holds (`authentication_failed` otherwise); `abandon(state)` as @ref gcm's.
 * `ciphers::gcm`'s one-shot members reach such an engine; its incremental members stop the build.
 *
 * As for @ref gcm, the key size is the engine class's, not the concept's (ruling 1.1-I2).
 */
template <class Engine>
concept gcm_one_shot =
    stateful_engine<Engine> && keyed_init<Engine> &&
    requires(Engine::state& engine_state, std::span<std::uint8_t const> nonce_bytes,
             std::span<std::uint8_t const> associated_data_bytes,
             std::span<std::uint8_t> data_bytes, boost::hash2::digest<16>& tag_output,
             std::array<std::uint8_t, 16> const& expected_tag) {
        {
            Engine::seal(engine_state, nonce_bytes, associated_data_bytes, data_bytes, tag_output)
        } noexcept -> fallible;
        {
            Engine::open(engine_state, nonce_bytes, associated_data_bytes, data_bytes, expected_tag)
        } noexcept -> fallible;
        { Engine::abandon(engine_state) } noexcept -> std::same_as<void>;
    };

/**
 * An AEAD of a family: `seal(state, nonce, associated_data, data, tag)` encrypts the data in place
 * and writes the tag; `open(state, nonce, associated_data, data, tag)` checks the tag in constant
 * time and decrypts in place only when it holds (`authentication_failed` otherwise). The tag has
 * the family's `tag_size`; the nonce is a dynamic span, its size the family's, checked by the
 * public type, so it is not part of the contract.
 */
template <class Engine, class Family>
concept aead =
    stateful_engine<Engine> && keyed_init<Engine> &&
    requires(Engine::state& engine_state, std::span<std::uint8_t const> nonce_bytes,
             std::span<std::uint8_t const> associated_data_bytes,
             std::span<std::uint8_t> data_bytes, boost::hash2::digest<Family::tag_size>& tag_output,
             std::array<std::uint8_t, Family::tag_size> const& expected_tag) {
        {
            Engine::seal(engine_state, nonce_bytes, associated_data_bytes, data_bytes, tag_output)
        } noexcept -> fallible;
        {
            Engine::open(engine_state, nonce_bytes, associated_data_bytes, data_bytes, expected_tag)
        } noexcept -> fallible;
    };

/**
 * A secret box of a family: an AEAD without associated data, its nonce the family's
 * `nonce_size`.
 */
template <class Engine, class Family>
concept authenticated_box =
    stateful_engine<Engine> && keyed_init<Engine> &&
    requires(Engine::state& engine_state,
             std::span<std::uint8_t const, Family::nonce_size> nonce_bytes,
             std::span<std::uint8_t> data_bytes, boost::hash2::digest<Family::tag_size>& tag_output,
             std::array<std::uint8_t, Family::tag_size> const& expected_tag) {
        { Engine::seal(engine_state, nonce_bytes, data_bytes, tag_output) } noexcept -> fallible;
        { Engine::open(engine_state, nonce_bytes, data_bytes, expected_tag) } noexcept -> fallible;
    };

/**
 * A raw stream cipher of a family (primitives' D4): `apply(state, nonce, initial_counter, data)`
 * XORs the keystream from block `initial_counter` into the data in place; the nonce has the
 * family's `nonce_size`, the counter its `counter_type`, and the public type has checked that the
 * data is non-empty and within the counter.
 */
template <class Engine, class Family>
concept stream_cipher =
    stateful_engine<Engine> && keyed_init<Engine> &&
    requires(Engine::state& engine_state,
             std::span<std::uint8_t const, Family::nonce_size> nonce_bytes,
             Family::counter_type initial_counter, std::span<std::uint8_t> data_bytes) {
        {
            Engine::apply(engine_state, nonce_bytes, initial_counter, data_bytes)
        } noexcept -> fallible;
    };

/**
 * A single-use key authenticator of a family (primitives' D14): one static
 * `authenticate(key, message, tag)` and no state, since no object keeps a key; the comparison of
 * `verify` is crypto's own, in constant time, so the engine has no `verify`.
 */
template <class Engine, class Family>
concept authenticator = requires(std::span<std::uint8_t const, Family::key_size> key_bytes,
                                 std::span<std::uint8_t const> message_bytes,
                                 std::span<std::uint8_t, Family::tag_size> tag_bytes) {
    { Engine::authenticate(key_bytes, message_bytes, tag_bytes) } noexcept -> fallible;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_SYMMETRIC_HPP
