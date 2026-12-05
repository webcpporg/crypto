// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The stream cipher's contract (design D3, owner decision 5): the concept
 `unauthenticated_encryption::stream_cipher`, what every raw stream cipher is, and the free
 synchronous form of its member, `unauthenticated_encryption::apply_keystream(cipher, nonce, data,
 initial_counter)`; and `detail::counter_overflows`, the one check of a counter's end that every
 stream cipher's `apply_keystream` makes before its backend runs.

 The namespace is named by what its contract is for and warns its reader: encryption that
 authenticates nothing, for a protocol that brings its own authentication (NIP-44, whose
 HMAC-SHA256 covers the nonce and the ciphertext). A program's own messages are sealed by
 `secret_key_encryption`, whose AEADs authenticate. The algorithms that satisfy the concept stay
 in `ciphers` under their names; `<webcpp/crypto/ciphers/stream_cipher.hpp>` includes this header,
 so that a program that includes `ciphers/chacha20.hpp` has the free form. It needs no backend.

 The concept reads the algorithm's own shape, `nonce_size`, `block_size` and `counter_type`, never
 ChaCha20's (owner decision 7), so that a stream cipher of another shape, as AES-CTR will be, joins
 it unchanged.

 @see "Unauthenticated encryption: `webcpp::crypto::unauthenticated_encryption`", in the guide.
*/
#ifndef WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_STREAM_CIPHER_HPP
#define WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_STREAM_CIPHER_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/engines.hpp>  // detail::dependent_false
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace webcpp::crypto::detail {

/**
 * Whether `data_size` bytes need more `BlockSize`-byte blocks than a counter of type `Counter`
 * has left from `initial_counter`, the first block included (owner decision 7): the counter's end,
 * from the algorithm's block size and counter width, which every stream cipher's
 * `apply_keystream` checks before its backend runs, so that no backend wraps the counter, carries
 * it into the nonce or aborts the program.
 *
 * Computed in 64 bits, the blocks rounded up after the division, with no sum that can wrap: for
 * ChaCha20 (64-byte blocks, a 32-bit counter), true exactly when the blocks exceed
 * `2^32 - initial_counter`.
 *
 * @tparam BlockSize The algorithm's block size, in bytes.
 * @tparam Counter The algorithm's counter type, a standard unsigned integer of at most 64 bits.
 * @param data_size The data's size, in bytes.
 * @param initial_counter The counter of the first block.
 * @return Whether the data overflows the counter; never for empty data.
 */
template <std::size_t BlockSize, std::unsigned_integral Counter>
    requires(BlockSize > 0 && std::numeric_limits<Counter>::digits <= 64)
[[nodiscard]] constexpr bool counter_overflows(std::uint64_t data_size,
                                               Counter initial_counter) noexcept {
    std::uint64_t const blocks = (data_size / BlockSize) + (data_size % BlockSize != 0 ? 1U : 0U);
    // The parentheses keep windows.h's max macro out.
    // NOLINTBEGIN(readability-redundant-parentheses)
    std::uint64_t const blocks_after_first =
        // NOLINTNEXTLINE(readability-redundant-parentheses): they stop <windows.h>'s macro max
        std::uint64_t{(std::numeric_limits<Counter>::max)()} - initial_counter;
    // NOLINTEND(readability-redundant-parentheses)
    return blocks != 0 && blocks - 1 > blocks_after_first;
}

}  // namespace webcpp::crypto::detail

namespace webcpp::crypto::unauthenticated_encryption {

/**
 * Whether `Cipher` is a raw stream cipher (design D3): no AEAD, since it authenticates nothing.
 *
 * `ciphers::chacha20<Backend>` is, and every stream cipher of another shape will be:
 * - `Cipher::key_size`, `Cipher::nonce_size` and `Cipher::block_size` (more than 0), sizes in
 *   bytes, and `typename Cipher::counter_type`, the algorithm's block counter, a standard unsigned
 *   integer of at most 64 bits;
 * - `Cipher::from_key(key_bytes)` gives `result<Cipher>`;
 * - `keyed_cipher.apply_keystream(nonce_bytes, data_bytes, initial_counter)` XORs the keystream
 *   from the block `initial_counter` into `data_bytes`, in place, and gives `result<void>`.
 *
 * An AEAD is a `secret_key_encryption::aead::cipher`, a secret box a
 * `secret_key_encryption::authenticated_box`; neither is a `stream_cipher`.
 *
 * @tparam Cipher A type, without its reference and qualifiers.
 */
template <class Cipher>
concept stream_cipher =
    requires(Cipher& keyed_cipher, std::span<std::uint8_t const>& key_bytes,
             std::span<std::uint8_t const> const& nonce_bytes, std::span<std::uint8_t>& data_bytes,
             Cipher::counter_type initial_counter) {
        { Cipher::key_size } -> std::convertible_to<std::size_t>;
        { Cipher::nonce_size } -> std::convertible_to<std::size_t>;
        { Cipher::block_size } -> std::convertible_to<std::size_t>;
        typename Cipher::counter_type;
        requires std::unsigned_integral<typename Cipher::counter_type>;
        requires std::numeric_limits<typename Cipher::counter_type>::digits <= 64;
        requires(Cipher::block_size > 0);
        { Cipher::from_key(key_bytes) } -> std::same_as<boost::system::result<Cipher>>;
        {
            keyed_cipher.apply_keystream(nonce_bytes, data_bytes, initial_counter)
        } -> std::same_as<boost::system::result<void>>;
    };

/**
 * XORs the keystream into `data_bytes`, in place,
 * `keyed_cipher.apply_keystream(nonce_bytes, data_bytes, initial_counter)`: the free form of the
 * stream cipher's own `apply_keystream`, which it calls, with its results and its errors.
 *
 * Encryption and decryption are this one call. It authenticates nothing: a bit flipped in the
 * ciphertext flips the same bit of the plaintext. A protocol that uses it authenticates the nonce
 * and the ciphertext itself, as NIP-44 does with HMAC-SHA256; a program's own messages are sealed
 * by `secret_key_encryption`.
 *
 * @tparam Cipher A `stream_cipher`: `ciphers::chacha20<Backend>`.
 * @param keyed_cipher The keyed object.
 * @param nonce_bytes The nonce, the algorithm's `nonce_size` bytes, never reused under this key.
 * @param data_bytes The data, the plaintext or the ciphertext, XORed in place.
 * @param initial_counter The block counter of the first block, the algorithm's `counter_type`.
 * @return What `keyed_cipher.apply_keystream` returns: nothing, or its error (`invalid_state`,
 * `invalid_nonce_size`, `counter_overflow`, `backend_failure`).
 */
template <stream_cipher Cipher>
[[nodiscard]] boost::system::result<void> apply_keystream(
    Cipher& keyed_cipher, std::span<std::uint8_t const> nonce_bytes,
    std::span<std::uint8_t> data_bytes,
    typename Cipher::counter_type
        initial_counter) noexcept(noexcept(keyed_cipher.apply_keystream(nonce_bytes, data_bytes,
                                                                        initial_counter))) {
    secure::timing_guard const timing_scope;
    return keyed_cipher.apply_keystream(nonce_bytes, data_bytes, initial_counter);
}

/**
 * Refuses a type that is no stream cipher, an AEAD or a block cipher among them, with one message
 * that says what it takes.
 *
 * @tparam Cipher The type given.
 * @tparam Arguments The other arguments' types.
 */
template <class Cipher, class... Arguments>
    requires(!stream_cipher<Cipher>)
void apply_keystream(Cipher& /*keyed_cipher*/, Arguments&&... /*arguments*/) noexcept {
    static_assert(detail::dependent_false<Cipher>,
                  "webcpp::crypto: unauthenticated_encryption::apply_keystream takes a stream "
                  "cipher (ciphers::chacha20); an AEAD seals and opens through "
                  "secret_key_encryption::aead.");
}

}  // namespace webcpp::crypto::unauthenticated_encryption

#endif  // WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_STREAM_CIPHER_HPP
