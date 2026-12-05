// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_FAMILIES_HPP
#define WEBCPP_CRYPTO_DETAIL_FAMILIES_HPP

// The symmetric families whose sizes the engine concepts read (detail/backend/symmetric.hpp):
// defined here, apart from their public headers, so that a backend header, which includes none
// of those, can assert its engines' concepts after each specialization (design D5). A program
// names them through the public headers, which include this one.

#include <cstddef>
#include <cstdint>

namespace webcpp::crypto::families {

/** RFC 8439's ChaCha20-Poly1305: a 32-byte key, a 12-byte nonce, a 16-byte tag. */
struct chacha20_poly1305 {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly (RFC 8439 section 2.8). */
    static constexpr std::size_t nonce_size = 12;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /** The longest message, 2^38 - 64 bytes: ChaCha20's 32-bit block counter (section 2.8). */
    static constexpr std::uint64_t max_message_size = (std::uint64_t{1} << 38U) - 64;
    /** The longest associated data, 2^64 - 1 bytes (section 2.8). */
    static constexpr std::uint64_t max_associated_data_size = ~std::uint64_t{0};
};

/**
 * The original ChaCha20-Poly1305, an 8-byte nonce and a 64-bit block counter, as libsodium's
 * `crypto_aead_chacha20poly1305` has it.
 */
struct chacha20_poly1305_original {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = 8;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /** The longest message, 2^64 - 17 bytes. */
    static constexpr std::uint64_t max_message_size = ~std::uint64_t{0} - 16;
    /** The longest associated data, 2^64 - 1 bytes. */
    static constexpr std::uint64_t max_associated_data_size = ~std::uint64_t{0};
};

/** XChaCha20-Poly1305, a 24-byte nonce safe to draw at random. */
struct xchacha20_poly1305 {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = 24;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /** The longest message, 2^64 - 17 bytes. */
    static constexpr std::uint64_t max_message_size = ~std::uint64_t{0} - 16;
    /** The longest associated data, 2^64 - 1 bytes. */
    static constexpr std::uint64_t max_associated_data_size = ~std::uint64_t{0};
};

/** RFC 8439's ChaCha20: a 32-byte key, a 12-byte nonce, a 32-bit block counter. */
struct chacha20 {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly (RFC 8439 section 2.3). */
    static constexpr std::size_t nonce_size = 12;
    /** The block's size: the keystream is made one 64-byte block per counter value. */
    static constexpr std::size_t block_size = 64;
    /** The block counter, RFC 8439's 32 bits. */
    using counter_type = std::uint32_t;
    /** The longest data from counter 0, 2^38 bytes: 2^32 blocks of 64 bytes. */
    static constexpr std::uint64_t max_message_size = std::uint64_t{1} << 38U;
};

/** RFC 8439's Poly1305: a 32-byte one-time key, r and s, and a 16-byte tag. */
struct poly1305 {
    /** The key's size: r and s, RFC 8439 section 2.5. */
    static constexpr std::size_t key_size = 32;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
};

/**
 * NaCl's and libsodium's `crypto_secretbox`, XSalsa20-Poly1305: a 32-byte key, a 24-byte nonce
 * safe to draw at random, a 16-byte tag, and no associated data.
 */
struct secretbox_xsalsa20poly1305 {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = 24;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /**
     * The longest message, 2^64 - 17 bytes: libsodium's `crypto_secretbox_MESSAGEBYTES_MAX` on a
     * 64-bit target.
     *
     * On a 32-bit target, wasm32 among them, libsodium's is 2^32 - 17 bytes, more than a
     * message there can be, since the 4 GiB of memory also hold the program.
     */
    static constexpr std::uint64_t max_message_size = ~std::uint64_t{0} - 16;
};

/**
 * libsodium's `crypto_secretbox_xchacha20poly1305`: `crypto_secretbox` with XChaCha20 in place
 * of XSalsa20, a 24-byte nonce safe to draw at random, and no associated data.
 */
struct secretbox_xchacha20poly1305 {
    /** The key's size. */
    static constexpr std::size_t key_size = 32;
    /** The nonce's size, exactly. */
    static constexpr std::size_t nonce_size = 24;
    /** The tag's size. */
    static constexpr std::size_t tag_size = 16;
    /** The longest message, 2^64 - 17 bytes. */
    static constexpr std::uint64_t max_message_size = ~std::uint64_t{0} - 16;
};

}  // namespace webcpp::crypto::families

#endif  // WEBCPP_CRYPTO_DETAIL_FAMILIES_HPP
