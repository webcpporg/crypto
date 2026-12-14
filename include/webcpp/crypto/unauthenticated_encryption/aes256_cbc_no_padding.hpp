// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_AES256_CBC_NO_PADDING_HPP
#define WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_AES256_CBC_NO_PADDING_HPP

#ifndef WEBCPP_CRYPTO_HAS_BITCOIN_CRYPTO
#error "Add /webcpp/crypto//bitcoin_crypto to use AES-256-CBC without padding."
#endif

#include <boost/system/result.hpp>
#include <webcpp/crypto/config.hpp>
#include <webcpp/crypto/error.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace webcpp::crypto::unauthenticated_encryption {

/**
 * Bitcoin Core's AES-256-CBC for protocols with external authentication and whole blocks.
 *
 * The caller supplies a fresh unpredictable IV for every encryption and authenticates both
 * IV and ciphertext before decryption. There is no padding, integrity check or IV generation.
 * Equal input and output lengths must be multiples of 16. An empty message succeeds. Output
 * must be disjoint from the input, key and IV. Invalid buffers leave output untouched.
 */
struct aes256_cbc_no_padding {
    /** A borrowed 256-bit key. */
    using key_type = std::span<std::uint8_t const, 32>;
    /** A borrowed initialization vector. */
    using iv_type = std::span<std::uint8_t const, 16>;
    /** The size of one AES block, in bytes. */
    static constexpr std::size_t block_size = iv_type::extent;
    /** Largest whole message for which Core's final signed written + 16 test fits. */
    static constexpr std::size_t max_input_size =
        ((std::numeric_limits<int>::max() / block_size) - 1) * block_size;

    /**
     * Encrypts the plaintext blocks.
     *
     * @param key The AES key.
     * @param iv The fresh unpredictable IV.
     * @param input The plaintext.
     * @param output Receives the ciphertext.
     * @return Success, invalid_input_size, message_too_long or backend_failure.
     */
    [[nodiscard]] static boost::system::result<void> encrypt(
        key_type key, iv_type iv, std::span<std::uint8_t const> input,
        std::span<std::uint8_t> output) noexcept;

    /**
     * Decrypts ciphertext that the caller has already authenticated with its IV.
     *
     * @param key The AES key.
     * @param iv The authenticated IV.
     * @param input The authenticated ciphertext.
     * @param output Receives the plaintext.
     * @return Success, invalid_input_size, message_too_long or backend_failure.
     */
    [[nodiscard]] static boost::system::result<void> decrypt(
        key_type key, iv_type iv, std::span<std::uint8_t const> input,
        std::span<std::uint8_t> output) noexcept;
};

}  // namespace webcpp::crypto::unauthenticated_encryption

#endif  // WEBCPP_CRYPTO_UNAUTHENTICATED_ENCRYPTION_AES256_CBC_NO_PADDING_HPP
