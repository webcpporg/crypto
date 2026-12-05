// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// RFC 8439 section 2.8's AEAD composed from the raw pieces, against each backend's
// ChaCha20-Poly1305 (design D17): check_rfc8439_composition<S, P, A> derives the one-time Poly1305
// key from ciphers::chacha20<S>'s keystream at counter 0 (section 2.6), encrypts the plaintext
// through apply_keystream from counter 1, authenticates aad || pad16 || ciphertext || pad16 ||
// le64(aad length) || le64(ciphertext length) with authenticators::poly1305<P>, and asserts that
// the ciphertext and the tag equal, byte for byte, ciphers::chacha20_poly1305<A>'s seal of the same
// key, nonce, aad and plaintext. Every combination runs the same cases, drawn once: section 2.8.2's
// vector, its ciphertext and tag also checked against the RFC's bytes, then random keys and nonces
// over every pair of message lengths (0, 1, 15, 16, 17, 63, 64, 65, 255, 1024) and aad lengths (0,
// 1, 12, 16, 17). A failure's message names the combination, "<stream>/<authenticator>/<aead>", the
// case and the lengths. The derived key is wiped after each case.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_COMPOSITION_CHECKS_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_COMPOSITION_CHECKS_HPP

#include "aead_checks.hpp"
#include "agreement.hpp"
#include "hex.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/secure/erase_secret.hpp>

#include <boost/core/lightweight_test.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <random>
#include <span>
#include <string>
#include <tuple>
#include <vector>

namespace webcpp::test {

/** One case of the composition: what every combination seals. */
struct composition_case {
    /** What the case is, as a failure names it. */
    std::string name;
    /** The 32-byte key. */
    std::vector<std::uint8_t> key;
    /** The 12-byte nonce. */
    std::vector<std::uint8_t> nonce;
    /** The additional data. */
    std::vector<std::uint8_t> associated_data;
    /** The plaintext. */
    std::vector<std::uint8_t> plaintext;
};

/** The message lengths of the random cases. */
inline constexpr auto composition_message_sizes =
    std::to_array<std::size_t>({0, 1, 15, 16, 17, 63, 64, 65, 255, 1024});
/** The additional data's lengths of the random cases. */
inline constexpr auto composition_aad_sizes = std::to_array<std::size_t>({0, 1, 12, 16, 17});

/**
 * The cases every combination runs, drawn once by `run_composition_matrix`: section 2.8.2's vector
 * first, then one random key, nonce, aad and plaintext for every pair of lengths, from a fixed
 * seed, so that a failure repeats.
 */
inline std::vector<composition_case> composition_cases() {
    std::vector<composition_case> drawn;
    auto const& vector = chacha20_poly1305_cases[0];
    drawn.push_back({
        .name = "RFC 8439 section 2.8.2",
        .key = from_hex(vector.key),
        .nonce = from_hex(vector.nonce),
        .associated_data = from_hex(vector.associated_data),
        .plaintext = from_hex(vector.plaintext),
    });
    // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp): reproducible
    std::mt19937_64 generator(20261205);
    for (std::size_t const message_size : composition_message_sizes) {
        for (std::size_t const aad_size : composition_aad_sizes) {
            drawn.push_back({
                .name = "a random case",
                .key = random_bytes(generator, 32),
                .nonce = random_bytes(generator, 12),
                .associated_data = random_bytes(generator, aad_size),
                .plaintext = random_bytes(generator, message_size),
            });
        }
    }
    return drawn;
}

/** Appends zeros to `bytes` up to a multiple of 16 (RFC 8439 section 2.8's pad16). */
inline void pad16(std::vector<std::uint8_t>& bytes) {
    bytes.resize((bytes.size() + 15) / 16 * 16, 0);
}

/** Appends `value` to `bytes` as 8 bytes, little-endian. */
inline void append_le64(std::vector<std::uint8_t>& bytes, std::uint64_t value) {
    for (unsigned index = 0; index < 8; ++index) {
        bytes.push_back(static_cast<std::uint8_t>(value >> (8U * index)));
    }
}

/**
 * What Poly1305 authenticates in RFC 8439 section 2.8: aad || pad16 || ciphertext || pad16 ||
 * le64(aad length) || le64(ciphertext length).
 */
inline std::vector<std::uint8_t> rfc8439_mac_data(std::span<std::uint8_t const> associated_data,
                                                  std::span<std::uint8_t const> ciphertext) {
    std::vector<std::uint8_t> mac_data(associated_data.begin(), associated_data.end());
    pad16(mac_data);
    mac_data.insert(mac_data.end(), ciphertext.begin(), ciphertext.end());
    pad16(mac_data);
    append_le64(mac_data, associated_data.size());
    append_le64(mac_data, ciphertext.size());
    return mac_data;
}

/** Reports a failure of one combination and case, naming them and the lengths. */
inline void report_composition(std::string const& combination, composition_case const& c,
                               std::string const& what) {
    std::string const message = combination + ", " + c.name + " (message of " +
                                std::to_string(c.plaintext.size()) + " bytes, aad of " +
                                std::to_string(c.associated_data.size()) + " bytes): " + what;
    BOOST_ERROR(message.c_str());
}

/** The AEAD composed from the raw pieces: its ciphertext and its tag, in hex, or why it failed. */
struct composed_aead {
    /** The ciphertext. */
    std::string ciphertext;
    /** The tag. */
    std::string tag;
    /** What failed, or empty. */
    std::string failure;
};

// tag::compose[]
/**
 * RFC 8439 section 2.8's AEAD of one case composed from `ciphers::chacha20<StreamBackend>` and
 * `authenticators::poly1305<AuthenticatorBackend>`; the one-time key is wiped before it returns.
 */
template <class StreamBackend, class AuthenticatorBackend>
composed_aead compose(composition_case const& c) {
    namespace crypto = webcpp::crypto;
    auto cipher = crypto::ciphers::chacha20<StreamBackend>::from_key(c.key);
    if (!cipher) {
        return {.ciphertext = {}, .tag = {}, .failure = "the stream cipher's from_key failed"};
    }
    // Section 2.6: the one-time key, the first 32 bytes of the keystream at counter 0.
    std::array<std::uint8_t, 64> poly_key{};
    auto ciphertext = c.plaintext;
    bool const encrypted = cipher->apply_keystream(c.nonce, poly_key, 0).has_value() &&
                           cipher->apply_keystream(c.nonce, ciphertext, 1).has_value();
    auto const tag = crypto::authenticators::poly1305<AuthenticatorBackend>::authenticate(
        std::span(poly_key).first(32), rfc8439_mac_data(c.associated_data, ciphertext));
    webcpp::secure::erase_secret(poly_key);
    if (!encrypted || !tag) {
        return {.ciphertext = {}, .tag = {}, .failure = "the raw pieces failed"};
    }
    return {.ciphertext = to_hex(ciphertext), .tag = to_hex(*tag), .failure = {}};
}

// end::compose[]

/** `ciphers::chacha20_poly1305<AeadBackend>`'s seal of one case, in hex, or why it failed. */
template <class AeadBackend>
composed_aead sealed_by_aead(composition_case const& c) {
    auto aead = webcpp::crypto::ciphers::chacha20_poly1305<AeadBackend>::from_key(c.key);
    if (!aead) {
        return {.ciphertext = {}, .tag = {}, .failure = "the AEAD's from_key failed"};
    }
    auto data = c.plaintext;
    auto const tag = aead->seal(c.nonce, c.associated_data, data);
    if (!tag) {
        return {.ciphertext = {}, .tag = {}, .failure = "the AEAD's seal failed"};
    }
    return {.ciphertext = to_hex(data), .tag = to_hex(*tag), .failure = {}};
}

/**
 * RFC 8439 section 2.8's AEAD composed from `ciphers::chacha20<StreamBackend>` and
 * `authenticators::poly1305<AuthenticatorBackend>`, against
 * `ciphers::chacha20_poly1305<AeadBackend>`'s seal, byte for byte, over every case; section
 * 2.8.2's vector, the first case, also against the RFC's bytes. A failure names
 * "<stream>/<authenticator>/<aead>", the case and the lengths.
 */
template <class StreamBackend, class AuthenticatorBackend, class AeadBackend>
void check_rfc8439_composition(std::span<composition_case const> cases) {
    std::string const combination = std::string(StreamBackend::name) + "/" +
                                    std::string(AuthenticatorBackend::name) + "/" +
                                    std::string(AeadBackend::name);
    std::size_t agreed = 0;
    for (auto const& c : cases) {
        auto const composed = compose<StreamBackend, AuthenticatorBackend>(c);
        auto const sealed = sealed_by_aead<AeadBackend>(c);
        bool same = composed.failure.empty() && sealed.failure.empty();
        if (!composed.failure.empty() || !sealed.failure.empty()) {
            report_composition(combination, c, composed.failure + sealed.failure);
        }
        if (same && composed.ciphertext != sealed.ciphertext) {
            report_composition(combination, c,
                               "the composed ciphertext " + composed.ciphertext +
                                   " is not the AEAD's " + sealed.ciphertext);
            same = false;
        }
        if (same && composed.tag != sealed.tag) {
            report_composition(
                combination, c,
                "the composed tag " + composed.tag + " is not the AEAD's " + sealed.tag);
            same = false;
        }
        if (same && &c == &cases.front()) {
            auto const& vector = chacha20_poly1305_cases[0];
            if (composed.ciphertext != vector.ciphertext || composed.tag != vector.tag) {
                report_composition(combination, c, "the ciphertext or the tag is not the RFC's");
                same = false;
            }
        }
        if (same) {
            ++agreed;
        }
    }
    BOOST_TEST_EQ(agreed, cases.size());
}

/**
 * `check_rfc8439_composition` over every combination given, each a
 * `std::tuple<StreamBackend, AuthenticatorBackend, AeadBackend>`, on the same cases, drawn once.
 */
template <class... Combinations>
void run_composition_matrix() {
    auto const cases = composition_cases();
    (
        [&cases]<class StreamBackend, class AuthenticatorBackend, class AeadBackend>(
            std::tuple<StreamBackend, AuthenticatorBackend, AeadBackend>* /*combination*/) {
            check_rfc8439_composition<StreamBackend, AuthenticatorBackend, AeadBackend>(cases);
        }(static_cast<Combinations*>(nullptr)),
        ...);
}

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_COMPOSITION_CHECKS_HPP
