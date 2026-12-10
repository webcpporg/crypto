// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The constant-time paths that memcheck (ctgrind_test.cpp) and MemorySanitizer (msan_test.cpp)
// both check, written once against a checker's four primitives, so that the two checkers'
// coverage cannot diverge: a later family adds its path here. A checker is a type with
//
// - `static void mark_secret(std::span<std::uint8_t>)`: the bytes are secret from now on;
// - `static void mark_public(std::span<std::uint8_t const>)`: the bytes are public, as a public
//   key derived from a secret one is;
// - `static std::optional<bool> traced(std::span<std::uint8_t const>)`: whether the secret mark
//   reached some byte of these, so that the path that wrote them is traced; empty when the
//   checker could not read its own shadow, which every check here counts as a failure;
// - `static void verdict(bool const&)`: the verdict, whether a tag matched, must be public, the
//   checker reports it otherwise;
//
// and two facts about its shadow: `exact_subtraction`, whether the mark follows a subtraction's
// carry (memcheck's does, MemorySanitizer's approximation drops it, so that a constant-time
// reduction of a secret to one bit comes out public, msan_test.cpp says more), and
// `reads_destroyed`, whether a destroyed object's bytes can be read back (MemorySanitizer marks
// them by itself, -fsanitize-memory-use-after-dtor). A trace that the shadow cannot keep is not
// checked; the other checker checks it.

#ifndef WEBCPP_TEST_CRYPTO_CONSTANT_TIME_PATHS_HPP
#define WEBCPP_TEST_CRYPTO_CONSTANT_TIME_PATHS_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/bearssl.hpp>
#include <webcpp/crypto/backends/ctaes.hpp>
#include <webcpp/crypto/backends/secp256k1.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/chacha20.hpp>
#include <webcpp/crypto/ciphers/chacha20_poly1305.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/curves/ed25519/formats.hpp>
#include <webcpp/crypto/curves/p256.hpp>
#include <webcpp/crypto/curves/p256/formats.hpp>
#include <webcpp/crypto/curves/secp256k1.hpp>
#include <webcpp/crypto/curves/secp256k1/ellswift.hpp>
#include <webcpp/crypto/curves/secp256k1/formats.hpp>
#include <webcpp/crypto/curves/secp256k1/musig.hpp>
#include <webcpp/crypto/curves/secp256k1/silent_payments.hpp>
#include <webcpp/crypto/curves/secp256k1/tweak.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/curves/x25519/formats.hpp>
#include <webcpp/crypto/detail/browser/public_keys.hpp>
#include <webcpp/crypto/detail/bytes.hpp>
#include <webcpp/crypto/detail/p_curves.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/crypto/key_exchange/kx.hpp>
#include <webcpp/crypto/public_key_encryption/box.hpp>
#include <webcpp/crypto/public_key_encryption/hpke.hpp>
#include <webcpp/crypto/public_key_encryption/sealed_box.hpp>
#include <webcpp/crypto/secret_key_encryption/authenticated_box.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>
#include <webcpp/crypto/signing.hpp>
#include <webcpp/hash/base58_with_checksum.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/secret.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace webcpp::test::constant_time {

namespace crypto = webcpp::crypto;
namespace secure = webcpp::secure;
using crypto::backends::sodium;

/** The bytes of an object, for a checker's primitives. */
template <class T>
std::span<std::uint8_t const> bytes_of(T const& object) {
    return {reinterpret_cast<std::uint8_t const*>(&object), sizeof object};
}

/** Counts a failed check, with its name. */
inline int check(bool ok, char const* what) {
    if (!ok) {
        std::printf("FAILED: %s\n", what);
    }
    return ok ? 0 : 1;
}

/** Whether the checker read its shadow and the secret mark reached `bytes`. */
template <class Checker>
bool carries_mark(std::span<std::uint8_t const> bytes) {
    std::optional<bool> const traced = Checker::traced(bytes);
    return traced.has_value() && *traced;
}

/** Whether the checker read its shadow and the secret mark reached none of `bytes`. */
template <class Checker>
bool clear_of_mark(std::span<std::uint8_t const> bytes) {
    std::optional<bool> const traced = Checker::traced(bytes);
    return traced.has_value() && !*traced;
}

/** constant_time_equal with both sides secret, its result marked public for the test's branch. */
template <class Checker>
int constant_time_equal_path() {
    std::array<std::uint8_t, 16> a{};
    std::array<std::uint8_t, 16> b{};
    Checker::mark_secret(a);
    Checker::mark_secret(b);
    // Not const: the mark changes the object in the checker's shadow, so it is read again.
    bool same = secure::constant_time_equal(a, b);  // NOLINT(misc-const-correctness)
    Checker::mark_public(bytes_of(same));
    return check(same, "constant_time_equal");
}

/**
 * is_all_zero with its bytes secret. The bytes are undefined, not zero, so its result is
 * whatever they hold: only its being traced is checked, where the shadow follows a subtraction's
 * carry (its reduction is ((total - 1) >> 8) & 1).
 */
template <class Checker>
int all_zero() {
    std::array<std::uint8_t, 32> bytes{};
    Checker::mark_secret(bytes);
    bool const zero = crypto::detail::is_all_zero(bytes);
    if constexpr (Checker::exact_subtraction) {
        return check(carries_mark<Checker>(bytes_of(zero)), "is_all_zero");
    } else {
        return 0;
    }
}

/**
 * secret's wipe: a move, a move assignment and the destructor overwrite the bytes they leave
 * behind with constants, without a branch on them, so that the checker holds them public after.
 */
template <class Checker>
int secret_wipe() {
    using secret = secure::secret<32>;
    alignas(secret) std::array<std::byte, sizeof(secret)> storage{};
    auto* const first = new (storage.data()) secret;
    std::ranges::fill(first->writable(), std::uint8_t{0x42});
    Checker::mark_secret(first->writable());
    secret moved(std::move(*first));
    bool const moved_from_wiped = clear_of_mark<Checker>(first->bytes());
    secret assigned;
    assigned = std::move(moved);
    bool const assigned_from_wiped =
        clear_of_mark<Checker>(moved.bytes());  // NOLINT(bugprone-use-after-move)
    bool const kept = carries_mark<Checker>(assigned.bytes());
    *first = std::move(assigned);
    first->~secret();
    // MemorySanitizer poisons a destroyed object by itself: only a checker that reads it back
    // checks the destructor's wipe.
    bool const destroyed_wiped =
        !Checker::reads_destroyed ||
        clear_of_mark<Checker>(
            {reinterpret_cast<std::uint8_t const*>(storage.data()), storage.size()});
    return check(moved_from_wiped && assigned_from_wiped && kept && destroyed_wiped,
                 "secret's wipe");
}

/** erase_secret: it overwrites a secret buffer with constants, without a branch on its bytes. */
template <class Checker>
int erase_secret_path() {
    std::array<std::uint8_t, 32> buffer{};
    buffer.fill(0x42);
    Checker::mark_secret(buffer);
    secure::erase_secret(buffer);
    return check(clear_of_mark<Checker>(buffer), "erase_secret");
}

/**
 * from_key, seal and open of an AEAD, with empty associated data, or of a secret box, which takes
 * none, with the key, the data and the tag secret: an open of the message, then an open of no
 * message under the same tag, which fails. Each verdict must be public: the engine or the library
 * marks it so, and only it.
 */
template <class Checker, class Aead>
int seal_and_open(char const* what) {
    constexpr bool without_associated_data = crypto::secret_key_encryption::authenticated_box<Aead>;
    auto const seal_with = [](Aead& keyed, auto const& nonce_bytes, std::span<std::uint8_t> bytes) {
        if constexpr (without_associated_data) {
            return keyed.seal(nonce_bytes, bytes);
        } else {
            return keyed.seal(nonce_bytes, {}, bytes);
        }
    };
    auto const open_with = [](Aead& keyed, auto const& nonce_bytes, std::span<std::uint8_t> bytes,
                              auto const& tag_bytes) {
        if constexpr (without_associated_data) {
            return keyed.open(nonce_bytes, bytes, tag_bytes);
        } else {
            return keyed.open(nonce_bytes, {}, bytes, tag_bytes);
        }
    };
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, Aead::nonce_size> const nonce{};
    std::array<std::uint8_t, 64> data{};
    key.fill(0x42);
    data.fill(0x17);
    Checker::mark_secret(key);
    Checker::mark_secret(data);
    auto made = Aead::from_key(key);
    auto tag = seal_with(*made, nonce, data);
    int const failures =
        check(tag.has_value() && carries_mark<Checker>(data) && carries_mark<Checker>(*tag), what);
    Checker::mark_secret(*tag);
    auto const opened = open_with(*made, nonce, data, *tag);
    bool const opened_verdict = opened.has_value();
    Checker::verdict(opened_verdict);
    auto const none = open_with(*made, nonce, std::span<std::uint8_t>{}, *tag);
    bool const none_verdict = none.has_value();
    Checker::verdict(none_verdict);
    return failures + check(opened_verdict && !none_verdict, what);
}

/**
 * from_key and apply_keystream of a raw stream cipher from counter 1, with the key and 200 bytes
 * of data secret: the keystream XORed in must carry the mark, and the object's wipe runs when it
 * is destroyed. ChaCha20 has no verdict: nothing is marked public.
 */
template <class Checker, class Cipher>
int keystream(char const* what) {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, Cipher::nonce_size> const nonce{};
    std::array<std::uint8_t, 200> data{};
    key.fill(0x42);
    data.fill(0x17);
    Checker::mark_secret(key);
    Checker::mark_secret(data);
    bool applied = false;
    {
        auto made = Cipher::from_key(key);
        applied = made.has_value() && made->apply_keystream(nonce, data, 1).has_value();
    }
    return check(applied && carries_mark<Checker>(data), what);
}

/**
 * authenticate and verify of a single-use key authenticator (Poly1305), with the key, 200 bytes of
 * message and the tags secret: the tag must carry the mark; verify with the right tag, then with a
 * tag differing in its last byte, which fails. Each verdict must be public: crypto declassifies
 * it where it first branches on it (design D12), and only there.
 */
template <class Checker, class Authenticator>
int one_time_tag(char const* what) {
    std::array<std::uint8_t, Authenticator::key_size> key{};
    std::array<std::uint8_t, 200> message{};
    key.fill(0x42);
    message.fill(0x17);
    Checker::mark_secret(key);
    Checker::mark_secret(message);
    auto tag = Authenticator::authenticate(key, message);
    int const failures = check(tag.has_value() && carries_mark<Checker>(*tag), what);
    if (!tag.has_value()) {
        return failures;
    }
    Checker::mark_secret(*tag);
    auto const matched = Authenticator::verify(key, message, *tag);
    bool const matched_verdict = matched.has_value();
    Checker::verdict(matched_verdict);
    auto other = *tag;
    other[Authenticator::tag_size - 1] ^= 0x01U;
    auto const differed = Authenticator::verify(key, message, other);
    bool const differed_verdict = differed.has_value();
    Checker::verdict(differed_verdict);
    return failures + check(matched_verdict && !differed_verdict, what);
}

/** from_key, encrypt and decrypt of ctaes with the key and the block secret. */
template <class Checker>
int ctaes_block() {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 16> block{};
    key.fill(0x42);
    block.fill(0x17);
    Checker::mark_secret(key);
    Checker::mark_secret(block);
    auto made = crypto::ciphers::aes256<crypto::backends::ctaes>::from_key(key);
    bool const ok = made && made->encrypt(block) && made->decrypt(block);
    return check(ok && carries_mark<Checker>(block), "ctaes");
}

/**
 * Ed25519 on libsodium: from_secret and sign, under eddsa and under eddsa_prehashed (Ed25519ph, a
 * public 64-byte digest), with the seed secret; the kept seed is traced, and so is the secret key
 * of the X25519 key pair to_x25519() converts it to, whose public key is checked as X25519's.
 */
template <class Checker>
int sodium_ed25519() {
    std::array<std::uint8_t, 32> seed{};
    std::array<std::uint8_t, 64> const message{};
    seed.fill(0x42);
    Checker::mark_secret(seed);
    auto const pair = crypto::curves::ed25519::basic_keypair<sodium>::from_secret(seed);
    auto const signature = pair->sign(crypto::signing_schemes::eddsa, message);
    auto const prehashed_signature = pair->sign(crypto::signing_schemes::eddsa_prehashed,
                                                crypto::signing_schemes::prehashed{message});
    auto const kept = pair->secret();
    auto const converted = pair->to_x25519();
    auto const converted_secret =
        converted ? converted->secret()
                  : boost::system::result<secure::secret<32>>(converted.error());
    auto const converted_public =
        converted ? converted->public_key()
                  : boost::system::result<crypto::curves::x25519::public_key>(converted.error());
    bool const converted_public_traced =
        converted_public.has_value() &&
        (!Checker::exact_subtraction || carries_mark<Checker>(converted_public->bytes()));
    return check(signature.has_value() && carries_mark<Checker>(signature->bytes()),
                 "Ed25519 on libsodium") +
           check(converted_secret.has_value() && carries_mark<Checker>(converted_secret->bytes()),
                 "Ed25519's to_x25519 on libsodium") +
           check(converted_public_traced, "Ed25519's to_x25519 public key on libsodium") +
           check(prehashed_signature.has_value() &&
                     carries_mark<Checker>(prehashed_signature->bytes()),
                 "Ed25519ph on libsodium") +
           check(kept.has_value() && carries_mark<Checker>(kept->bytes()),
                 "Ed25519's secret on libsodium");
}

/**
 * The browser's public key of an imported Ed25519 key pair (crypto/browser-backend's design D6),
 * computed in WebAssembly memory from the secret seed by the family's native default backend, the
 * helper built natively here so that the checkers reach the code the browser runs: with the seed
 * secret, the helper must not branch on it or index with it, and the public key it returns is
 * traced where the checker's shadow follows the arithmetic, as to_x25519's public key is.
 */
template <class Checker>
int browser_ed25519_public_helper() {
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x42);
    Checker::mark_secret(seed);
    auto const public_bytes =
        crypto::detail::browser::ed25519_public_from_seed(std::span<std::uint8_t const, 32>(seed));
    bool const traced = public_bytes.has_value() &&
                        (!Checker::exact_subtraction || carries_mark<Checker>(*public_bytes));
    return check(traced, "the browser's Ed25519 public key of a seed");
}

/**
 * The browser's public key of an imported X25519 key pair (crypto/browser-backend's design D6),
 * computed in WebAssembly memory from the secret key by the family's native default backend, the
 * helper built natively here so that the checkers reach the code the browser runs: with the secret
 * key secret, the helper must not branch on it or index with it, and the public key it returns is
 * traced where the checker's shadow follows the arithmetic.
 */
template <class Checker>
int browser_x25519_public_helper() {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x42);
    Checker::mark_secret(secret_key);
    auto const public_bytes = crypto::detail::browser::x25519_public_from_secret(
        std::span<std::uint8_t const, 32>(secret_key));
    bool const traced = public_bytes.has_value() &&
                        (!Checker::exact_subtraction || carries_mark<Checker>(*public_bytes));
    return check(traced, "the browser's X25519 public key of a secret key");
}

/**
 * The browser's public point of an imported P-256 key pair (crypto/browser-backend's design D6),
 * computed in WebAssembly memory from the secret scalar by the family's native default backend,
 * BearSSL, the helper built natively here so that the checkers reach the code the browser runs:
 * with the scalar secret, the helper must not branch on it or index with it, and the point it
 * returns is traced where the checker's shadow follows the arithmetic.
 */
template <class Checker>
int browser_p256_public_helper() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x42);
    Checker::mark_secret(scalar);
    auto const point_bytes =
        crypto::detail::browser::p256_public_from_scalar(std::span<std::uint8_t const, 32>(scalar));
    bool const traced = point_bytes.has_value() &&
                        (!Checker::exact_subtraction || carries_mark<Checker>(*point_bytes));
    return check(traced, "the browser's P-256 public point of a scalar");
}

/**
 * A curve's private formats, its value codecs (design R35): `pair`, made of a marked secret,
 * encoded in `formats::pkcs8`, `formats::raw` and `formats::pem(formats::pkcs8)`, each encoding
 * traced; then each read back, the PKCS#8 and the raw secret with their secret bytes still secret,
 * the decoded key pair's own PKCS#8 traced. The PEM's text, from `pem_secret_at` (where the
 * secret's characters begin), is traced where the checker's shadow follows a subtraction's carry
 * (codecs' base64 reduces a secret through one), and its decode is checked to give the key pair
 * back. Each check is named "<curve>'s <format> <encode|decode><where>".
 *
 * @param pair The key pair.
 * @param pem_secret_at The first character of the PEM's text a secret reaches.
 * @param curve The curve's name, as the checks print it.
 * @param where The backend, as the checks print it after the step: " on BearSSL", or nothing.
 * @return The number of failed checks.
 */
template <class Checker, class Keypair>
int private_formats(Keypair const& pair, std::size_t pem_secret_at, std::string_view curve,
                    std::string_view where) {
    namespace formats = crypto::formats;
    auto const named = [&](std::string_view step) {
        return std::string(curve) + "'s " + std::string(step) + std::string(where);
    };
    auto const pkcs8 = codecs::encode(formats::pkcs8, pair);
    auto const raw = codecs::encode(formats::raw, pair);
    auto const text = codecs::encode(formats::pem(formats::pkcs8), pair);
    int failures =
        check(pkcs8.has_value() && carries_mark<Checker>(pkcs8->view()),
              named("pkcs8 encode").c_str()) +
        check(raw.has_value() && carries_mark<Checker>(raw->view()), named("raw encode").c_str()) +
        check(text.has_value() && (!Checker::exact_subtraction ||
                                   carries_mark<Checker>(std::span<std::uint8_t const>(
                                                             reinterpret_cast<std::uint8_t const*>(
                                                                 text->view().data()),
                                                             text->view().size())
                                                             .subspan(pem_secret_at))),
              named("pem(pkcs8) encode").c_str());
    if (!pkcs8 || !raw || !text) {
        return failures;
    }
    auto const traced_again = [](boost::system::result<Keypair> const& decoded) {
        if (!decoded) {
            return false;
        }
        auto const encoded_again = codecs::encode(formats::pkcs8, *decoded);
        return encoded_again.has_value() && carries_mark<Checker>(encoded_again->view());
    };
    failures += check(traced_again(codecs::decode<Keypair>(formats::pkcs8, pkcs8->view())),
                      named("pkcs8 decode").c_str());
    failures += check(traced_again(codecs::decode<Keypair>(formats::raw, raw->view())),
                      named("raw decode").c_str());
    auto const from_text = codecs::decode<Keypair>(formats::pem(formats::pkcs8), text->view());
    failures +=
        check(from_text.has_value() && (!Checker::exact_subtraction || traced_again(from_text)),
              named("pem(pkcs8) decode").c_str());
    return failures;
}

/**
 * Ed25519's private formats on libsodium, its value codecs (design R35): the key pair of a secret
 * seed encoded in `formats::pkcs8`, `formats::raw` and `formats::pem(formats::pkcs8)`, each
 * encoding traced; then each read back, the PKCS#8 and the raw seed with their secret bytes still
 * secret, the decoded key pair's own PKCS#8 traced. The PEM's text is traced where the checker's
 * shadow follows a subtraction's carry (codecs' base64 reduces a secret through one), and its
 * decode is checked to give the key pair back.
 */
template <class Checker>
int sodium_ed25519_formats() {
    using keypair = crypto::curves::ed25519::basic_keypair<sodium>;
    std::array<std::uint8_t, 32> seed{};
    seed.fill(0x5a);
    Checker::mark_secret(seed);
    auto const pair = keypair::from_secret(seed);
    if (!pair) {
        return check(false, "Ed25519's key pair for its formats on libsodium");
    }
    return private_formats<Checker>(*pair, 0, "Ed25519", " on libsodium");
}

/**
 * X25519 on libsodium: the public key and the agreement with the secret key secret, the peer's
 * public key public. Whether the shared secret is all zero is marked public where webcpp
 * branches on it, in the engine and in `agree`. The public key is checked traced where the
 * shadow follows a subtraction's carry: ref10's table lookup selects public points with masks
 * of the form ((x ^ y) - 1) >> 31.
 */
template <class Checker>
int sodium_x25519() {
    namespace x25519 = crypto::curves::x25519;
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x24);
    auto const peer = x25519::basic_keypair<sodium>::from_secret(peer_secret)->public_key();
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x42);
    Checker::mark_secret(secret_key);
    auto const own_pair = x25519::basic_keypair<sodium>::from_secret(secret_key);
    auto const own = own_pair->public_key();
    auto const shared = own_pair->agree(*peer);
    bool const own_traced =
        own.has_value() && (!Checker::exact_subtraction || carries_mark<Checker>(own->bytes()));
    return check(own_traced, "X25519's public key on libsodium") +
           check(shared.has_value() && carries_mark<Checker>(shared->bytes()),
                 "X25519's agreement on libsodium");
}

/**
 * X25519's private formats on libsodium, its value codecs (design R35): the key pair of a secret
 * secret key encoded in `formats::pkcs8`, `formats::raw` and `formats::pem(formats::pkcs8)`, each
 * encoding traced; then each read back, the PKCS#8 and the raw secret key with their secret bytes
 * still secret, the decoded key pair's own PKCS#8 traced. The PEM's text is traced where the
 * checker's shadow follows a subtraction's carry (codecs' base64 reduces a secret through one),
 * and its decode is checked to give the key pair back.
 */
template <class Checker>
int sodium_x25519_formats() {
    using keypair = crypto::curves::x25519::basic_keypair<sodium>;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x6b);
    Checker::mark_secret(secret_key);
    auto const pair = keypair::from_secret(secret_key);
    if (!pair) {
        return check(false, "X25519's key pair for its formats on libsodium");
    }
    return private_formats<Checker>(*pair, 0, "X25519", " on libsodium");
}

/**
 * X25519's key pair's wipe on libsodium: a move, a move assignment and the destructor overwrite
 * the secret key they leave behind with constants, as `secret_wipe` checks of `secret<N>`; the
 * public key, computed from the secret key, is marked public, as it is published.
 */
template <class Checker>
int sodium_x25519_keypair_wipe() {
    using keypair = crypto::curves::x25519::basic_keypair<sodium>;
    using access = crypto::detail::x25519_access;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x42);
    Checker::mark_secret(secret_key);
    auto made = keypair::from_secret(secret_key);
    if (!made) {
        return check(false, "X25519's key pair's wipe on libsodium");
    }
    Checker::mark_public(access::public_bytes(*made));
    alignas(keypair) std::array<std::byte, sizeof(keypair)> storage{};
    auto* const first = new (storage.data()) keypair(std::move(*made));
    // Where the secret key lies in the key pair, read alive, for the destructor's check.
    auto const offset = static_cast<std::size_t>(
        reinterpret_cast<std::byte const*>(access::secret_bytes(*first).data()) - storage.data());
    keypair moved(std::move(*first));
    bool const moved_from_wiped = clear_of_mark<Checker>(access::secret_bytes(*first));
    auto other = keypair::from_secret(std::array<std::uint8_t, 32>{});
    if (!other) {
        return check(false, "X25519's key pair's wipe on libsodium");
    }
    keypair assigned(std::move(*other));
    assigned = std::move(moved);
    bool const assigned_from_wiped =
        clear_of_mark<Checker>(access::secret_bytes(moved));  // NOLINT(bugprone-use-after-move)
    bool const kept = carries_mark<Checker>(access::secret_bytes(assigned));
    *first = std::move(assigned);
    first->~keypair();
    // MemorySanitizer poisons a destroyed object by itself: only a checker that reads it back
    // checks the destructor's wipe.
    bool const destroyed_wiped =
        !Checker::reads_destroyed ||
        clear_of_mark<Checker>(
            {reinterpret_cast<std::uint8_t const*>(storage.data()) + offset, 32});
    return check(moved_from_wiped && assigned_from_wiped && kept && destroyed_wiped,
                 "X25519's key pair's wipe on libsodium");
}

/**
 * A box on libsodium: from_keys with the X25519 key pair of a secret secret key, its public key
 * marked public, then seal and open as an AEAD's. The agreement's verdict is libsodium's own
 * branch (sodium_verdicts.supp).
 */
template <class Checker, class Box>
int sodium_box(char const* what) {
    namespace x25519 = crypto::curves::x25519;
    std::array<std::uint8_t, 32> peer_secret{};
    peer_secret.fill(0x24);
    auto const peer = x25519::basic_keypair<sodium>::from_secret(peer_secret)->public_key();
    std::array<std::uint8_t, 32> secret_key{};
    std::array<std::uint8_t, Box::nonce_size> const nonce{};
    std::array<std::uint8_t, 64> data{};
    secret_key.fill(0x42);
    data.fill(0x17);
    Checker::mark_secret(secret_key);
    Checker::mark_secret(data);
    auto const own = x25519::basic_keypair<sodium>::from_secret(secret_key);
    // The own public key is public, though computed from the secret key: the box reads its
    // secret key alone.
    Checker::mark_public(crypto::detail::x25519_access::public_bytes(*own));
    auto made = Box::from_keys(*own, *peer);
    auto tag = made->seal(nonce, data);
    int const failures =
        check(tag.has_value() && carries_mark<Checker>(data) && carries_mark<Checker>(*tag), what);
    Checker::mark_secret(*tag);
    auto const opened = made->open(nonce, data, *tag);
    bool const opened_verdict = opened.has_value();
    Checker::verdict(opened_verdict);
    return failures + check(opened_verdict, what);
}

/**
 * The sealed box on libsodium: seal with the message secret to the recipient's public key, then
 * open with the recipient's key pair, its secret key secret and its public key public, and the
 * sealed box secret. The verdict is libsodium's own branches (the agreement's and the tag's,
 * sodium_verdicts.supp), then the engine's, which marks it public.
 */
template <class Checker>
int sodium_sealed_box() {
    using crypto::public_key_encryption::sealed_box;
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(0x42);
    Checker::mark_secret(secret_key);
    auto const recipient = crypto::curves::x25519::basic_keypair<sodium>::from_secret(secret_key);
    // The public key, computed from the secret key, is public: it is published.
    Checker::mark_public(crypto::detail::x25519_access::public_bytes(*recipient));
    auto const public_key = recipient->public_key();
    std::array<std::uint8_t, 64> message{};
    message.fill(0x17);
    Checker::mark_secret(message);
    std::array<std::uint8_t, 64 + sealed_box::overhead> sealed{};
    bool const sealed_ok =
        public_key.has_value() && sealed_box::seal(*public_key, message, sealed).has_value();
    int const failures = check(sealed_ok && carries_mark<Checker>(sealed), "sealed box's seal");
    // The drawn public key, the first 32 bytes, is public: it travels in clear, and libsodium
    // checks its order. The tag and the ciphertext are secret.
    Checker::mark_secret(std::span<std::uint8_t>{sealed}.subspan(32));
    std::array<std::uint8_t, 64> opened{};
    auto const result = sealed_box::open(*recipient, sealed, opened);
    bool const opened_verdict = result.has_value();
    Checker::verdict(opened_verdict);
    return failures + check(opened_verdict && carries_mark<Checker>(opened), "sealed box's open");
}

/**
 * kx on libsodium: both key pairs from secret seeds, their public keys marked public where the
 * key pairs keep them, both sides' session keys; then a client key pair made by from_keypair
 * from an X25519 key pair of a secret secret key, and its session keys.
 */
template <class Checker>
int sodium_kx() {
    using keypair = crypto::key_exchange::kx_keypair<sodium>;
    std::array<std::uint8_t, 32> client_seed{};
    std::array<std::uint8_t, 32> server_seed{};
    client_seed.fill(0x42);
    server_seed.fill(0x24);
    Checker::mark_secret(client_seed);
    Checker::mark_secret(server_seed);
    auto const client = keypair::derive_from_seed(client_seed);
    auto const server = keypair::derive_from_seed(server_seed);
    // The public keys are public: sent to the peer.
    Checker::mark_public(crypto::detail::x25519_access::public_bytes(client->keypair()));
    Checker::mark_public(crypto::detail::x25519_access::public_bytes(server->keypair()));
    auto const client_key = *client->public_key();
    auto const server_key = *server->public_key();
    auto const client_keys = client->client_session_keys(server_key);
    auto const server_keys = server->server_session_keys(client_key);
    std::array<std::uint8_t, 32> adopted_secret{};
    adopted_secret.fill(0x17);
    Checker::mark_secret(adopted_secret);
    auto adopted_pair = keypair::keypair_type::from_secret(adopted_secret);
    Checker::mark_public(crypto::detail::x25519_access::public_bytes(*adopted_pair));
    auto const adopted = keypair::from_keypair(std::move(*adopted_pair));
    auto const adopted_keys = adopted->client_session_keys(server_key);
    return check(client_keys.has_value() && server_keys.has_value() &&
                     carries_mark<Checker>(client_keys->receive.bytes()) &&
                     carries_mark<Checker>(server_keys->transmit.bytes()),
                 "kx on libsodium") +
           check(adopted_keys.has_value() && carries_mark<Checker>(adopted_keys->receive.bytes()),
                 "kx's from_keypair on libsodium");
}

/** libsecp256k1's key pair, the type every secp256k1 path below makes. */
using secp256k1_pair = crypto::curves::secp256k1::basic_keypair<crypto::backends::secp256k1>;

/** A key pair made from 32 bytes of `value`, its secret key secret, its public key public. */
template <class Checker>
boost::system::result<secp256k1_pair> secp256k1_secret_pair(std::uint8_t value) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(value);
    Checker::mark_secret(secret_key);
    return secp256k1_pair::from_secret(secret_key);
}

/** A key pair made from 32 public bytes of `value`: a peer's. */
inline boost::system::result<secp256k1_pair> secp256k1_public_pair(std::uint8_t value) {
    std::array<std::uint8_t, 32> secret_key{};
    secret_key.fill(value);
    return secp256k1_pair::from_secret(secret_key);
}

/**
 * A key pair's public key as its peer reads it: its compressed bytes, marked public since they
 * are sent, made into the peer's `public_key`.
 */
template <class Checker>
boost::system::result<crypto::curves::secp256k1::public_key> secp256k1_sent_key(
    secp256k1_pair const& pair) {
    auto const public_key = pair.public_key();
    std::array<std::uint8_t, 33> sent_key{};
    if (public_key) {
        sent_key = public_key->compressed();
    }
    Checker::mark_public(sent_key);
    return crypto::curves::secp256k1::public_key::from_bytes<crypto::backends::secp256k1>(sent_key);
}

/** The bytes of a caller's workspace, for a checker's primitives. */
template <std::size_t N>
std::span<std::uint8_t const> workspace_bytes(std::array<std::byte, N> const& space) {
    return {reinterpret_cast<std::uint8_t const*>(space.data()), space.size()};
}

/**
 * ECDH on libsecp256k1, its three forms, `agree`, `agree_hashed` and `agree_point`: the key
 * pair's secret secret, the peer's key public. Each shared secret is traced, and so is the
 * secret key `secret()` gives back.
 */
template <class Checker>
int secp256k1_ecdh() {
    auto const pair = secp256k1_secret_pair<Checker>(0x42);
    auto const peer = secp256k1_public_pair(0x24);
    if (!pair || !peer) {
        return check(false, "secp256k1's key pairs for ECDH");
    }
    auto const peer_key = secp256k1_sent_key<Checker>(*peer);
    if (!peer_key) {
        return check(false, "secp256k1's peer key for ECDH");
    }
    auto const x_only = pair->agree(*peer_key);
    auto const hashed = pair->agree_hashed(*peer_key);
    auto const point = pair->agree_point(*peer_key);
    auto const kept = pair->secret();
    return check(x_only.has_value() && carries_mark<Checker>(x_only->bytes()),
                 "secp256k1's agree") +
           check(hashed.has_value() && carries_mark<Checker>(hashed->bytes()),
                 "secp256k1's agree_hashed") +
           check(point.has_value() && carries_mark<Checker>(point->bytes()),
                 "secp256k1's agree_point") +
           check(kept.has_value() && carries_mark<Checker>(kept->bytes()), "secp256k1's secret");
}

/**
 * The key pair's signatures, BIP340 with its auxiliary randomness given and drawn, the
 * recoverable ECDSA and the hedged one of a digest, Ethereum's recoverable ECDSA of a message
 * (hashed with Keccak-256, XKCP's, which the programs link), its x-only key and the parity of its
 * y (`xonly_public_key()`, `xonly_parity()`, marked public as libsecp256k1's `ctime_tests.c`
 * marks a key pair's public key), then its x-only tweak: the key pair's secret, the given
 * auxiliary randomness and the extra entropy secret, the message, the digest and the tweak public
 * (libsecp256k1's `ctime_tests.c` holds the tweak public too). The
 * drawn auxiliary randomness comes from the system's generator, unmarked: its signature is traced
 * through the key pair's secret alone. Each signature is traced.
 */
template <class Checker>
int secp256k1_signing() {
    auto pair = secp256k1_secret_pair<Checker>(0x42);
    if (!pair) {
        return check(false, "secp256k1's key pair for signing");
    }
    std::array<std::uint8_t, 32> message_hash{};
    std::array<std::uint8_t, 32> extra_entropy{};
    message_hash.fill(0x17);
    extra_entropy.fill(0x5a);
    Checker::mark_secret(extra_entropy);
    crypto::signing_schemes::prehashed const digest{message_hash};
    auto const schnorr = pair->sign(crypto::signing_schemes::schnorr, message_hash, extra_entropy);
    auto const drawn = pair->sign(crypto::signing_schemes::schnorr, message_hash);
    auto const recoverable = pair->sign(crypto::signing_schemes::ecdsa_sha256_recoverable, digest);
    auto const ethereum =
        pair->sign(crypto::signing_schemes::ecdsa_keccak256_recoverable, message_hash);
    auto const hedged = pair->sign(crypto::signing_schemes::ecdsa_sha256, digest, extra_entropy);
    std::array<std::uint8_t, 32> tweak_bytes{};
    tweak_bytes.fill(0x24);
    auto const xonly_key = pair->xonly_public_key();
    auto const xonly_parity = pair->xonly_parity();
    auto const tweaked = pair->tweak_xonly(tweak_bytes);
    return check(schnorr.has_value() && carries_mark<Checker>(schnorr->bytes()),
                 "secp256k1's sign with schnorr") +
           check(drawn.has_value() && carries_mark<Checker>(drawn->bytes()),
                 "secp256k1's sign with schnorr, its auxiliary randomness drawn") +
           check(recoverable.has_value() && carries_mark<Checker>(recoverable->bytes()),
                 "secp256k1's sign with ecdsa_sha256_recoverable") +
           check(ethereum.has_value() && carries_mark<Checker>(ethereum->bytes()),
                 "secp256k1's sign with ecdsa_keccak256_recoverable") +
           check(hedged.has_value() && carries_mark<Checker>(hedged->bytes()),
                 "secp256k1's hedged sign with ecdsa_sha256") +
           check(xonly_key.has_value() && xonly_parity.has_value(),
                 "secp256k1's xonly_public_key and xonly_parity") +
           check(tweaked.has_value(), "secp256k1's tweak_xonly");
}

/** The secret key's tweaks and negation: the secret key and the tweak secret, each result traced.
 */
template <class Checker>
int secp256k1_secret_tweaks() {
    namespace secp256k1 = crypto::curves::secp256k1;
    using backend = crypto::backends::secp256k1;
    std::array<std::uint8_t, 32> secret_key{};
    std::array<std::uint8_t, 32> tweak_bytes{};
    secret_key.fill(0x42);
    tweak_bytes.fill(0x17);
    Checker::mark_secret(secret_key);
    Checker::mark_secret(tweak_bytes);
    auto const added = secp256k1::secret_key_tweak_add<backend>(secret_key, tweak_bytes);
    auto const multiplied = secp256k1::secret_key_tweak_mul<backend>(secret_key, tweak_bytes);
    auto const negated = secp256k1::secret_key_negate<backend>(secret_key);
    return check(added.has_value() && carries_mark<Checker>(added->bytes()),
                 "secp256k1's secret_key_tweak_add") +
           check(multiplied.has_value() && carries_mark<Checker>(multiplied->bytes()),
                 "secp256k1's secret_key_tweak_mul") +
           check(negated.has_value() && carries_mark<Checker>(negated->bytes()),
                 "secp256k1's secret_key_negate");
}

/**
 * Where the secret's characters begin in a secp256k1 PKCS#8's PEM: the BEGIN line's 28, then the
 * base64 of the 33 bytes before the secret, 44 characters.
 */
inline constexpr std::size_t secp256k1_pem_secret_at = 28 + 44;

/**
 * secp256k1's private formats on libsecp256k1, its value codecs (design R35): the key pair of a
 * secret key encoded in `formats::pkcs8`, `formats::raw` and `formats::pem(formats::pkcs8)`, each
 * encoding traced; then each read back, the PKCS#8 and the raw secret with their secret bytes
 * still secret: the layout's verdict and the comparison of the public point are declassified
 * where the library branches on them, and the decoded key pair's own PKCS#8 is traced. The PEM's
 * text is traced where the checker's shadow follows a subtraction's carry (codecs' base64 reduces
 * a secret through one), and its decode is checked to give the key pair back.
 */
template <class Checker>
int secp256k1_formats() {
    auto const pair = secp256k1_secret_pair<Checker>(0x42);
    if (!pair) {
        return check(false, "secp256k1's key pair for its formats");
    }
    return private_formats<Checker>(*pair, secp256k1_pem_secret_at, "secp256k1", "");
}

/**
 * ElligatorSwift on libsecp256k1: the encoding of a key pair with its secret secret, sent and so
 * public, then the exchange with a peer's encoding, its secret traced. The randomness is public:
 * libsecp256k1 hashes it after it marks the hash of the secret public, since it only chooses
 * among the encodings of the public key (its `secp256k1_ellswift_create`).
 */
template <class Checker>
int secp256k1_ellswift() {
    namespace secp256k1 = crypto::curves::secp256k1;
    auto const pair = secp256k1_secret_pair<Checker>(0x42);
    auto const peer = secp256k1_public_pair(0x24);
    if (!pair || !peer) {
        return check(false, "secp256k1's key pairs for ElligatorSwift");
    }
    std::array<std::uint8_t, 32> randomness{};
    randomness.fill(0x5a);
    auto own_encoding = secp256k1::ellswift_create(*pair, randomness);
    std::array<std::uint8_t, 32> const peer_randomness{};
    auto const peer_encoding = secp256k1::ellswift_create(*peer, peer_randomness);
    if (!own_encoding || !peer_encoding) {
        return check(false, "secp256k1's ellswift_create");
    }
    Checker::mark_public(*own_encoding);
    auto const shared = secp256k1::ellswift_xdh(*pair, *own_encoding, *peer_encoding,
                                                secp256k1::ellswift_party::initiator);
    return check(shared.has_value() && carries_mark<Checker>(shared->bytes()),
                 "secp256k1's ellswift_xdh");
}

/**
 * MuSig2 on libsecp256k1, two signers: one key pair's secret secret, its secret nonce and its
 * partial signature traced; the public keys and the public nonces public, as they are sent.
 */
template <class Checker>
int secp256k1_musig() {
    namespace secp256k1 = crypto::curves::secp256k1;
    namespace musig = secp256k1::musig;
    using backend = crypto::backends::secp256k1;
    auto const pair = secp256k1_secret_pair<Checker>(0x42);
    auto const other = secp256k1_public_pair(0x24);
    if (!pair || !other) {
        return check(false, "secp256k1's key pairs for MuSig2");
    }
    auto const own_key = secp256k1_sent_key<Checker>(*pair);
    auto const other_key = secp256k1_sent_key<Checker>(*other);
    if (!own_key || !other_key) {
        return check(false, "secp256k1's public keys for MuSig2");
    }
    std::array<secp256k1::public_key, 2> keys{*own_key, *other_key};
    std::ranges::sort(keys);
    alignas(std::max_align_t) std::array<std::byte, musig::workspace_size(2)> space{};
    auto const signers_key = musig::key_aggregate<backend>(keys, space);
    std::array<std::uint8_t, 32> message{};
    message.fill(0x17);
    if (!signers_key) {
        return check(false, "secp256k1's key_aggregate");
    }
    auto own_nonce = musig::generate_nonce(*pair, *signers_key, message);
    auto other_nonce = musig::generate_nonce(*other, *signers_key, message);
    if (!own_nonce || !other_nonce) {
        return check(false, "secp256k1's generate_nonce");
    }
    // The secret nonce is made from the secret: traced before it signs.
    int const failures = check(carries_mark<Checker>(bytes_of(own_nonce->secret_part)),
                               "secp256k1's generate_nonce");
    Checker::mark_public(bytes_of(own_nonce->public_part));
    std::array<musig::public_nonce, 2> const nonces{
        own_nonce->public_part,
        other_nonce->public_part,
    };
    auto const nonce_sum = musig::nonce_aggregate<backend>(nonces, space);
    if (!nonce_sum) {
        return failures + check(false, "secp256k1's nonce_aggregate");
    }
    auto const signing_session = musig::nonce_process<backend>(*nonce_sum, message, *signers_key);
    if (!signing_session) {
        return failures + check(false, "secp256k1's nonce_process");
    }
    auto const own_part = musig::partial_sign(*pair, std::move(own_nonce->secret_part),
                                              *signers_key, *signing_session);
    if (!own_part) {
        return failures + check(false, "secp256k1's partial_sign");
    }
    auto const part_bytes = musig::serialize_partial_signature<backend>(*own_part);
    return failures + check(carries_mark<Checker>(part_bytes), "secp256k1's partial_sign");
}

/**
 * Silent payments on libsecp256k1: a sender's output from an input whose secret is secret, the
 * workspace that held the input's secret wiped after; a label, its tweak traced, and a
 * recipient's scan with the scan key's secret secret, the scan's workspace wiped after. The
 * public keys, the output and the outpoint are public.
 */
template <class Checker>
int secp256k1_silent_payments() {
    namespace secp256k1 = crypto::curves::secp256k1;
    namespace silent_payments = secp256k1::silent_payments;
    using backend = crypto::backends::secp256k1;
    auto const scan_pair = secp256k1_secret_pair<Checker>(0x51);
    auto const spend_pair = secp256k1_public_pair(0x52);
    auto const input_pair = secp256k1_secret_pair<Checker>(0x53);
    if (!scan_pair || !spend_pair || !input_pair) {
        return check(false, "secp256k1's key pairs for silent payments");
    }
    auto const scan_key = secp256k1_sent_key<Checker>(*scan_pair);
    auto const spend_key = secp256k1_sent_key<Checker>(*spend_pair);
    auto const input_key = secp256k1_sent_key<Checker>(*input_pair);
    if (!scan_key || !spend_key || !input_key) {
        return check(false, "secp256k1's public keys for silent payments");
    }
    silent_payments::recipient const recipient{.scan_key = *scan_key, .spend_key = *spend_key};
    std::array<silent_payments::recipient, 1> const recipients{recipient};
    std::array<std::uint8_t, silent_payments::outpoint_size> outpoint{};
    outpoint.fill(0x01);
    std::array<secp256k1_pair const*, 1> const plain_inputs{&*input_pair};
    std::array<std::array<std::uint8_t, 32>, 1> outputs{};
    alignas(std::max_align_t) std::array<std::byte, silent_payments::send_workspace_size(1, 0, 1)>
        send_space{};
    auto const sent = silent_payments::create_outputs<backend>(recipients, outpoint, {},
                                                               plain_inputs, outputs, send_space);
    int failures = check(sent.has_value() && clear_of_mark<Checker>(workspace_bytes(send_space)),
                         "secp256k1's create_outputs");
    // The output is in the transaction: public.
    Checker::mark_public(outputs[0]);
    auto const made_label = silent_payments::create_label(*scan_pair, 0);
    failures += check(made_label.has_value() && carries_mark<Checker>(made_label->tweak),
                      "secp256k1's create_label");
    std::array<secp256k1::public_key, 1> const input_keys{*input_key};
    alignas(std::max_align_t) std::array<std::byte, silent_payments::summary_workspace_size(0, 1)>
        summary_space{};
    auto const summary = silent_payments::make_previous_outputs_summary<backend>(
        outpoint, {}, input_keys, summary_space);
    if (!summary) {
        return failures + check(false, "secp256k1's make_previous_outputs_summary");
    }
    std::array<silent_payments::found_output, 1> found{};
    alignas(std::max_align_t) std::array<std::byte, silent_payments::scan_workspace_size(1)>
        scan_space{};
    auto const found_count =
        silent_payments::scan_outputs(*scan_pair, *spend_key, *summary, outputs, found, scan_space);
    // The found output's tweak is not checked traced: libsecp256k1 marks the hash it is made of
    // public itself, since the scan branches on the output it gives (its silent payments'
    // main_impl.h, "the caller wants to branch when a payment is found").
    return failures +
           check(found_count.has_value() && *found_count == 1, "secp256k1's scan_outputs") +
           check(clear_of_mark<Checker>(workspace_bytes(scan_space)),
                 "secp256k1's scan_outputs, its workspace");
}

/** BearSSL's P-256 key pair, the type every P-256 path below makes. */
using p256_pair = crypto::curves::p256::basic_keypair<crypto::backends::bearssl>;

/** A P-256 key pair made from 32 bytes of `value`, its scalar secret. */
template <class Checker>
boost::system::result<p256_pair> p256_secret_pair(std::uint8_t value) {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(value);
    Checker::mark_secret(scalar);
    return p256_pair::from_secret(scalar);
}

/** A P-256 key pair made from 32 public bytes of `value`: a peer's. */
inline boost::system::result<p256_pair> p256_public_pair(std::uint8_t value) {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(value);
    return p256_pair::from_secret(scalar);
}

/**
 * P-256's key pair on BearSSL, made with its scalar secret: the range check before BearSSL
 * declassifies its verdict alone, so whether the key pair exists is public and is all the test
 * branches on; the kept scalar is traced, and the public point, d * G, where the shadow follows
 * a subtraction's carry (BearSSL's window lookup selects public points with masks of the form
 * (q | -q) >> 31, which MemorySanitizer counts initialised).
 */
template <class Checker>
int bearssl_p256_make() {
    auto const pair = p256_secret_pair<Checker>(0x42);
    // Not const: the mark changes the object in the checker's shadow, so it is read again.
    bool made = pair.has_value();  // NOLINT(misc-const-correctness)
    Checker::verdict(made);
    if (!made) {
        return check(false, "P-256's from_secret on BearSSL");
    }
    auto const point = pair->public_key();
    auto const kept = pair->secret();
    bool const point_traced = point.has_value() && (!Checker::exact_subtraction ||
                                                    carries_mark<Checker>(point->uncompressed()));
    return check(point_traced && kept.has_value() && carries_mark<Checker>(kept->bytes()),
                 "P-256's from_secret on BearSSL");
}

/**
 * P-256's ECDSA on BearSSL: a public digest signed with a secret scalar, through the marker,
 * `sign(ecdsa_sha256, prehashed{digest})`, the signature traced (its s is the scalar's multiple)
 * and made low S by `sign` without a branch (`detail::p_curve_high_s_mask`); then made low S and
 * checked low S again as a protocol that requires it does with a signature it has just made.
 * BearSSL's own branches on its verdicts, the scalar's decoding and the nonce's retry, are its
 * function's (bearssl_verdicts.supp); `low_s` and `is_low_s` branch only on verdicts the
 * library declassifies, a signature being public once it is made (`detail::p_curve_low_s`).
 */
template <class Checker>
int bearssl_p256_sign() {
    namespace p256 = crypto::curves::p256;
    auto const pair = p256_secret_pair<Checker>(0x42);
    if (!pair) {
        return check(false, "P-256's key pair for signing on BearSSL");
    }
    std::array<std::uint8_t, p256::digest_size> digest{};
    digest.fill(0x17);
    auto const signature = pair->sign(crypto::signing_schemes::ecdsa_sha256,
                                      crypto::signing_schemes::prehashed{digest});
    if (!signature) {
        return check(false, "P-256's sign on BearSSL");
    }
    int const failures =
        check(carries_mark<Checker>(signature->bytes()), "P-256's sign on BearSSL, traced");
    auto const low = signature->low_s();
    // Not const: the mark changes the object in the checker's shadow, so it is read again.
    // NOLINTNEXTLINE(misc-const-correctness): see above
    bool low_verdict = low.has_value() && low->is_low_s();
    Checker::verdict(low_verdict);
    return failures + check(low_verdict, "P-256's low_s and is_low_s");
}

/**
 * P-256's ECDH on BearSSL: the key pair's scalar secret, the peer's public key public. BearSSL's
 * verdict, which folds in its check of the scalar, is declassified in the engine. The shared x is
 * traced where the shadow follows a subtraction's carry: BearSSL selects the window's public
 * multiples of the peer's point with masks of the form (q | -q) >> 31.
 */
template <class Checker>
int bearssl_p256_ecdh() {
    auto const pair = p256_secret_pair<Checker>(0x42);
    auto const peer = p256_public_pair(0x24);
    if (!pair || !peer) {
        return check(false, "P-256's key pairs for ECDH on BearSSL");
    }
    auto const peer_key = peer->public_key();
    if (!peer_key) {
        return check(false, "P-256's peer key on BearSSL");
    }
    auto const shared = pair->agree(*peer_key);
    return check(shared.has_value() &&
                     (!Checker::exact_subtraction || carries_mark<Checker>(shared->bytes())),
                 "P-256's agree on BearSSL");
}

/**
 * Where the scalar's characters begin in a P-256 key pair's PEM: past the label's line, 28
 * characters, and the base64 of the PKCS#8's 36 public bytes before the scalar, 48; a checker
 * that reads the first 64 bytes of a span reads the scalar's from there.
 */
inline constexpr std::size_t p256_pem_scalar_at = 28 + 48;

/**
 * P-256's private formats on BearSSL, its value codecs (design R35): the key pair of a secret
 * scalar encoded in `formats::pkcs8`, `formats::raw` and `formats::pem(formats::pkcs8)`, each
 * encoding traced; then each read back, the PKCS#8 and the raw scalar with their secret bytes still
 * secret: the range check's verdict, the layout's and the comparison of the public point are
 * declassified where the library branches on them, and the decoded key pair's own PKCS#8 is
 * traced. The PEM's text is traced where the checker's shadow follows a subtraction's carry
 * (codecs' base64 reduces a secret through one), and its decode is checked to give the key pair
 * back.
 */
template <class Checker>
int bearssl_p256_formats() {
    auto const pair = p256_secret_pair<Checker>(0x42);
    if (!pair) {
        return check(false, "P-256's key pair for its formats on BearSSL");
    }
    return private_formats<Checker>(*pair, p256_pem_scalar_at, "P-256", " on BearSSL");
}

/** Every P-256 path above, on the checker: the number of failed checks. */
template <class Checker>
int bearssl_p256_paths() {
    return bearssl_p256_make<Checker>() + bearssl_p256_sign<Checker>() +
           bearssl_p256_ecdh<Checker>() + bearssl_p256_formats<Checker>();
}

#ifdef WEBCPP_TEST_CRYPTO_PLANTED_SCALAR_CHECK
/**
 * The planted leak of the P-256 paths: `detail::p_curve_scalar_valid` copied with an early return
 * on the first byte where the scalar and the bound differ, a branch on a secret byte that each
 * checker must report. Compiled only into the planted programs, ctgrind_planted_scalar and
 * msan_planted_scalar, which run it before every path and whose drivers require the report to
 * name it.
 *
 * @param value The secret scalar.
 * @param bound The group order.
 * @return Whether 0 < value < bound.
 */
template <std::size_t N>
bool planted_scalar_valid(std::span<std::uint8_t const, N> value,
                          std::array<std::uint8_t, N> const& bound) {
    unsigned nonzero = 0;
    for (std::uint8_t const byte : value) {
        nonzero |= byte;
    }
    for (std::size_t i = 0; i < N; ++i) {
        if (value[i] != bound[i]) {  // the planted leak: an early exit on a secret byte
            return nonzero != 0 && value[i] < bound[i];
        }
    }
    return false;
}

/** The planted scalar check, run on a secret scalar: the checker must report its branch. */
template <class Checker>
int planted_scalar_check() {
    std::array<std::uint8_t, 32> scalar{};
    scalar.fill(0x42);
    Checker::mark_secret(scalar);
    // Not const: the mark changes the object in the checker's shadow, so it is read again.
    bool valid = planted_scalar_valid(  // NOLINT(misc-const-correctness)
        std::span<std::uint8_t const, 32>(scalar),
        crypto::detail::p_curve_traits<crypto::families::p256>::order);
    Checker::mark_public(bytes_of(valid));
    return check(valid, "the planted scalar check");
}
#endif

/** Every secp256k1 path above, on the checker: the number of failed checks. */
template <class Checker>
int secp256k1_paths() {
    return secp256k1_ecdh<Checker>() + secp256k1_signing<Checker>() +
           secp256k1_secret_tweaks<Checker>() + secp256k1_formats<Checker>() +
           secp256k1_ellswift<Checker>() + secp256k1_musig<Checker>() +
           secp256k1_silent_payments<Checker>();
}

/**
 * hash's Base58Check, hash::formats::base58_with_checksum (hash's design D4: hash's constant-time
 * lane is crypto's), as a WIF key is read and written: the secret encode of a 34-byte secret, the
 * payload of a compressed WIF key (0x80, the key, 0x01); then the secret decode of its text, made
 * secret, into a codecs::secret_bytes. codecs runs base58's constant-time conversion for a secret
 * operation, and declassifies the checksum's verdict where it branches on it. Each output carries
 * the mark where the checker's shadow follows a subtraction's carry (codecs' lookups reduce a
 * secret through one), then, marked public, equals the plain value: the public encode's text, made
 * before the mark, and the payload.
 */
template <class Checker>
int base58_with_checksum_path() {
    namespace codecs = webcpp::codecs;
    constexpr auto const& format = webcpp::hash::formats::base58_with_checksum;
    secure::secret<34> payload;
    std::ranges::fill(payload.writable(), std::uint8_t{0x42});
    payload.writable().front() = 0x80;
    payload.writable().back() = 0x01;
    std::array<std::uint8_t, 34> plain_payload{};
    std::ranges::copy(payload.bytes(), plain_payload.begin());
    auto const plain_text = codecs::encode(format, plain_payload);
    if (!plain_text) {
        return check(false, "Base58Check's public encode");
    }
    auto const traced_and_equal = [](std::span<std::uint8_t const> output,
                                     std::span<std::uint8_t const> expected, char const* what) {
        int const untraced =
            Checker::exact_subtraction ? check(carries_mark<Checker>(output), what) : 0;
        Checker::mark_public(output);
        return untraced + check(std::ranges::equal(output, expected), what);
    };
    auto const characters = [](std::string_view text) {
        return std::span<std::uint8_t const>{reinterpret_cast<std::uint8_t const*>(text.data()),
                                             text.size()};
    };

    Checker::mark_secret(payload.writable());
    auto const encoded = codecs::encode(format, payload);
    if (!encoded) {
        return check(false, "Base58Check's secret encode");
    }
    int const failures = traced_and_equal(
        characters(encoded->view()), characters(plain_text->view()), "Base58Check's secret encode");

    // The text, a copy marked secret on its own, as a WIF key read from a file is.
    std::array<std::uint8_t, webcpp::hash::formats::base58_with_checksum_t::maximum_characters>
        text{};
    std::ranges::copy(plain_text->view(), text.begin());
    std::span<std::uint8_t> const text_bytes = std::span{text}.first(plain_text->view().size());
    Checker::mark_secret(text_bytes);
    auto const decoded = codecs::decode<codecs::secret_bytes<100>>(
        format,
        std::string_view{reinterpret_cast<char const*>(text_bytes.data()), text_bytes.size()});
    if (!decoded) {
        return failures + check(false, "Base58Check's secret decode");
    }
    return failures +
           traced_and_equal(decoded->view(), plain_payload, "Base58Check's secret decode");
}

/**
 * HPKE (RFC 9180) on one suite (design B6), in base and auth_psk mode: the recipient's and the
 * sender's key pairs made from secret bytes, their public keys marked public (they are
 * published); the pre-shared key, the plaintext and the ephemeral seed secret (the sender is set up
 * through the test seam, so that the ephemeral key pair is derived from a secret seed rather than
 * drawn from the system's generator, which the checker does not mark). The ciphertext and the
 * export are traced; the encapsulated key, which travels in clear, is marked public before the
 * recipient reads it; the setups' verdicts and the open's must be public: the library marks the
 * one verdict HPKE adds, P-256's candidate scalar's, and the curves and the AEAD theirs.
 *
 * @tparam Suite The suite: X25519 with ChaCha20-Poly1305 on libsodium, or P-256 with AES-128-GCM
 * on BearSSL.
 */
template <class Checker, class Suite>
int hpke_path(char const* what) {
    namespace hpke = crypto::public_key_encryption::hpke;
    using access = crypto::detail::hpke_access;
    std::array<std::uint8_t, 32> recipient_secret{};
    std::array<std::uint8_t, 32> sender_secret{};
    std::array<std::uint8_t, 32> psk_key{};
    std::array<std::uint8_t, 32> ephemeral_seed{};
    std::array<std::uint8_t, 64> plaintext{};
    recipient_secret.fill(0x42);
    sender_secret.fill(0x24);
    psk_key.fill(0x55);
    ephemeral_seed.fill(0x66);
    plaintext.fill(0x17);
    Checker::mark_secret(recipient_secret);
    Checker::mark_secret(sender_secret);
    Checker::mark_secret(psk_key);
    Checker::mark_secret(ephemeral_seed);
    Checker::mark_secret(plaintext);
    std::array<std::uint8_t, 4> const psk_id{'p', 's', 'k', '1'};
    std::array<std::uint8_t, 4> const info{'i', 'n', 'f', 'o'};
    hpke::pre_shared_key const pre_shared_key{.key = psk_key, .id = psk_id};
    auto const recipient = Suite::recipient_keypair_type::from_secret(recipient_secret);
    auto const sender = Suite::sender_keypair_type::from_secret(sender_secret);
    // Not const: the mark changes the object in the checker's shadow, so it is read again.
    bool made = recipient.has_value() && sender.has_value();  // NOLINT(misc-const-correctness)
    Checker::verdict(made);
    if (!made) {
        return check(false, what);
    }
    // The public keys are published.
    auto recipient_public_key = recipient->public_key();
    auto sender_public_key = sender->public_key();
    if (!recipient_public_key || !sender_public_key) {
        return check(false, what);
    }
    Checker::mark_public(bytes_of(*recipient_public_key));
    Checker::mark_public(bytes_of(*sender_public_key));
    int failures = 0;
    for (bool const authenticated : {false, true}) {
        auto sending = access::begin_sending_with_ephemeral_seed<Suite>(
            ephemeral_seed, *recipient_public_key, info, authenticated ? &pre_shared_key : nullptr,
            authenticated ? &*sender : nullptr);
        // Not const: the mark changes the object in the checker's shadow, so it is read again.
        bool sent = sending.has_value();  // NOLINT(misc-const-correctness)
        Checker::verdict(sent);
        if (!sent) {
            return failures + check(false, what);
        }
        std::array<std::uint8_t, 64 + Suite::tag_size> ciphertext{};
        bool const sealed = sending->seal(info, plaintext, ciphertext).has_value();
        auto const exported = sending->template export_secret<32>(info);
        failures += check(sealed && carries_mark<Checker>(ciphertext) && exported.has_value() &&
                              carries_mark<Checker>(exported->bytes()),
                          what);
        // The encapsulated key travels in clear.
        auto const encapsulated_key = sending->encapsulated_key();
        Checker::mark_public(bytes_of(encapsulated_key));
        auto receiving = authenticated ? Suite::begin_receiving(encapsulated_key, *recipient, info,
                                                                pre_shared_key, *sender_public_key)
                                       : Suite::begin_receiving(encapsulated_key, *recipient, info);
        // Not const: the mark changes the object in the checker's shadow, so it is read again.
        bool received = receiving.has_value();  // NOLINT(misc-const-correctness)
        Checker::verdict(received);
        if (!received) {
            return failures + check(false, what);
        }
        std::array<std::uint8_t, 64> opened{};
        // Not const: the mark changes the object in the checker's shadow, so it is read again.
        bool opened_verdict =  // NOLINT(misc-const-correctness)
            receiving->open(info, ciphertext, opened).has_value();
        Checker::verdict(opened_verdict);
        failures += check(opened_verdict && carries_mark<Checker>(opened), what);
    }
    return failures;
}

/** HPKE's two paths, one per key encapsulation (design B6). */
template <class Checker>
int hpke_paths() {
    namespace hpke = crypto::public_key_encryption::hpke;
    return hpke_path<Checker, hpke::suite<hpke::key_encapsulation::x25519_hkdf_sha256,
                                          hpke::key_derivation::hkdf_sha256,
                                          hpke::cipher::chacha20_poly1305, sodium>>(
               "HPKE, X25519 and ChaCha20-Poly1305 on libsodium") +
           hpke_path<Checker, hpke::suite<hpke::key_encapsulation::p256_hkdf_sha256,
                                          hpke::key_derivation::hkdf_sha256,
                                          hpke::cipher::aes128_gcm, crypto::backends::bearssl>>(
               "HPKE, P-256 and AES-128-GCM on BearSSL");
}

/** Every path above, on the checker: the number of failed checks. */
template <class Checker>
int common_paths() {
    namespace ciphers = crypto::ciphers;
    return constant_time_equal_path<Checker>() + all_zero<Checker>() + secret_wipe<Checker>() +
           erase_secret_path<Checker>() + ctaes_block<Checker>() +
           seal_and_open<Checker, ciphers::chacha20_poly1305<crypto::backends::bearssl>>(
               "BearSSL ChaCha") +
           keystream<Checker, ciphers::chacha20<crypto::backends::bearssl>>("BearSSL ChaCha20") +
           sodium_ed25519<Checker>() + sodium_ed25519_formats<Checker>() +
           browser_ed25519_public_helper<Checker>() + browser_x25519_public_helper<Checker>() +
           browser_p256_public_helper<Checker>() + sodium_x25519<Checker>() +
           sodium_x25519_formats<Checker>() + sodium_x25519_keypair_wipe<Checker>() +
           seal_and_open<Checker, ciphers::chacha20_poly1305<sodium>>(
               "ChaCha20-Poly1305 on libsodium") +
           keystream<Checker, ciphers::chacha20<sodium>>("ChaCha20 on libsodium") +
           one_time_tag<Checker, crypto::authenticators::poly1305<sodium>>(
               "Poly1305 on libsodium") +
           seal_and_open<Checker, ciphers::chacha20_poly1305_original<sodium>>(
               "the original on libsodium") +
           seal_and_open<Checker, ciphers::xchacha20_poly1305<sodium>>(
               "XChaCha20-Poly1305 on libsodium") +
           seal_and_open<Checker, crypto::secret_key_encryption::secretbox<sodium>>(
               "secretbox on libsodium") +
           seal_and_open<Checker,
                         crypto::secret_key_encryption::secretbox_xchacha20poly1305<sodium>>(
               "its XChaCha20 twin") +
           sodium_box<Checker, crypto::public_key_encryption::basic_box<
                                   crypto::families::box_xsalsa20poly1305, sodium>>(
               "box on libsodium") +
           sodium_box<Checker, crypto::public_key_encryption::basic_box<
                                   crypto::families::box_xchacha20poly1305, sodium>>(
               "box_xchacha20poly1305 on libsodium") +
           sodium_sealed_box<Checker>() + sodium_kx<Checker>() + secp256k1_paths<Checker>() +
           bearssl_p256_paths<Checker>() + base58_with_checksum_path<Checker>() +
           hpke_paths<Checker>();
}

}  // namespace webcpp::test::constant_time

#endif  // WEBCPP_TEST_CRYPTO_CONSTANT_TIME_PATHS_HPP
