// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Ed25519's formats, registered into webcpp::codecs (design D4, D11): a public key's `formats::raw`,
 its 32 bytes, and `formats::spki`, RFC 8410's 44 bytes, which OpenSSL's `i2d_PUBKEY` and
 WebCrypto's `exportKey("spki")` write; a key pair's `formats::raw`, its seed, and
 `formats::pkcs8`, RFC 8410's version 1, the 48 bytes of the seed alone that OpenSSL's
 `i2d_PrivateKey` and WebCrypto's `exportKey("pkcs8")` write, both secret; `formats::pem` of
 either DER, through codecs' armor; and a signature's `formats::raw`, its 64 bytes. Each is a
 `codecs::value_codec`, which `crypto::encode`, `crypto::decode`, codecs' verbs and the types'
 members `encode` and `decode`, defined here, call. The DER formats decode strictly, the one
 encoding that encoding the key again gives (design D30): any other bytes, a version 2 PKCS#8
 among them, are `invalid_encoding`.

 The key pair's private formats exist on a backend whose secret is in the program; on a backend
 whose key pairs live in WebCrypto (`detail::asynchronous_backend_v`), `crypto::encode` refuses
 them, naming WebCrypto's `exportKey` (design D7). A public key, which names no backend, is
 encoded and decoded on the family's default, libsodium on every target.

 @see "Key formats: SPKI, PKCS#8 and PEM", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CURVES_ED25519_FORMATS_HPP
#define WEBCPP_CRYPTO_CURVES_ED25519_FORMATS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/ed25519.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/**
 * RFC 8410's SPKI before an Ed25519 public key: SEQUENCE, AlgorithmIdentifier 1.3.101.112,
 * BIT STRING.
 */
inline constexpr std::array<std::uint8_t, 12> ed25519_spki_prefix{
    0x30, 0x2a,                                // SEQUENCE, 42 bytes
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,  // AlgorithmIdentifier, OID 1.3.101.112
    0x03, 0x21, 0x00,                          // BIT STRING, 33 bytes, no unused bits
};
/**
 * RFC 8410's PKCS#8 (version 1) before an Ed25519 seed: OneAsymmetricKey, OCTET STRING of an
 * OCTET STRING.
 */
inline constexpr std::array<std::uint8_t, 16> ed25519_pkcs8_prefix{
    0x30, 0x2e,                                // SEQUENCE, 46 bytes
    0x02, 0x01, 0x00,                          // INTEGER 0, version 1
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,  // AlgorithmIdentifier, OID 1.3.101.112
    0x04, 0x22, 0x04, 0x20,                    // OCTET STRING, 34 bytes: an OCTET STRING, 32
};

/**
 * Ed25519's key formats on a backend; the primary refuses (defined at the end of this header). A
 * backend's specialisation provides `encode_spki(public_key, out)`,
 * `decode_spki(spki, public_key)`, `encode_pkcs8(state, out)` and `decode_pkcs8(pkcs8, seed)`,
 * over spans of the formats' fixed sizes, the decoders returning `invalid_encoding` for any
 * other bytes than the one encoding.
 */
template <class Name, class Backend>
struct ed25519_formats_engine;

/** Reads a key pair's state for its PKCS#8, as `basic_keypair` lets it. */
template <class Backend>
struct ed25519_keypair_access {
    /**
     * Whether the key pair holds a key: false moved from.
     *
     * @param key_pair The key pair.
     * @return Whether it holds a key.
     */
    [[nodiscard]] static bool keyed(
        curves::ed25519::basic_keypair<Backend> const& key_pair) noexcept {
        return key_pair.keyed_;
    }

    /**
     * Writes the key pair's PKCS#8.
     *
     * @param key_pair The key pair.
     * @param output_bytes 48 bytes.
     * @return Nothing; `invalid_state` moved from, with nothing written.
     */
    [[nodiscard]] static boost::system::result<void> encode_pkcs8(
        curves::ed25519::basic_keypair<Backend> const& key_pair,
        std::span<std::uint8_t, 48> output_bytes) noexcept {
        if (!key_pair.keyed_) {
            return error::invalid_state;
        }
        ed25519_formats_engine<families::ed25519, Backend>::encode_pkcs8(key_pair.state_,
                                                                         output_bytes);
        return {};
    }
};

/** The size of Ed25519's SPKI, RFC 8410's one size for an Ed25519 public key. */
inline constexpr std::size_t ed25519_spki_size = ed25519_spki_prefix.size() + 32;

/** The size of Ed25519's PKCS#8, version 1: the seed alone. */
inline constexpr std::size_t ed25519_pkcs8_size = ed25519_pkcs8_prefix.size() + 32;

/** The size of an Ed25519 key pair's seed, its secret key, which `raw` writes. */
inline constexpr std::size_t ed25519_seed_size = 32;

/**
 * Whether a key pair of `Backend` has Ed25519's private formats: its secret is in the program, on
 * every backend but one whose key pairs live in WebCrypto (design D7).
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool ed25519_private_formats_v = !asynchronous_backend_v<Backend>;

/**
 * Writes `bytes` at the start of `output_bytes`, or nothing when it is too short.
 *
 * @param bytes What is written.
 * @param output_bytes The caller's output.
 * @return The size written; `codecs::error::output_too_small`, with nothing written.
 */
[[nodiscard]] inline codecs::result<std::size_t> ed25519_write(
    std::span<std::uint8_t const> bytes, std::span<std::uint8_t> output_bytes) noexcept {
    if (output_bytes.size() < bytes.size()) {
        return codecs::error::output_too_small;
    }
    std::ranges::copy(bytes, output_bytes.begin());
    return bytes.size();
}

/** An Ed25519 public key has `raw`, `spki` and `pem(spki)`. */
template <>
struct formats_of<curves::ed25519::public_key> {
    /** Its formats. */
    using type =
        format_list<formats::raw_t<>, formats::spki_t<>, formats::pem_t<formats::spki_t<>>>;
};

/**
 * An Ed25519 key pair has `raw`, `pkcs8` and `pem(pkcs8)`, private formats each.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct formats_of<curves::ed25519::basic_keypair<Backend>> {
    /** Its formats. */
    using type = format_list<formats::raw_t<>, formats::pkcs8_t, formats::pem_t<formats::pkcs8_t>>;
};

/** An Ed25519 signature has `raw`, its 64 bytes. */
template <>
struct formats_of<curves::ed25519::signature> {
    /** Its formats. */
    using type = format_list<formats::raw_t<>>;
};

/** An Ed25519 signature has no DER form: its 64 bytes are the signature (design D3). */
template <>
inline constexpr refusal_reason refusal_reason_v<formats::der_t, curves::ed25519::signature> =
    refusal_reason::no_der_ed25519_bip340;

/**
 * A key pair whose secret lives in WebCrypto has no `raw` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!ed25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::raw_t<>, curves::ed25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

/**
 * A key pair whose secret lives in WebCrypto has no `pkcs8` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!ed25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pkcs8_t, curves::ed25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

/**
 * A key pair whose secret lives in WebCrypto has no `pem(pkcs8)` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!ed25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pem_t<formats::pkcs8_t>, curves::ed25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

}  // namespace webcpp::crypto::detail

namespace webcpp::codecs {

/**
 * An Ed25519 public key's `formats::raw`: its 32 bytes, as RFC 8032 encodes the point and
 * WebCrypto's `exportKey("raw")` writes it. Its decode is `public_key::from_bytes` under the
 * format's name, which checks the size alone: another size is `invalid_public_key`. It calls no
 * backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::ed25519::public_key> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The key's 32 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::curves::ed25519::public_key::size;
    /** The decode takes the 32 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::curves::ed25519::public_key const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's bytes.
     *
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 32; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    crypto::curves::ed25519::public_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        auto const key_bytes = key.bytes();
        return crypto::detail::ed25519_write(key_bytes, output_bytes);
    }

    /**
     * The key of 32 bytes.
     *
     * @param input_bytes The bytes.
     * @return The key; `invalid_public_key` for another size.
     */
    [[nodiscard]] static result<crypto::curves::ed25519::public_key> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::ed25519::public_key::from_bytes(input_bytes);
    }
};

/**
 * An Ed25519 public key's `formats::spki`: RFC 8410's 12 bytes, then the key, 44 bytes, on the
 * family's default backend. Its decode holds `secure::timing_guard` and refuses any other bytes
 * with `invalid_encoding`; the key's point is not checked, as `public_key::from_bytes` does not
 * check it: `crypto::verify` refuses a key that is not one.
 */
template <>
struct value_codec<crypto::formats::spki_t<>, crypto::curves::ed25519::public_key> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** RFC 8410's one size, 44 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::ed25519_spki_size;
    /** The decode takes the 44 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 44.
     */
    static std::size_t encoded_size(crypto::formats::spki_t<> const& /*format*/,
                                    crypto::curves::ed25519::public_key const& /*key*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key's SPKI.
     *
     * @tparam Backend The backend whose engine writes it: the family's default, a template
     * parameter so that a program that never encodes an SPKI needs no backend linked.
     * @param key The key.
     * @param output_bytes The caller's output.
     * @return 44; `output_too_small`, with nothing written.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::ed25519>>
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::spki_t<> const& /*format*/,
                                                    crypto::curves::ed25519::public_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        auto const key_bytes = key.bytes();
        crypto::detail::ed25519_formats_engine<crypto::families::ed25519, Backend>::encode_spki(
            key_bytes, output_bytes.first<max_encoded_size>());
        return max_encoded_size;
    }

    /**
     * The public key of an SPKI, refused unless it is exactly RFC 8410's form: the 12 bytes of
     * Ed25519's prefix, then the key, and nothing after.
     *
     * @tparam Backend The backend whose engine reads it: the family's default, as `encode`'s.
     * @param input_bytes The DER.
     * @return The public key; `invalid_encoding`.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::ed25519>>
    [[nodiscard]] static result<crypto::curves::ed25519::public_key> decode(
        crypto::formats::spki_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (input_bytes.size() != max_decode_input_size) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::curves::ed25519::public_key::size> key_bytes{};
        auto const decoded_key =
            crypto::detail::ed25519_formats_engine<crypto::families::ed25519, Backend>::decode_spki(
                input_bytes.first<max_decode_input_size>(), key_bytes);
        if (!decoded_key) {
            return decoded_key.error();
        }
        return crypto::curves::ed25519::public_key::from_bytes(key_bytes);
    }
};

/**
 * An Ed25519 key pair's `formats::raw`: its seed, `secret()` and `from_secret` under the format's
 * name (design R2), secret. Each call holds `secure::timing_guard`; the encode of a key pair moved
 * from is `invalid_state`, with nothing written, and the decode's errors are `from_secret`'s
 * (`invalid_key_size` for another size than 32 bytes).
 *
 * @tparam Backend The key pair's backend, one whose secret is in the program.
 */
template <class Backend>
    requires(crypto::detail::ed25519_private_formats_v<Backend>)
struct value_codec<crypto::formats::raw_t<>, crypto::curves::ed25519::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::ed25519::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The seed is the secret key. */
    static constexpr bool secret = true;
    /** The seed's 32 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::ed25519_seed_size;
    /** The decode takes the 32 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    keypair_type const& /*key_pair*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key pair's seed.
     *
     * @param key_pair The key pair.
     * @param output_bytes The caller's output.
     * @return 32; `invalid_state` moved from; `output_too_small`; nothing is written on an error.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    keypair_type const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        // The value's fault before the size's, as codecs orders an encode's faults.
        auto const seed_secret = key_pair.secret();
        if (!seed_secret) {
            return seed_secret.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the error was returned above.
        return crypto::detail::ed25519_write(seed_secret.unsafe_value().bytes(), output_bytes);
    }

    /**
     * The key pair of a seed, `from_secret`.
     *
     * @param input_bytes The seed.
     * @return The key pair; `invalid_key_size`; `backend_failure`.
     */
    [[nodiscard]] static result<keypair_type> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        return keypair_type::from_secret(input_bytes);
    }
};

/**
 * An Ed25519 key pair's `formats::pkcs8`: RFC 8410's version 1, 16 bytes then the seed, 48 bytes,
 * secret. Each call holds `secure::timing_guard`; the encode of a key pair moved from is
 * `invalid_state`, with nothing written; the decode refuses any other bytes with
 * `invalid_encoding`, version 2 among them (design "Deferred: PKCS#8 v2"), and wipes the seed it
 * read.
 *
 * @tparam Backend The key pair's backend, one whose secret is in the program.
 */
template <class Backend>
    requires(crypto::detail::ed25519_private_formats_v<Backend>)
struct value_codec<crypto::formats::pkcs8_t, crypto::curves::ed25519::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::ed25519::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A PKCS#8 holds the seed. */
    static constexpr bool secret = true;
    /** Version 1's 48 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::ed25519_pkcs8_size;
    /** The decode takes version 1's 48 bytes alone, until version 2 is accepted (83 bytes). */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 48.
     */
    static std::size_t encoded_size(crypto::formats::pkcs8_t const& /*format*/,
                                    keypair_type const& /*key_pair*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the key pair's PKCS#8.
     *
     * @param key_pair The key pair.
     * @param output_bytes The caller's output.
     * @return 48; `invalid_state` moved from; `output_too_small`; nothing is written on an error.
     */
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::pkcs8_t const& /*format*/,
                                                    keypair_type const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope;
        // The value's fault before the size's, as codecs orders an encode's faults.
        if (!crypto::detail::ed25519_keypair_access<Backend>::keyed(key_pair)) {
            return crypto::error::invalid_state;
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        auto const written = crypto::detail::ed25519_keypair_access<Backend>::encode_pkcs8(
            key_pair, output_bytes.first<max_encoded_size>());
        if (!written) {
            return written.error();
        }
        return max_encoded_size;
    }

    /**
     * The key pair of a PKCS#8, refused unless it is exactly RFC 8410's version 1 form: the 16
     * bytes of Ed25519's prefix, then the seed, and nothing after.
     *
     * @param input_bytes The DER.
     * @return The key pair, made from the seed at once; `invalid_encoding`; `backend_failure`.
     */
    [[nodiscard]] static result<keypair_type> decode(
        crypto::formats::pkcs8_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (input_bytes.size() != max_decode_input_size) {
            return crypto::error::invalid_encoding;
        }
        secure::secret<crypto::detail::ed25519_seed_size> seed_secret;
        auto const decoded_seed =
            crypto::detail::ed25519_formats_engine<crypto::families::ed25519, Backend>::
                decode_pkcs8(input_bytes.first<max_decode_input_size>(), seed_secret.writable());
        if (!decoded_seed) {
            return decoded_seed.error();
        }
        return keypair_type::from_secret(seed_secret.bytes());
    }
};

/**
 * An Ed25519 signature's `formats::raw`: its 64 bytes, R then S. Its decode is
 * `signature::from_bytes` under the format's name, which checks the size alone: another size is
 * `invalid_signature`. It calls no backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::ed25519::signature> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The signature's 64 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::curves::ed25519::signature::size;
    /** The decode takes the 64 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 64.
     */
    static std::size_t encoded_size(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::ed25519::signature const& /*signature*/) noexcept {
        return max_encoded_size;
    }

    /**
     * Writes the signature's bytes.
     *
     * @param signature The signature.
     * @param output_bytes The caller's output.
     * @return 64; `output_too_small`, with nothing written.
     */
    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<> const& /*format*/,
        crypto::curves::ed25519::signature const& signature,
        std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::ed25519_write(signature.bytes(), output_bytes);
    }

    /**
     * The signature of 64 bytes.
     *
     * @param input_bytes The bytes.
     * @return The signature; `invalid_signature` for another size.
     */
    [[nodiscard]] static result<crypto::curves::ed25519::signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::ed25519::signature::from_bytes(input_bytes);
    }
};

}  // namespace webcpp::codecs

// Beside the formats_of declarations: every listed format is one of the library's, and each pair
// that decodes, a PEM's aside (whose bound is its inner format's), states its decode bound, equal
// to max_encoded_size (design R37, owner decision 23).
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::ed25519::public_key>>);
static_assert(::webcpp::crypto::detail::known_formats_v<
              ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::ed25519::keypair>>);
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::ed25519::signature>>);
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>, ::webcpp::crypto::curves::ed25519::public_key>());
static_assert(
    ::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::spki_t<>,
                                           ::webcpp::crypto::curves::ed25519::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                                     ::webcpp::crypto::curves::ed25519::keypair>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::pkcs8_t,
                                                     ::webcpp::crypto::curves::ed25519::keypair>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>, ::webcpp::crypto::curves::ed25519::signature>());

namespace webcpp::crypto::curves::ed25519 {

/**
 * Encodes the key in `format`: the member form of `crypto::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `crypto::encode(format, *this)` returns.
 */
template <class Format>
auto public_key::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, public_key>()) {
    return crypto::encode(format, *this);
}

/**
 * Decodes a public key from `input` in `format`: the member form of `crypto::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `crypto::decode<public_key>(format, input)` returns.
 */
template <class Format, class Input>
auto public_key::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<public_key, Format, Input>()) {
    return crypto::decode<public_key>(format, input);
}

/**
 * Encodes the key pair in `format`: the member form of `crypto::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `crypto::encode(format, *this)` returns.
 */
template <class Backend>
template <class Format>
auto basic_keypair<Backend>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_keypair>()) {
    return crypto::encode(format, *this);
}

/**
 * Decodes a key pair from `input` in `format`: the member form of `crypto::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `crypto::decode<basic_keypair>(format, input)` returns.
 */
template <class Backend>
template <class Format, class Input>
auto basic_keypair<Backend>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_keypair, Format, Input>()) {
    return crypto::decode<basic_keypair>(format, input);
}

}  // namespace webcpp::crypto::curves::ed25519

namespace webcpp::crypto::detail {

/**
 * Ed25519's key formats on a backend whose header does not specialise them: the family's
 * refusal, which names what the program needs (`detail/capabilities.hpp`). Its functions are
 * never called: the refusal stops the build where the class is instantiated, and they keep the
 * compiler from adding errors of their own after it; those that return report
 * `backend_failure`, so that a path the refusal missed fails closed.
 */
template <class Name, class Backend>
struct ed25519_formats_engine {
    WEBCPP_CRYPTO_DETAIL_REFUSE_ED25519(Backend);

    /** Never called. */
    template <class... Arguments>
    static void encode_spki(Arguments&&... /*arguments*/) noexcept {}

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> decode_spki(
        Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }

    /** Never called. */
    template <class... Arguments>
    static void encode_pkcs8(Arguments&&... /*arguments*/) noexcept {}

    /** Never called; fails closed. */
    template <class... Arguments>
    [[nodiscard]] static boost::system::result<void> decode_pkcs8(
        Arguments&&... /*arguments*/) noexcept {
        return error::backend_failure;
    }
};

}  // namespace webcpp::crypto::detail

/** Defined once this header's declarations are, which libsodium's engine specialises. */
// NOLINTNEXTLINE(modernize-macro-to-enum): read by backends/sodium.hpp's #if, not a value
#define WEBCPP_CRYPTO_DETAIL_ED25519_FORMATS_DECLARED 1

// The default backend's engine, when the program links it (design D32): libsodium on every
// target. Its header specialises it for this header, wherever it was first included.
#if defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_ED25519_SODIUM) && defined(WEBCPP_CRYPTO_HAS_SODIUM)
#include <webcpp/crypto/backends/sodium.hpp>
#endif

#endif  // WEBCPP_CRYPTO_CURVES_ED25519_FORMATS_HPP
