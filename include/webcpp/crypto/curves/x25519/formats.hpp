// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 X25519's formats, registered into webcpp::codecs (design D4, D11, R36): a public key's
 `formats::raw`, its 32 bytes, and `formats::spki`, RFC 8410's 44 bytes, which OpenSSL's
 `i2d_PUBKEY` and WebCrypto's `exportKey("spki")` write; a key pair's `formats::raw`, its secret
 key, and `formats::pkcs8`, RFC 8410's version 1, the 48 bytes of the secret key alone that
 OpenSSL's `i2d_PrivateKey` and WebCrypto's `exportKey("pkcs8")` write, both secret; and
 `formats::pem` of either DER, through codecs' `basic_armor`, its label in its type. Each is a
 `codecs::value_codec`, which codecs' verbs, `codecs::encode` and `codecs::decode`, and the types'
 members `encode` and `decode`, defined here, call. The DER formats decode strictly, the one
 encoding that encoding the key again gives (design D30): any other bytes within the pair's bound
 are `invalid_encoding`. A version 2 PKCS#8, 83 bytes, is past `pkcs8`'s bound of 48, which codecs'
 verbs and the members refuse with `codecs::error::input_too_long` before the value codec reads it.

 The key pair's private formats exist on a backend whose secret is in the program; on a backend
 whose key pairs live in WebCrypto (`detail::asynchronous_backend_v`), codecs' verbs refuse
 them, naming WebCrypto's `exportKey` (design D7). A public key, which names no backend, is
 encoded and decoded on the family's default, libsodium on every target.

 @see "Key formats: raw, SPKI, PKCS#8, DER and PEM", in the guide.
*/
#ifndef WEBCPP_CRYPTO_CURVES_X25519_FORMATS_HPP
#define WEBCPP_CRYPTO_CURVES_X25519_FORMATS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/curves/x25519.hpp>
#include <webcpp/crypto/detail/asynchronous.hpp>
#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/crypto/detail/defaults.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/secure/secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

/**
 * RFC 8410's SPKI before an X25519 public key: SEQUENCE, AlgorithmIdentifier 1.3.101.110,
 * BIT STRING.
 */
inline constexpr std::array<std::uint8_t, 12> x25519_spki_prefix{
    0x30, 0x2a,                                // SEQUENCE, 42 bytes
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,  // AlgorithmIdentifier, OID 1.3.101.110
    0x03, 0x21, 0x00,                          // BIT STRING, 33 bytes, no unused bits
};
/**
 * RFC 8410's PKCS#8 (version 1) before an X25519 secret key: OneAsymmetricKey, OCTET STRING of an
 * OCTET STRING.
 */
inline constexpr std::array<std::uint8_t, 16> x25519_pkcs8_prefix{
    0x30, 0x2e,                                // SEQUENCE, 46 bytes
    0x02, 0x01, 0x00,                          // INTEGER 0, version 1
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e,  // AlgorithmIdentifier, OID 1.3.101.110
    0x04, 0x22, 0x04, 0x20,                    // OCTET STRING, 34 bytes: an OCTET STRING, 32
};

/**
 * X25519's key formats on a backend; the primary refuses (defined at the end of this header). A
 * backend's specialisation provides `encode_spki(public_key, out)`,
 * `decode_spki(spki, public_key)`, `encode_pkcs8(secret_key, out)` and
 * `decode_pkcs8(pkcs8, secret_key)`, over spans of the formats' fixed sizes, the decoders
 * returning `invalid_encoding` for any other bytes than the one encoding.
 */
template <class Name, class Backend>
struct x25519_formats_engine;

/** The size of X25519's SPKI, RFC 8410's one size for an X25519 public key. */
inline constexpr std::size_t x25519_spki_size = x25519_spki_prefix.size() + 32;

/** The size of X25519's PKCS#8, version 1: the secret key alone. */
inline constexpr std::size_t x25519_pkcs8_size = x25519_pkcs8_prefix.size() + 32;

/**
 * Whether a key pair of `Backend` has X25519's private formats: its secret is in the program, on
 * every backend but one whose key pairs live in WebCrypto (design D7).
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
inline constexpr bool x25519_private_formats_v = !asynchronous_backend_v<Backend>;

/** An X25519 public key has `raw`, `spki` and `pem(spki)`. */
template <>
struct formats_of<curves::x25519::public_key> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pem_t<formats::spki_t<>>>;
};

/**
 * An X25519 key pair has `raw`, `pkcs8` and `pem(pkcs8)`, private formats each.
 *
 * @tparam Backend The key pair's backend.
 */
template <class Backend>
struct formats_of<curves::x25519::basic_keypair<Backend>> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::pkcs8_t, formats::pem_t<formats::pkcs8_t>>;
};

/**
 * A key pair whose secret lives in WebCrypto has no `raw` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!x25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::raw_t<>, curves::x25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

/**
 * A key pair whose secret lives in WebCrypto has no `pkcs8` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!x25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pkcs8_t, curves::x25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

/**
 * A key pair whose secret lives in WebCrypto has no `pem(pkcs8)` (design D7).
 *
 * @tparam Backend The key pair's backend, one whose key pairs live in WebCrypto.
 */
template <class Backend>
    requires(!x25519_private_formats_v<Backend>)
inline constexpr refusal_reason
    refusal_reason_v<formats::pem_t<formats::pkcs8_t>, curves::x25519::basic_keypair<Backend>> =
        refusal_reason::private_on_asynchronous;

}  // namespace webcpp::crypto::detail

namespace webcpp::codecs {

/**
 * An X25519 public key's `formats::raw`: its 32 bytes, the u-coordinate as RFC 7748 encodes it and
 * WebCrypto's `exportKey("raw")` writes it. Its decode is `public_key::from_bytes` under the
 * format's name, which checks the size alone: another size is `invalid_public_key`. It calls no
 * backend and holds no guard.
 */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::curves::x25519::public_key> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The key's 32 bytes. */
    static constexpr std::size_t max_encoded_size =
        crypto::curves::x25519::public_key::public_key_size;
    /** The decode takes the 32 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 32.
     */
    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::curves::x25519::public_key const& /*key*/) noexcept {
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
                                                    crypto::curves::x25519::public_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::detail::write_encoding(key.bytes(), output_bytes);
    }

    /**
     * The key of 32 bytes.
     *
     * @param input_bytes The bytes.
     * @return The key; `invalid_public_key` for another size.
     */
    [[nodiscard]] static result<crypto::curves::x25519::public_key> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        return crypto::curves::x25519::public_key::from_bytes(input_bytes);
    }
};

/**
 * An X25519 public key's `formats::spki`: RFC 8410's 12 bytes, then the key, 44 bytes, on the
 * family's default backend. Its decode holds `secure::timing_guard` and refuses any other bytes
 * with `invalid_encoding`; a key of low order is not refused here, as `public_key::from_bytes`
 * does not refuse it: a key pair's `agree` refuses it with `weak_public_key`.
 */
template <>
struct value_codec<crypto::formats::spki_t<>, crypto::curves::x25519::public_key> {
    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** RFC 8410's one size, 44 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::x25519_spki_size;
    /** The decode takes the 44 bytes alone. */
    static constexpr std::size_t max_decode_input_size = max_encoded_size;

    /**
     * The encoding's size.
     *
     * @return 44.
     */
    static std::size_t encoded_size(crypto::formats::spki_t<> const& /*format*/,
                                    crypto::curves::x25519::public_key const& /*key*/) noexcept {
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
    template <class Backend = crypto::default_backend_t<crypto::families::x25519>>
    [[nodiscard]] static result<std::size_t> encode(crypto::formats::spki_t<> const& /*format*/,
                                                    crypto::curves::x25519::public_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        crypto::detail::x25519_formats_engine<crypto::families::x25519, Backend>::encode_spki(
            key.bytes(), output_bytes.first<max_encoded_size>());
        return max_encoded_size;
    }

    /**
     * The public key of an SPKI, refused unless it is exactly RFC 8410's form: the 12 bytes of
     * X25519's prefix, then the key, and nothing after.
     *
     * @tparam Backend The backend whose engine reads it: the family's default, as `encode`'s.
     * @param input_bytes The DER.
     * @return The public key; `invalid_encoding`.
     */
    template <class Backend = crypto::default_backend_t<crypto::families::x25519>>
    [[nodiscard]] static result<crypto::curves::x25519::public_key> decode(
        crypto::formats::spki_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (input_bytes.size() != max_decode_input_size) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::curves::x25519::public_key::public_key_size> key_bytes{};
        auto const decoded_key =
            crypto::detail::x25519_formats_engine<crypto::families::x25519, Backend>::decode_spki(
                input_bytes.first<max_decode_input_size>(), key_bytes);
        if (!decoded_key) {
            return decoded_key.error();
        }
        return crypto::curves::x25519::public_key::from_bytes(key_bytes);
    }
};

/**
 * An X25519 key pair's `formats::raw`: its secret key, `secret()` and `from_secret` under the
 * format's name (design R2), secret. Each call holds `secure::timing_guard`; the encode of a key
 * pair moved from is `invalid_state`, with nothing written, and the decode's errors are
 * `from_secret`'s (`invalid_key_size` for another size than 32 bytes).
 *
 * @tparam Backend The key pair's backend, one whose secret is in the program.
 */
template <class Backend>
    requires(crypto::detail::x25519_private_formats_v<Backend>)
struct value_codec<crypto::formats::raw_t<>, crypto::curves::x25519::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::x25519::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** The secret key. */
    static constexpr bool secret = true;
    /** The secret key's 32 bytes. */
    static constexpr std::size_t max_encoded_size = keypair_type::secret_key_size;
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
     * Writes the key pair's secret key.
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
        auto const secret_key = key_pair.secret();
        if (!secret_key) {
            return secret_key.error();
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        // Read unchecked: the error was returned above.
        return crypto::detail::write_encoding(secret_key.unsafe_value().bytes(), output_bytes);
    }

    /**
     * The key pair of a secret key, `from_secret`.
     *
     * @param input_bytes The secret key.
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
 * An X25519 key pair's `formats::pkcs8`: RFC 8410's version 1, 16 bytes then the secret key, 48
 * bytes, secret. Each call holds `secure::timing_guard`; the encode of a key pair moved from is
 * `invalid_state`, with nothing written; the decode refuses any other bytes with
 * `invalid_encoding`, version 2 among them when it is called directly (design "Deferred: PKCS#8
 * v2"), and wipes the secret key it read. codecs' verbs refuse a version 2, 83 bytes, with
 * `codecs::error::input_too_long` first, past `max_decode_input_size`, before this decode runs.
 *
 * @tparam Backend The key pair's backend, one whose secret is in the program.
 */
template <class Backend>
    requires(crypto::detail::x25519_private_formats_v<Backend>)
struct value_codec<crypto::formats::pkcs8_t, crypto::curves::x25519::basic_keypair<Backend>> {
    /** The key pair's type. */
    using keypair_type = crypto::curves::x25519::basic_keypair<Backend>;

    /** Bytes. */
    static constexpr output_kind output = output_kind::bytes;
    /** A PKCS#8 holds the secret key. */
    static constexpr bool secret = true;
    /** Version 1's 48 bytes. */
    static constexpr std::size_t max_encoded_size = crypto::detail::x25519_pkcs8_size;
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
        if (!crypto::detail::x25519_access::keyed(key_pair)) {
            return crypto::error::invalid_state;
        }
        if (output_bytes.size() < max_encoded_size) {
            return error::output_too_small;
        }
        crypto::detail::x25519_formats_engine<crypto::families::x25519, Backend>::encode_pkcs8(
            crypto::detail::x25519_access::secret_bytes(key_pair),
            output_bytes.first<max_encoded_size>());
        return max_encoded_size;
    }

    /**
     * The key pair of a PKCS#8, refused unless it is exactly RFC 8410's version 1 form: the 16
     * bytes of X25519's prefix, then the secret key, and nothing after.
     *
     * @param input_bytes The DER.
     * @return The key pair, made from the secret key at once; `invalid_encoding`;
     * `backend_failure`.
     */
    [[nodiscard]] static result<keypair_type> decode(
        crypto::formats::pkcs8_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope;
        if (input_bytes.size() != max_decode_input_size) {
            return crypto::error::invalid_encoding;
        }
        secure::secret<keypair_type::secret_key_size> secret_key;
        auto const decoded_key =
            crypto::detail::x25519_formats_engine<crypto::families::x25519, Backend>::decode_pkcs8(
                input_bytes.first<max_decode_input_size>(), secret_key.writable());
        if (!decoded_key) {
            return decoded_key.error();
        }
        return keypair_type::from_secret(secret_key.bytes());
    }
};

}  // namespace webcpp::codecs

// Beside the formats_of declarations: every listed format is one of the library's, and each pair
// that decodes, a PEM's aside (whose bound is its inner format's), states its decode bound, equal
// to max_encoded_size (design R37, owner decision 23).
static_assert(
    ::webcpp::crypto::detail::known_formats_v<
        ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::x25519::public_key>>);
static_assert(::webcpp::crypto::detail::known_formats_v<
              ::webcpp::crypto::detail::formats_of_t<::webcpp::crypto::curves::x25519::keypair>>);
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::raw_t<>, ::webcpp::crypto::curves::x25519::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<
              ::webcpp::crypto::formats::spki_t<>, ::webcpp::crypto::curves::x25519::public_key>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::raw_t<>,
                                                     ::webcpp::crypto::curves::x25519::keypair>());
static_assert(::webcpp::crypto::detail::check_bounds<::webcpp::crypto::formats::pkcs8_t,
                                                     ::webcpp::crypto::curves::x25519::keypair>());

namespace webcpp::crypto::curves::x25519 {

/**
 * Encodes the key in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Format>
auto public_key::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, public_key>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a public key from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<public_key>(format, input)` returns.
 */
template <class Format, class Input>
auto public_key::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<public_key, Format, Input>()) {
    return codecs::decode<public_key>(format, input);
}

/**
 * Encodes the key pair in `format`: the member form of `codecs::encode`.
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Backend>
template <class Format>
auto basic_keypair<Backend>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_keypair>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a key pair from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<basic_keypair>(format, input)` returns.
 */
template <class Backend>
template <class Format, class Input>
auto basic_keypair<Backend>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_keypair, Format, Input>()) {
    return codecs::decode<basic_keypair>(format, input);
}

}  // namespace webcpp::crypto::curves::x25519

namespace webcpp::crypto::detail {

/**
 * X25519's key formats on a backend whose header does not specialise them: the family's
 * refusal, which names what the program needs (`detail/capabilities.hpp`). Its functions are
 * never called: the refusal stops the build where the class is instantiated, and they keep the
 * compiler from adding errors of their own after it; those that return report
 * `backend_failure`, so that a path the refusal missed fails closed.
 */
template <class Name, class Backend>
struct x25519_formats_engine {
    WEBCPP_CRYPTO_DETAIL_REFUSE_X25519(Backend);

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
#define WEBCPP_CRYPTO_DETAIL_X25519_FORMATS_DECLARED 1

// The default backend's engine, when the program links it (design D32): libsodium on every
// target. Its header specialises it for this header, wherever it was first included.
#if defined(WEBCPP_CRYPTO_DETAIL_DEFAULT_X25519_SODIUM) && defined(WEBCPP_CRYPTO_HAS_SODIUM)
#include <webcpp/crypto/backends/sodium.hpp>
#endif

#endif  // WEBCPP_CRYPTO_CURVES_X25519_FORMATS_HPP
