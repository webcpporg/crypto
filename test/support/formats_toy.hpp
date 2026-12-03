// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A toy value type of the tests' own, on which <webcpp/crypto/formats.hpp> is proven before any
// curve registers into it (design D1 to D3, D11, R17 to R25, R37): a public key of 8 bytes,
// toy_key; a key pair of 8 secret bytes, move-only and wiped, toy_keypair; a signature of 4 bytes,
// toy_signature; a point of 8 bytes, toy_point, whose raw(xonly), its first 4 bytes, encodes and
// does not decode into it (decode_refusal_reason_v), while toy_signature has no DER for a reason of
// both directions (refusal_reason_v). Each borrows Ed25519's curve id, so that crypto declares it
// to codecs as a type of crypto's, and so that a translation unit that defines
// WEBCPP_TEST_CRYPTO_TOY_FORMATS_UNDECLARED before including this header, which then leaves out the
// part that declares the toy's formats, sees crypto's sentence for a formats header not included.
//
// The formats part: toy_key has raw (its 8 bytes), spki (the prefix 30 0a 30 00, then the 8 bytes)
// and pem(spki); toy_keypair has raw (its 8 secret bytes), pkcs8 (the prefix 30 0a 02 00, then the
// 8 secret bytes) and pem(pkcs8); toy_signature has raw (its 4 bytes). Every value codec is strict
// (any other input is crypto::error::invalid_encoding) and states equal bounds but one:
// toy_keypair's pkcs8 also decodes a "version 2" of 16 bytes (30 0e 02 01, the 8 secret bytes, a1
// 02 and the secret's first 2 bytes, which must match), so that its max_decode_input_size is 16
// while its max_encoded_size is 12, the shape of the deferred PKCS#8 version 2 (owner decision 23),
// and detail::bounds_may_differ_v is true for that pair alone. The private value codecs hold
// secure::timing_guard and refuse a moved-from key pair with crypto::error::invalid_state, writing
// nothing. The stand-in text format, stand_in_text_t (name "stand_in", 8 bytes as 16 lower-case
// hexadecimal digits), added to a copy of the library's list, all_formats_with_stand_in, and to
// toy_key's list as the list of a key of its own, toy_jwk_key, whose value codec it has, proves the
// room for JWK (design R17).

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_FORMATS_TOY_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_FORMATS_TOY_HPP

#include <webcpp/codecs.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/formats.hpp>
#include <webcpp/secure/constant_time_equal.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace webcpp::crypto::test {

/** A public key of 8 bytes. */
class toy_key {
public:
    /** Its size, in bytes. */
    static constexpr std::size_t size = 8;

    /** A key of 8 zero bytes. */
    toy_key() = default;

    /** The key of `key_bytes`. */
    explicit toy_key(std::array<std::uint8_t, size> const& key_bytes) noexcept
        : bytes_(key_bytes) {}

    /** Its bytes. */
    [[nodiscard]] std::array<std::uint8_t, size> const& bytes() const noexcept { return bytes_; }

    /** Encodes the key in `format`, as `codecs::encode(format, key)`: the member form. */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, toy_key>()) {
        return codecs::encode(format, *this);
    }

    /**
     * Decodes a key from `input` in `format`, as `codecs::decode<toy_key>`: the member form,
     * `noexcept` as the verb is, as a curve's member is.
     */
    template <class Format, class Input>
    [[nodiscard]] static codecs::result<toy_key> decode(
        Format const& format,
        Input const& input) noexcept(detail::decode_is_noexcept<toy_key, Format, Input>()) {
        return codecs::decode<toy_key>(format, input);
    }

    /** Whether two keys hold the same bytes. */
    friend bool operator==(toy_key const&, toy_key const&) = default;

private:
    std::array<std::uint8_t, size> bytes_{};
};

/** A key pair of 8 secret bytes: move-only, wiped when destroyed and when moved from. */
class toy_keypair {
public:
    /** The size of its secret, in bytes. */
    static constexpr std::size_t size = 8;

    /** The key pair of `secret_bytes`. */
    [[nodiscard]] static toy_keypair from_secret(
        std::span<std::uint8_t const, size> secret_bytes) noexcept {
        toy_keypair made;
        std::ranges::copy(secret_bytes, made.secret_.begin());
        made.valid_ = true;
        return made;
    }

    /** Takes `other`'s secret, and leaves `other` wiped and invalid. */
    toy_keypair(toy_keypair&& other) noexcept : secret_(other.secret_), valid_(other.valid_) {
        secure::erase_secret(other.secret_);
        other.valid_ = false;
    }

    /** Takes `other`'s secret, and leaves `other` wiped and invalid. */
    toy_keypair& operator=(toy_keypair&& other) noexcept {
        if (this != &other) {
            secret_ = other.secret_;
            valid_ = other.valid_;
            secure::erase_secret(other.secret_);
            other.valid_ = false;
        }
        return *this;
    }

    toy_keypair(toy_keypair const&) = delete;
    toy_keypair& operator=(toy_keypair const&) = delete;

    /** Wipes the secret. */
    ~toy_keypair() { secure::erase_secret(secret_); }

    /** Whether it holds a secret: false once moved from. */
    [[nodiscard]] bool valid() const noexcept { return valid_; }

    /** Its secret bytes. */
    [[nodiscard]] std::span<std::uint8_t const, size> secret() const noexcept { return secret_; }

    /** Encodes the key pair in `format`, as `codecs::encode(format, key_pair)`. */
    template <class Format>
    [[nodiscard]] auto encode(Format const& format) const
        noexcept(detail::encode_is_noexcept<Format, toy_keypair>()) {
        return codecs::encode(format, *this);
    }

    /**
     * Decodes a key pair from `input` in `format`, as `codecs::decode<toy_keypair>`, `noexcept` as
     * the verb is.
     */
    template <class Format, class Input>
    [[nodiscard]] static codecs::result<toy_keypair> decode(
        Format const& format,
        Input const& input) noexcept(detail::decode_is_noexcept<toy_keypair, Format, Input>()) {
        return codecs::decode<toy_keypair>(format, input);
    }

private:
    toy_keypair() = default;

    std::array<std::uint8_t, size> secret_{};
    bool valid_ = false;
};

/** A signature of 4 bytes. */
class toy_signature {
public:
    /** Its size, in bytes. */
    static constexpr std::size_t size = 4;

    /** A signature of 4 zero bytes. */
    toy_signature() = default;

    /** The signature of `signature_bytes`. */
    explicit toy_signature(std::array<std::uint8_t, size> const& signature_bytes) noexcept
        : bytes_(signature_bytes) {}

    /** Its bytes. */
    [[nodiscard]] std::array<std::uint8_t, size> const& bytes() const noexcept { return bytes_; }

    /** Whether two signatures hold the same bytes. */
    friend bool operator==(toy_signature const&, toy_signature const&) = default;

private:
    std::array<std::uint8_t, size> bytes_{};
};

/**
 * A public key of 8 bytes with an x-only form, its first 4 bytes, which encodes and does not decode
 * into this type: the shape of secp256k1's `raw(xonly)` (design D4, the refusal of F14's
 * direction).
 */
class toy_point {
public:
    /** Its size, in bytes. */
    static constexpr std::size_t size = 8;

    /** A point of 8 zero bytes. */
    toy_point() = default;

    /** The point of `point_bytes`. */
    explicit toy_point(std::array<std::uint8_t, size> const& point_bytes) noexcept
        : bytes_(point_bytes) {}

    /** Its bytes. */
    [[nodiscard]] std::array<std::uint8_t, size> const& bytes() const noexcept { return bytes_; }

    /** Whether two points hold the same bytes. */
    friend bool operator==(toy_point const&, toy_point const&) = default;

private:
    std::array<std::uint8_t, size> bytes_{};
};

}  // namespace webcpp::crypto::test

namespace webcpp::crypto::detail {

/** The toy key borrows Ed25519's curve id. */
template <>
inline constexpr curve_id curve_of_v<test::toy_key> = curve_id::ed25519;

/** The toy key pair borrows Ed25519's curve id. */
template <>
inline constexpr curve_id curve_of_v<test::toy_keypair> = curve_id::ed25519;

/** The toy signature borrows Ed25519's curve id. */
template <>
inline constexpr curve_id curve_of_v<test::toy_signature> = curve_id::ed25519;

/** The toy point borrows Ed25519's curve id. */
template <>
inline constexpr curve_id curve_of_v<test::toy_point> = curve_id::ed25519;

}  // namespace webcpp::crypto::detail

#ifndef WEBCPP_TEST_CRYPTO_TOY_FORMATS_UNDECLARED

namespace webcpp::crypto::test {

/** The prefix of the toy key's SPKI. */
inline constexpr std::array<std::uint8_t, 4> toy_spki_prefix{0x30, 0x0a, 0x30, 0x00};

/** The prefix of the toy key pair's PKCS#8. */
inline constexpr std::array<std::uint8_t, 4> toy_pkcs8_prefix{0x30, 0x0a, 0x02, 0x00};

/** The prefix of the toy key pair's PKCS#8 "version 2". */
inline constexpr std::array<std::uint8_t, 4> toy_pkcs8_v2_prefix{0x30, 0x0e, 0x02, 0x01};

/** The tag and length between the secret and its repeated first 2 bytes in the "version 2". */
inline constexpr std::array<std::uint8_t, 2> toy_pkcs8_v2_tail{0xa1, 0x02};

/**
 * The type of @ref stand_in_text, a text format of the tests' own, not in crypto's list: a JWK's
 * stand-in (design R17).
 */
struct stand_in_text_t {
    /** The format's name. */
    static constexpr std::string_view name = "stand_in";

    /** Makes the tag; explicit, as crypto's are. */
    explicit stand_in_text_t() = default;
};

/** The stand-in text format: toy_key's 8 bytes as 16 lower-case hexadecimal digits. */
inline constexpr stand_in_text_t stand_in_text{};

/**
 * `List` with `Format` added at its end.
 *
 * @tparam List A `codecs::format_list`.
 * @tparam Format The format to add.
 */
template <class List, class Format>
struct appended;

/** A format list with one more format. */
template <class... Formats, class Format>
struct appended<codecs::format_list<Formats...>, Format> {
    /** The list, then `Format`. */
    using type = codecs::format_list<Formats..., Format>;
};

/** A copy of the library's one list with the stand-in text format added. */
using all_formats_with_stand_in = appended<detail::all_formats, stand_in_text_t>::type;

/**
 * A public key of 8 bytes whose list is toy_key's with the stand-in added, as a type that had a
 * JWK would list it (design R17): crypto's declaration to codecs takes the stand-in through its
 * value codec with no change to either, while toy_key, whose list lacks it, refuses it (design R4).
 * Its list also names raw, spki and pem(spki), which it has no value codec of: the tests exercise
 * its stand-in and its refusals alone.
 */
class toy_jwk_key {
public:
    /** Its size, in bytes. */
    static constexpr std::size_t size = 8;

    /** A key of 8 zero bytes. */
    toy_jwk_key() = default;

    /** The key of `key_bytes`. */
    explicit toy_jwk_key(std::array<std::uint8_t, size> const& key_bytes) noexcept
        : bytes_(key_bytes) {}

    /** Its bytes. */
    [[nodiscard]] std::array<std::uint8_t, size> const& bytes() const noexcept { return bytes_; }

    /** Whether two keys hold the same bytes. */
    friend bool operator==(toy_jwk_key const&, toy_jwk_key const&) = default;

private:
    std::array<std::uint8_t, size> bytes_{};
};

/** The bytes of `first` followed by those of `second`. */
template <std::size_t FirstSize, std::size_t SecondSize>
constexpr std::array<std::uint8_t, FirstSize + SecondSize> joined(
    std::array<std::uint8_t, FirstSize> const& first,
    std::array<std::uint8_t, SecondSize> const& second) noexcept {
    std::array<std::uint8_t, FirstSize + SecondSize> both{};
    std::ranges::copy(second, std::ranges::copy(first, both.begin()).out);
    return both;
}

/** Writes `prefix` then `body` at the start of `output`, or nothing when it is too short. */
inline codecs::result<std::size_t> write_toy(std::span<std::uint8_t const> prefix,
                                             std::span<std::uint8_t const> body,
                                             std::span<std::uint8_t> output) noexcept {
    std::size_t const total = prefix.size() + body.size();
    if (output.size() < total) {
        return codecs::error::output_too_small;
    }
    std::ranges::copy(body, std::ranges::copy(prefix, output.begin()).out);
    return total;
}

/**
 * Where the toy key pair's pkcs8 decode last read its input: the DER buffer of the in-place PEM
 * decode, which a test finds again in secure's wipe record.
 */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the test's record
inline std::uint8_t const* toy_pkcs8_decoded_from = nullptr;

/** Whether `input` is `prefix` followed by `body_size` bytes. */
inline bool toy_layout(std::span<std::uint8_t const> input, std::span<std::uint8_t const> prefix,
                       std::size_t body_size) noexcept {
    return input.size() == prefix.size() + body_size &&
           std::ranges::equal(input.first(prefix.size()), prefix);
}

}  // namespace webcpp::crypto::test

namespace webcpp::crypto::detail {

/** The toy key has raw, spki and pem(spki). */
template <>
struct formats_of<test::toy_key> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pem_t<formats::spki_t<>>>;
};

/** The JWK's toy key borrows Ed25519's curve id. */
template <>
inline constexpr curve_id curve_of_v<test::toy_jwk_key> = curve_id::ed25519;

/** The JWK's toy key has the toy key's formats and the stand-in. */
template <>
struct formats_of<test::toy_jwk_key> {
    /** Its formats. */
    using type = test::appended<formats_of_t<test::toy_key>, test::stand_in_text_t>::type;
};

/** The toy key pair has raw, pkcs8 and pem(pkcs8). */
template <>
struct formats_of<test::toy_keypair> {
    /** Its formats. */
    using type =
        codecs::format_list<formats::raw_t<>, formats::pkcs8_t, formats::pem_t<formats::pkcs8_t>>;
};

/** The toy signature has raw. */
template <>
struct formats_of<test::toy_signature> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>>;
};

/** The toy point has raw, and raw(xonly) to encode only. */
template <>
struct formats_of<test::toy_point> {
    /** Its formats. */
    using type = codecs::format_list<formats::raw_t<>>;
};

/** The toy point's raw takes its default form and the x-only one. */
template <>
struct forms_of<formats::raw_t<>, test::toy_point> {
    /** Its forms. */
    using type = form_list<formats::default_form_t, formats::xonly_t>;
};

/** An x-only point does not decode into the toy point: the reason of decoding alone. */
template <>
inline constexpr refusal_reason
    decode_refusal_reason_v<formats::raw_t<formats::xonly_t>, test::toy_point> =
        refusal_reason::xonly_into_public_key;

/** The toy signature has no DER form, as Ed25519's: the reason of both directions. */
template <>
inline constexpr refusal_reason refusal_reason_v<formats::der_t, test::toy_signature> =
    refusal_reason::no_der_ed25519_bip340;

/** The toy key pair's pkcs8 decodes a "version 2" longer than its encoding. */
template <>
inline constexpr bool bounds_may_differ_v<formats::pkcs8_t, test::toy_keypair> = true;

}  // namespace webcpp::crypto::detail

namespace webcpp::codecs {

/** The toy key's raw: its 8 bytes. */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::test::toy_key> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 8;
    static constexpr std::size_t max_decode_input_size = 8;

    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::test::toy_key const& /*key*/) noexcept {
        return 8;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    crypto::test::toy_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::test::write_toy({}, key.bytes(), output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_key> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        if (!crypto::test::toy_layout(input_bytes, {}, crypto::test::toy_key::size)) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::test::toy_key::size> key_bytes{};
        std::ranges::copy(input_bytes, key_bytes.begin());
        return crypto::test::toy_key{key_bytes};
    }
};

/** The toy key's spki: the prefix 30 0a 30 00, then its 8 bytes. */
template <>
struct value_codec<crypto::formats::spki_t<>, crypto::test::toy_key> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 12;
    static constexpr std::size_t max_decode_input_size = 12;

    static std::size_t encoded_size(crypto::formats::spki_t<> const& /*format*/,
                                    crypto::test::toy_key const& /*key*/) noexcept {
        return 12;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::spki_t<> const& /*format*/,
                                                    crypto::test::toy_key const& key,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::test::write_toy(crypto::test::toy_spki_prefix, key.bytes(), output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_key> decode(
        crypto::formats::spki_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        if (!crypto::test::toy_layout(input_bytes, crypto::test::toy_spki_prefix,
                                      crypto::test::toy_key::size)) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::test::toy_key::size> key_bytes{};
        std::ranges::copy(input_bytes.subspan(crypto::test::toy_spki_prefix.size()),
                          key_bytes.begin());
        return crypto::test::toy_key{key_bytes};
    }
};

/** The toy key pair's raw: its 8 secret bytes. */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::test::toy_keypair> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr bool secret = true;
    static constexpr std::size_t max_encoded_size = 8;
    static constexpr std::size_t max_decode_input_size = 8;

    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::test::toy_keypair const& /*key_pair*/) noexcept {
        return 8;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    crypto::test::toy_keypair const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope{true};
        if (!key_pair.valid()) {
            return crypto::error::invalid_state;
        }
        return crypto::test::write_toy({}, key_pair.secret(), output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_keypair> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope{true};
        if (!crypto::test::toy_layout(input_bytes, {}, crypto::test::toy_keypair::size)) {
            return crypto::error::invalid_encoding;
        }
        return crypto::test::toy_keypair::from_secret(
            input_bytes.first<crypto::test::toy_keypair::size>());
    }
};

/**
 * The toy key pair's pkcs8: the prefix 30 0a 02 00, then its 8 secret bytes; its decode also takes
 * the "version 2" of 16 bytes.
 */
template <>
struct value_codec<crypto::formats::pkcs8_t, crypto::test::toy_keypair> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr bool secret = true;
    static constexpr std::size_t max_encoded_size = 12;
    static constexpr std::size_t max_decode_input_size = 16;

    static std::size_t encoded_size(crypto::formats::pkcs8_t const& /*format*/,
                                    crypto::test::toy_keypair const& /*key_pair*/) noexcept {
        return 12;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::pkcs8_t const& /*format*/,
                                                    crypto::test::toy_keypair const& key_pair,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        secure::timing_guard const timing_scope{true};
        if (!key_pair.valid()) {
            return crypto::error::invalid_state;
        }
        return crypto::test::write_toy(crypto::test::toy_pkcs8_prefix, key_pair.secret(),
                                       output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_keypair> decode(
        crypto::formats::pkcs8_t const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        secure::timing_guard const timing_scope{true};
        crypto::test::toy_pkcs8_decoded_from = input_bytes.data();
        constexpr std::size_t secret_offset = crypto::test::toy_pkcs8_prefix.size();
        constexpr std::size_t secret_size = crypto::test::toy_keypair::size;
        if (crypto::test::toy_layout(input_bytes, crypto::test::toy_pkcs8_prefix, secret_size)) {
            return crypto::test::toy_keypair::from_secret(
                input_bytes.subspan<secret_offset, secret_size>());
        }
        constexpr std::size_t tail_offset = secret_offset + secret_size;
        constexpr std::size_t repeated_offset =
            tail_offset + crypto::test::toy_pkcs8_v2_tail.size();
        if (crypto::test::toy_layout(input_bytes, crypto::test::toy_pkcs8_v2_prefix,
                                     secret_size + crypto::test::toy_pkcs8_v2_tail.size() + 2) &&
            std::ranges::equal(
                input_bytes.subspan(tail_offset, crypto::test::toy_pkcs8_v2_tail.size()),
                crypto::test::toy_pkcs8_v2_tail) &&
            secure::constant_time_equal(input_bytes.subspan<repeated_offset, 2>(),
                                        input_bytes.subspan<secret_offset, 2>())) {
            return crypto::test::toy_keypair::from_secret(
                input_bytes.subspan<secret_offset, secret_size>());
        }
        return crypto::error::invalid_encoding;
    }
};

/** The toy point's raw: its 8 bytes. */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::test::toy_point> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 8;
    static constexpr std::size_t max_decode_input_size = 8;

    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::test::toy_point const& /*point*/) noexcept {
        return 8;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    crypto::test::toy_point const& point,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::test::write_toy({}, point.bytes(), output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_point> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        if (!crypto::test::toy_layout(input_bytes, {}, crypto::test::toy_point::size)) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::test::toy_point::size> point_bytes{};
        std::ranges::copy(input_bytes, point_bytes.begin());
        return crypto::test::toy_point{point_bytes};
    }
};

/** The toy point's raw(xonly): its first 4 bytes, to encode only. */
template <>
struct value_codec<crypto::formats::raw_t<crypto::formats::xonly_t>, crypto::test::toy_point> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 4;

    static std::size_t encoded_size(
        crypto::formats::raw_t<crypto::formats::xonly_t> const& /*format*/,
        crypto::test::toy_point const& /*point*/) noexcept {
        return 4;
    }

    [[nodiscard]] static result<std::size_t> encode(
        crypto::formats::raw_t<crypto::formats::xonly_t> const& /*format*/,
        crypto::test::toy_point const& point, std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::test::write_toy({}, std::span(point.bytes()).first<4>(), output_bytes);
    }
};

/** The toy signature's raw: its 4 bytes. */
template <>
struct value_codec<crypto::formats::raw_t<>, crypto::test::toy_signature> {
    static constexpr output_kind output = output_kind::bytes;
    static constexpr std::size_t max_encoded_size = 4;
    static constexpr std::size_t max_decode_input_size = 4;

    static std::size_t encoded_size(crypto::formats::raw_t<> const& /*format*/,
                                    crypto::test::toy_signature const& /*signature*/) noexcept {
        return 4;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::formats::raw_t<> const& /*format*/,
                                                    crypto::test::toy_signature const& signature,
                                                    std::span<std::uint8_t> output_bytes) noexcept {
        return crypto::test::write_toy({}, signature.bytes(), output_bytes);
    }

    [[nodiscard]] static result<crypto::test::toy_signature> decode(
        crypto::formats::raw_t<> const& /*format*/,
        std::span<std::uint8_t const> input_bytes) noexcept {
        if (!crypto::test::toy_layout(input_bytes, {}, crypto::test::toy_signature::size)) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::test::toy_signature::size> signature_bytes{};
        std::ranges::copy(input_bytes, signature_bytes.begin());
        return crypto::test::toy_signature{signature_bytes};
    }
};

/** The stand-in text format of the JWK's toy key: its 8 bytes as 16 lower-case hexadecimal digits.
 */
template <>
struct value_codec<crypto::test::stand_in_text_t, crypto::test::toy_jwk_key> {
    static constexpr output_kind output = output_kind::text;
    static constexpr std::size_t max_encoded_size = 16;
    static constexpr std::size_t max_decode_input_size = 16;

    static std::size_t encoded_size(crypto::test::stand_in_text_t const& /*format*/,
                                    crypto::test::toy_jwk_key const& /*key*/) noexcept {
        return 16;
    }

    [[nodiscard]] static result<std::size_t> encode(crypto::test::stand_in_text_t const& /*format*/,
                                                    crypto::test::toy_jwk_key const& key,
                                                    std::span<char> output_text) noexcept {
        constexpr std::string_view digits = "0123456789abcdef";
        if (output_text.size() < 16) {
            return error::output_too_small;
        }
        for (std::size_t index = 0; index < crypto::test::toy_jwk_key::size; ++index) {
            unsigned const byte = key.bytes()[index];
            output_text[2 * index] = digits[byte >> 4U];
            output_text[(2 * index) + 1] = digits[byte & 0x0fU];
        }
        return std::size_t{16};
    }

    [[nodiscard]] static result<crypto::test::toy_jwk_key> decode(
        crypto::test::stand_in_text_t const& /*format*/, std::string_view input_text) noexcept {
        constexpr std::string_view digits = "0123456789abcdef";
        if (input_text.size() != 16) {
            return crypto::error::invalid_encoding;
        }
        std::array<std::uint8_t, crypto::test::toy_jwk_key::size> key_bytes{};
        for (std::size_t index = 0; index < input_text.size(); ++index) {
            std::size_t const digit = digits.find(input_text[index]);
            if (digit == std::string_view::npos) {
                return crypto::error::invalid_encoding;
            }
            std::size_t const high = key_bytes[index / 2];
            key_bytes[index / 2] = static_cast<std::uint8_t>((high << 4U) | digit);
        }
        return crypto::test::toy_jwk_key{key_bytes};
    }
};

}  // namespace webcpp::codecs

// Beside the formats_of declarations, as each curve's formats header does: every listed format is
// one of the library's, and each pair that decodes, a PEM's aside, states its decode bound, equal
// to max_encoded_size but where bounds_may_differ_v says otherwise.
static_assert(webcpp::crypto::detail::known_formats_v<
              webcpp::crypto::detail::formats_of_t<webcpp::crypto::test::toy_key>>);
static_assert(webcpp::crypto::detail::known_formats_v<
              webcpp::crypto::detail::formats_of_t<webcpp::crypto::test::toy_keypair>>);
static_assert(webcpp::crypto::detail::known_formats_v<
              webcpp::crypto::detail::formats_of_t<webcpp::crypto::test::toy_signature>>);
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::raw_t<>,
                                                   webcpp::crypto::test::toy_key>());
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::spki_t<>,
                                                   webcpp::crypto::test::toy_key>());
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::raw_t<>,
                                                   webcpp::crypto::test::toy_keypair>());
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::pkcs8_t,
                                                   webcpp::crypto::test::toy_keypair>());
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::raw_t<>,
                                                   webcpp::crypto::test::toy_signature>());
static_assert(webcpp::crypto::detail::known_formats_v<
              webcpp::crypto::detail::formats_of_t<webcpp::crypto::test::toy_point>>);
static_assert(webcpp::crypto::detail::check_bounds<webcpp::crypto::formats::raw_t<>,
                                                   webcpp::crypto::test::toy_point>());

#endif  // WEBCPP_TEST_CRYPTO_TOY_FORMATS_UNDECLARED

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_FORMATS_TOY_HPP
