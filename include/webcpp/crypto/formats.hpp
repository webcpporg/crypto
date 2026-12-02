// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The formats of keys and signatures, registered into webcpp::codecs (design D1, D2, D3 and D11):
 the format tags `formats::raw`, `formats::spki`, `formats::pkcs8` and `formats::der`, each a
 `codecs::format`; the point forms `formats::compressed`, `formats::uncompressed` and
 `formats::xonly`, which `raw(form)` and `spki(form)` take; `formats::pem(inner)`, codecs' armor
 over `spki` or `pkcs8` with the label of the inner format; the library's one list of formats,
 `detail::all_formats`, and the traits each value type declares its own with
 (`detail::formats_of`, `detail::forms_of`, `detail::curve_of_v`, the refusal reasons); the two
 bounds of a value codec, `formats::max_encoded_size` and `formats::max_decode_input_size`; and the
 verbs `crypto::encode` and `crypto::decode`, which check a pair of crypto's against the type's
 list and then call codecs' verbs, decoding a PEM in place; and the members `encode` and `decode`
 of every signature type (`detail::basic_signature`), which call the verbs.

 Each pair of a format and a type is a `codecs::value_codec` specialization in the type's curve's
 `curves/<curve>/formats.hpp`; this header includes no curve and no backend, and is the only one,
 with those, that includes a codecs header. A program may call `codecs::encode` and
 `codecs::decode<T>` with the same formats: it gets the same bytes and the same values, and
 codecs' generic diagnostic for a pair that does not exist.

 @see "Key formats: raw, SPKI, PKCS#8, DER and PEM", in the guide.
*/
#ifndef WEBCPP_CRYPTO_FORMATS_HPP
#define WEBCPP_CRYPTO_FORMATS_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/codecs.hpp>
#include <webcpp/codecs/armor.hpp>
#include <webcpp/crypto/detail/curve_of.hpp>
#include <webcpp/crypto/detail/format_members.hpp>
#include <webcpp/crypto/detail/signature.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/secure/erase_secret.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace webcpp::crypto {
namespace formats {

/**
 * The type of the default point form of `raw` and `spki`: the uncompressed point on every EC curve
 * (design D5), the key's only form on Ed25519 and X25519.
 *
 * Its explicit default constructor keeps `{}` from standing for a form.
 */
struct default_form_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit default_form_t() = default;
};

/**
 * The type of @ref compressed, the compressed point of an EC curve: a prefix byte and x.
 *
 * Its explicit default constructor keeps `{}` from standing for a form.
 */
struct compressed_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit compressed_t() = default;
};

/**
 * The type of @ref uncompressed, the uncompressed point of an EC curve, named: the default form
 * written out.
 *
 * Its explicit default constructor keeps `{}` from standing for a form.
 */
struct uncompressed_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit uncompressed_t() = default;
};

/**
 * The type of @ref xonly, BIP340's x-only point of secp256k1: x alone, 32 bytes.
 *
 * Its explicit default constructor keeps `{}` from standing for a form.
 */
struct xonly_t {
    /** Makes the tag; explicit, so that only its name makes one. */
    explicit xonly_t() = default;
};

/** The compressed point: `formats::raw(formats::compressed)`, `formats::spki(formats::compressed)`.
 */
inline constexpr compressed_t compressed{};

/** The uncompressed point, named: `formats::raw(formats::uncompressed)`. */
inline constexpr uncompressed_t uncompressed{};

/** The x-only point of secp256k1: `formats::raw(formats::xonly)`. */
inline constexpr xonly_t xonly{};

}  // namespace formats

namespace detail {

/**
 * Whether `Form` is one of the four point form types, `formats::default_form_t`,
 * `formats::compressed_t`, `formats::uncompressed_t` and `formats::xonly_t`.
 *
 * @tparam Form The type to check.
 */
template <class Form>
inline constexpr bool is_point_form_v = false;

/** The default form is a point form. */
template <>
inline constexpr bool is_point_form_v<formats::default_form_t> = true;

/** The compressed form is a point form. */
template <>
inline constexpr bool is_point_form_v<formats::compressed_t> = true;

/** The uncompressed form is a point form. */
template <>
inline constexpr bool is_point_form_v<formats::uncompressed_t> = true;

/** The x-only form is a point form. */
template <>
inline constexpr bool is_point_form_v<formats::xonly_t> = true;

}  // namespace detail

namespace formats {

/**
 * The type of @ref raw, a value's own bytes: a public key's point, a key pair's secret (its
 * `secret()`, and `from_secret` on decoding), a signature's bytes.
 *
 * `Form` is the point form of a public key of an EC curve, `default_form_t` (the uncompressed
 * point) unless a call to `raw` names another. Its name is `"raw"` whatever the form (design R25),
 * and its explicit default constructor keeps `{}` from standing for a format.
 *
 * @tparam Form The point form.
 */
template <class Form = default_form_t>
struct raw_t {
    /** The format's name, `codecs::format`'s. */
    static constexpr std::string_view name = "raw";

    /** Makes the tag; explicit, so that only its name makes one. */
    explicit raw_t() = default;

    /**
     * The format of the point form `form`: `formats::raw(formats::compressed)`.
     *
     * @tparam Other The point form's type.
     * @return The format of that form.
     */
    template <class Other>
        requires detail::is_point_form_v<Other>
    [[nodiscard]] constexpr raw_t<Other> operator()(Other /*form*/) const noexcept {
        return raw_t<Other>{};
    }
};

/**
 * The type of @ref spki, RFC 5280's SubjectPublicKeyInfo of a public key, in DER.
 *
 * `Form` is the point form of the key inside, `default_form_t` unless a call to `spki` names
 * `compressed` or `uncompressed`: an x-only key has no SPKI. Its name is `"spki"` whatever the
 * form, and its explicit default constructor keeps `{}` from standing for a format.
 *
 * @tparam Form The point form.
 */
template <class Form = default_form_t>
struct spki_t {
    /** The format's name, `codecs::format`'s. */
    static constexpr std::string_view name = "spki";

    /** Makes the tag; explicit, so that only its name makes one. */
    explicit spki_t() = default;

    /**
     * The format of the point form `form`: `formats::spki(formats::compressed)`.
     *
     * @tparam Other The point form's type, `compressed_t` or `uncompressed_t`.
     * @return The format of that form.
     */
    template <class Other>
        requires(detail::is_point_form_v<Other> && !std::is_same_v<Other, xonly_t>)
    [[nodiscard]] constexpr spki_t<Other> operator()(Other /*form*/) const noexcept {
        return spki_t<Other>{};
    }
};

/**
 * The type of @ref pkcs8, RFC 5208's and RFC 5958's PrivateKeyInfo of a key pair, in DER: a
 * private format, whose results are secret.
 *
 * Its explicit default constructor keeps `{}` from standing for a format.
 */
struct pkcs8_t {
    /** The format's name, `codecs::format`'s. */
    static constexpr std::string_view name = "pkcs8";

    /** Makes the tag; explicit, so that only its name makes one. */
    explicit pkcs8_t() = default;
};

/**
 * The type of @ref der, the DER of an ECDSA signature (RFC 3279's `Ecdsa-Sig-Value`).
 *
 * Its explicit default constructor keeps `{}` from standing for a format.
 */
struct der_t {
    /** The format's name, `codecs::format`'s. */
    static constexpr std::string_view name = "der";

    /** Makes the tag; explicit, so that only its name makes one. */
    explicit der_t() = default;
};

/** A value's own bytes, the uncompressed point for an EC public key. */
inline constexpr raw_t<> raw{};

/** The SubjectPublicKeyInfo of a public key, the uncompressed point inside for an EC key. */
inline constexpr spki_t<> spki{};

/** The PrivateKeyInfo of a key pair. */
inline constexpr pkcs8_t pkcs8{};

/** The DER of an ECDSA signature. */
inline constexpr der_t der{};

}  // namespace formats

namespace detail {

/**
 * The label of the PEM of `Inner`: `"PUBLIC KEY"` for every `formats::spki_t<Form>` and
 * `"PRIVATE KEY"` for `formats::pkcs8_t` (RFC 7468); empty for any other, which `pem` refuses.
 *
 * @tparam Inner The format inside the armor.
 */
template <class Inner>
inline constexpr std::string_view pem_label_v{};

/** An SPKI's armor is labelled `PUBLIC KEY`, whatever its point form. */
template <class Form>
inline constexpr std::string_view pem_label_v<formats::spki_t<Form>> = "PUBLIC KEY";

/** A PKCS#8's armor is labelled `PRIVATE KEY`. */
template <>
inline constexpr std::string_view pem_label_v<formats::pkcs8_t> = "PRIVATE KEY";

/**
 * Whether `pem` takes `Inner`: an `formats::spki_t<Form>` or `formats::pkcs8_t`, the DER formats
 * of a key.
 *
 * @tparam Inner The format inside the armor.
 */
template <class Inner>
inline constexpr bool is_pem_inner_v = false;

/** An SPKI goes inside an armor, whatever its point form. */
template <class Form>
inline constexpr bool is_pem_inner_v<formats::spki_t<Form>> = true;

/** A PKCS#8 goes inside an armor. */
template <>
inline constexpr bool is_pem_inner_v<formats::pkcs8_t> = true;

}  // namespace detail

namespace formats {

/**
 * The type of `formats::pem(inner)`: codecs' armor over `Inner` (design R23).
 *
 * The armor is configured with `Inner`'s label. The links are the chain's members `outer`, the
 * armor, and `inner`.
 *
 * @tparam Inner The DER format inside the armor, `spki_t<Form>` or `pkcs8_t`.
 */
template <class Inner>
using pem_t = codecs::over<codecs::formats::armor_t, Inner>;

/**
 * The type of @ref pem, which makes the PEM format of a DER format of a key.
 *
 * Its explicit default constructor keeps `{}` from standing for it.
 */
struct pem_builder_t {
    /** Makes the builder; explicit, so that only its name makes one. */
    explicit pem_builder_t() = default;

    /**
     * The PEM of `inner`: codecs' `formats::armor` with `inner`'s label over `inner`.
     *
     * The label is `PUBLIC KEY` for `spki` (any point form) and `PRIVATE KEY` for `pkcs8`: no
     * function of crypto takes a label from its caller. Any other `inner`, `raw` or `der`, stops
     * the build.
     *
     * @tparam Inner The inner format's type.
     * @param inner The inner format.
     * @return The PEM format.
     */
    template <class Inner>
    [[nodiscard]] constexpr pem_t<Inner> operator()(Inner inner) const noexcept {
        static_assert(detail::is_pem_inner_v<Inner>,
                      "webcpp::crypto: PEM carries a DER key: pem(formats::spki) or "
                      "pem(formats::pkcs8)");
        if constexpr (detail::is_pem_inner_v<Inner>) {
            return pem_t<Inner>{codecs::formats::armor(detail::pem_label_v<Inner>), inner};
        } else {
            return pem_t<Inner>{codecs::formats::armor, inner};
        }
    }
};

/**
 * RFC 7468's PEM of a DER format of a key: `formats::pem(formats::spki)` and
 * `formats::pem(formats::pkcs8)`, text.
 */
inline constexpr pem_builder_t pem{};

/**
 * The longest encoding the value codec of `Format` and `T` writes: the capacity of the default
 * result of `crypto::encode(format, value)` (design R20).
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr std::size_t max_encoded_size = codecs::value_codec<Format, T>::max_encoded_size;

/**
 * The decode bound of the value codec of `Format` and `T`: the longest encoded input its decode
 * accepts (owner decision 23, design R37).
 *
 * It sizes the in-place decode of the pair's PEM, and equals @ref max_encoded_size for every pair
 * of crypto's until a change rules otherwise.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr std::size_t max_decode_input_size =
    codecs::value_codec<Format, T>::max_decode_input_size;

}  // namespace formats

namespace detail {

/**
 * A list of formats: crypto's own, `all_formats`, and each value type's, `formats_of`.
 *
 * @tparam Formats The formats, each a format of the base form.
 */
template <class... Formats>
struct format_list {};

/**
 * The library's one list of formats (design D1): the formats of keys and signatures, each of its
 * base form, from which `is_format_v`, the check of every pair, the tests and the guide's table
 * derive. A later format (JWK) is one more entry.
 */
using all_formats =
    format_list<formats::raw_t<>, formats::spki_t<>, formats::pkcs8_t, formats::der_t,
                formats::pem_t<formats::spki_t<>>, formats::pem_t<formats::pkcs8_t>>;

/**
 * A list of point forms: the ones a value type accepts for a format, `forms_of`.
 *
 * @tparam Forms The point forms.
 */
template <class... Forms>
struct form_list {};

/**
 * Whether `Item` is one of a `format_list`'s formats or a `form_list`'s forms.
 *
 * @tparam Item The type to look for.
 * @tparam List The list.
 */
template <class Item, class List>
inline constexpr bool in_list_v = false;

/** A format is in a list of formats when it is one of them. */
template <class Item, class... Formats>
inline constexpr bool in_list_v<Item, format_list<Formats...>> =
    (std::is_same_v<Item, Formats> || ...);

/** A form is in a list of forms when it is one of them. */
template <class Item, class... Forms>
inline constexpr bool in_list_v<Item, form_list<Forms...>> = (std::is_same_v<Item, Forms> || ...);

/**
 * The base form of `Format`, as the lists hold it: `raw_t<Form>` is `raw_t<>`, `spki_t<Form>` is
 * `spki_t<>`, `pem_t<spki_t<Form>>` is `pem_t<spki_t<>>`; any other format is itself.
 *
 * @tparam Format The format's type.
 */
template <class Format>
struct base_format {
    /** The format itself. */
    using type = Format;
};

/** `raw` of any point form is `raw`. */
template <class Form>
struct base_format<formats::raw_t<Form>> {
    /** The default form. */
    using type = formats::raw_t<>;
};

/** `spki` of any point form is `spki`. */
template <class Form>
struct base_format<formats::spki_t<Form>> {
    /** The default form. */
    using type = formats::spki_t<>;
};

/** The PEM of a format is the PEM of its base form. */
template <class Inner>
struct base_format<formats::pem_t<Inner>> {
    /** The PEM of the inner format's base form. */
    using type = formats::pem_t<typename base_format<Inner>::type>;
};

/**
 * The base form of `Format`.
 *
 * @tparam Format The format's type.
 */
template <class Format>
using base_format_t = base_format<Format>::type;

/**
 * The point form `Format` names: `Form` for `raw_t<Form>` and `spki_t<Form>`, the inner format's
 * for a PEM, `formats::default_form_t` for any other.
 *
 * @tparam Format The format's type.
 */
template <class Format>
struct point_form_of {
    /** A format without forms has the default. */
    using type = formats::default_form_t;
};

/** `raw`'s form. */
template <class Form>
struct point_form_of<formats::raw_t<Form>> {
    /** The form it names. */
    using type = Form;
};

/** `spki`'s form. */
template <class Form>
struct point_form_of<formats::spki_t<Form>> {
    /** The form it names. */
    using type = Form;
};

/** A PEM's form is its inner format's. */
template <class Inner>
struct point_form_of<formats::pem_t<Inner>> {
    /** The inner format's form. */
    using type = point_form_of<Inner>::type;
};

/**
 * The format whose `forms_of` lists the point forms `Format` may name: a PEM's inner format's base
 * form, `Format`'s base form otherwise, so that `pem(spki(compressed))` is accepted exactly where
 * `spki(compressed)` is.
 *
 * @tparam Format The format's type.
 */
template <class Format>
struct form_owner {
    /** The base form. */
    using type = base_format_t<Format>;
};

/** A PEM's forms are its inner format's. */
template <class Inner>
struct form_owner<formats::pem_t<Inner>> {
    /** The inner format's base form. */
    using type = base_format_t<Inner>;
};

/**
 * Whether `Format` is one of crypto's formats: its base form is in `all_formats`.
 *
 * @tparam Format The format's type.
 */
template <class Format>
inline constexpr bool is_format_v = in_list_v<base_format_t<Format>, all_formats>;

/**
 * Whether every format of `List` is one of `all_formats`: what a curve's formats header asserts
 * beside each `formats_of` it declares (design D1).
 *
 * @tparam List A `format_list`.
 */
template <class List>
inline constexpr bool known_formats_v = false;

/** A list of formats is known when each of its formats is in `all_formats`. */
template <class... Formats>
inline constexpr bool known_formats_v<format_list<Formats...>> =
    (in_list_v<Formats, all_formats> && ...);

/**
 * The formats a value type of crypto's has: a `format_list` of formats of `all_formats`, declared
 * by the type's curve's `formats.hpp`, in one place beside its value codecs; `void` for a type
 * whose formats header is not included.
 *
 * @tparam T The value's type.
 */
template <class T>
struct formats_of {
    /** No formats declared. */
    using type = void;
};

/**
 * The formats `T` has, or `void`.
 *
 * @tparam T The value's type.
 */
template <class T>
using formats_of_t = formats_of<T>::type;

/**
 * The point forms `T` accepts for `Format`, a base form of its list: the default form alone unless
 * the type's formats header specializes it.
 *
 * A specialization lists `formats::default_form_t` among its forms: a format named without a
 * point form names it, and every pair of design D4 has its default form (the uncompressed point,
 * or the x-only key's own 32 bytes). The verbs' check stops the build on a list without it, before
 * the type's list is read.
 *
 * @tparam Format The base form of a format.
 * @tparam T The value's type.
 */
template <class Format, class T>
struct forms_of {
    /** The default form alone. */
    using type = form_list<formats::default_form_t>;
};

/**
 * The point forms `T` accepts for `Format`.
 *
 * @tparam Format The base form of a format.
 * @tparam T The value's type.
 */
template <class Format, class T>
using forms_of_t = forms_of<Format, T>::type;

/**
 * Whether the value type `T`, whose formats are `List`, refuses `Format`: the base form of
 * `Format` is not in `List`, or the point form it names is not in `forms_of`. Its template
 * arguments, the type's list among them, are what a compiler prints in the failed requirement of
 * crypto's check (design D3); false for a type that declares no list.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 * @tparam List The type's `format_list`.
 */
template <class Format, class T, class List>
inline constexpr bool format_refused = false;

/** Refused when the base form is not listed, or the point form is not accepted. */
template <class Format, class T, class... Formats>
inline constexpr bool format_refused<Format, T, format_list<Formats...>> =
    !in_list_v<base_format_t<Format>, format_list<Formats...>> ||
    !in_list_v<typename point_form_of<Format>::type,
               forms_of_t<typename form_owner<Format>::type, T>>;

/**
 * Whether `T`'s formats are declared: its curve's formats header is included.
 *
 * @tparam T The value's type.
 */
template <class T>
inline constexpr bool formats_declared_v = !std::is_void_v<formats_of_t<T>>;

/**
 * A pair's own reason for its refusal, which adds a fixed sentence to crypto's check (design D3).
 */
enum class refusal_reason : unsigned char {
    /** No reason of its own: the type's list says it. */
    none,
    /** `der` of an Ed25519 or BIP340 signature, which has no DER form. */
    no_der_ed25519_bip340,
    /** `der` of a recoverable signature, which has no DER form. */
    no_der_recoverable,
    /** `raw(xonly)` decoded into a `curves::secp256k1::public_key`. */
    xonly_into_public_key,
    /** A private format of a key pair whose secret lives in WebCrypto. */
    private_on_asynchronous,
};

/**
 * The reason a curve gives for refusing `Format` on `T` in both directions; `none` unless the
 * curve's formats header specializes it.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr refusal_reason refusal_reason_v = refusal_reason::none;

/**
 * The reason a curve gives for refusing `Format` on `T` when decoding alone, consulted by
 * `crypto::decode` before `refusal_reason_v` (an encode-only pair, as `raw(xonly)` of a
 * `curves::secp256k1::public_key`); `none` unless the curve's formats header specializes it.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr refusal_reason decode_refusal_reason_v = refusal_reason::none;

/**
 * Whether a change has ruled that the decode bound of the value codec of `Format` and `T` may
 * differ from its `max_encoded_size`: false for every pair of this library.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr bool bounds_may_differ_v = false;

/**
 * Stops the build when the value codec of `Format` and `T`, one of crypto's that decodes, states no
 * decode bound, or states one other than its `max_encoded_size` where no change has ruled that
 * they differ (design R37). A curve's formats header calls it beside its `formats_of`, once per
 * pair of the list that decodes and is not a PEM, whose bound is its inner format's.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 * @return True, for the `static_assert` that calls it.
 */
template <class Format, class T>
consteval bool check_bounds() noexcept {
    static_assert(
        requires { codecs::value_codec<Format, T>::max_decode_input_size; },
        "webcpp::crypto: a value codec that decodes states max_decode_input_size, its "
        "decode bound");
    if constexpr (requires { codecs::value_codec<Format, T>::max_decode_input_size; }) {
        static_assert(
            webcpp::crypto::detail::bounds_may_differ_v<Format, T> ||
                formats::max_decode_input_size<Format, T> == formats::max_encoded_size<Format, T>,
            "webcpp::crypto: the decode bound equals max_encoded_size until a change "
            "rules otherwise");
    }
    return true;
}

/**
 * Writes `bytes` at the start of `output_bytes`, or nothing when it is too short: the encode of a
 * value codec whose encoding is bytes the value already holds (a key's, a signature's).
 *
 * @param bytes What is written.
 * @param output_bytes The caller's output.
 * @return The size written; `codecs::error::output_too_small`, with nothing written.
 */
[[nodiscard]] inline codecs::result<std::size_t> write_encoding(
    std::span<std::uint8_t const> bytes, std::span<std::uint8_t> output_bytes) noexcept {
    if (output_bytes.size() < bytes.size()) {
        return codecs::error::output_too_small;
    }
    std::ranges::copy(bytes, output_bytes.begin());
    return bytes.size();
}

/**
 * Whether the value codec of `Format` and `Value` is secret: it states `secret`, and it is true.
 * The member is optional in codecs' contract, and absent from a public value codec.
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 */
template <class Format, class Value>
inline constexpr bool value_codec_secret_v =
    requires { requires static_cast<bool>(codecs::value_codec<Format, Value>::secret); };

/**
 * Whether crypto checks a call of `Format` on `Value`: `Value` is a type of crypto's and `Format`
 * a format of crypto's. Any other pair is codecs' to check.
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 */
template <class Format, class Value>
inline constexpr bool checked_by_crypto_v =
    curve_of_v<Value> != curve_id::none && is_format_v<Format>;

/**
 * Whether `T`'s `forms_of` for `Format` lists `formats::default_form_t`, as every specialization
 * must (a format named without a point form names it).
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr bool default_form_listed_v =
    in_list_v<formats::default_form_t, forms_of_t<typename form_owner<Format>::type, T>>;

/**
 * Whether the pair passes crypto's check, in the direction `Decoding` says: always for a pair
 * crypto does not check; else the type's formats are declared, the pair has no reason of its own,
 * its list holds the format and its form, and codecs converts it.
 *
 * @tparam Decoding Whether the call decodes.
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 * @return Whether the call may proceed to codecs.
 */
template <bool Decoding, class Format, class Value>
consteval bool pair_accepted() noexcept {
    if constexpr (!checked_by_crypto_v<Format, Value>) {
        return true;
    } else if constexpr (Decoding) {
        return formats_declared_v<Value> && default_form_listed_v<Format, Value> &&
               decode_refusal_reason_v<Format, Value> == refusal_reason::none &&
               refusal_reason_v<Format, Value> == refusal_reason::none &&
               !format_refused<Format, Value, formats_of_t<Value>> &&
               codecs::decodable<Value, Format>;
    } else {
        return formats_declared_v<Value> && default_form_listed_v<Format, Value> &&
               refusal_reason_v<Format, Value> == refusal_reason::none &&
               !format_refused<Format, Value, formats_of_t<Value>> &&
               codecs::encodable<Value, Format>;
    }
}

/**
 * Stops the build with the sentence of `Reason` (design D3).
 *
 * @tparam Reason The pair's reason, not `none`.
 */
template <refusal_reason Reason>
constexpr void refuse_for_reason() noexcept {
    static_assert(Reason != refusal_reason::no_der_ed25519_bip340,
                  "webcpp::crypto: Ed25519 and BIP340 signatures have no DER form; their 64 bytes "
                  "are the signature");
    static_assert(Reason != refusal_reason::no_der_recoverable,
                  "webcpp::crypto: a recoverable signature has no DER form");
    static_assert(Reason != refusal_reason::xonly_into_public_key,
                  "webcpp::crypto: an x-only key decodes into "
                  "curves::secp256k1::xonly_public_key");
    static_assert(Reason != refusal_reason::private_on_asynchronous,
                  "webcpp::crypto: this key pair's secret lives in WebCrypto: export it with "
                  "WebCrypto's exportKey, which this backend does not offer synchronously");
}

/**
 * Stops the build for a pair `pair_accepted` refuses, with the first of crypto's sentences that
 * applies (design D3): the formats header to include; a `forms_of` without the default form; the
 * pair's own reason; that the type has no such format, the type's list printed in the failed
 * requirement; or that codecs does not convert the pair in this direction.
 *
 * @tparam Decoding Whether the call decodes.
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 */
template <bool Decoding, class Format, class Value>
constexpr void refuse_pair() noexcept {
    if constexpr (!formats_declared_v<Value>) {
        static_assert(curve_of_v<Value> != curve_id::ed25519 || formats_declared_v<Value>,
                      "webcpp::crypto: include <webcpp/crypto/curves/ed25519/formats.hpp> to "
                      "encode or decode this type");
        static_assert(curve_of_v<Value> != curve_id::x25519 || formats_declared_v<Value>,
                      "webcpp::crypto: include <webcpp/crypto/curves/x25519/formats.hpp> to "
                      "encode or decode this type");
        static_assert(curve_of_v<Value> != curve_id::p256 || formats_declared_v<Value>,
                      "webcpp::crypto: include <webcpp/crypto/curves/p256/formats.hpp> to encode "
                      "or decode this type");
        static_assert(curve_of_v<Value> != curve_id::secp256k1 || formats_declared_v<Value>,
                      "webcpp::crypto: include <webcpp/crypto/curves/secp256k1/formats.hpp> to "
                      "encode or decode this type");
    } else if constexpr (!default_form_listed_v<Format, Value>) {
        static_assert(default_form_listed_v<Format, Value>,
                      "webcpp::crypto: a forms_of specialization lists formats::default_form_t, "
                      "the form of a format named without one");
    } else if constexpr (Decoding &&
                         decode_refusal_reason_v<Format, Value> != refusal_reason::none) {
        refuse_for_reason<decode_refusal_reason_v<Format, Value>>();
    } else if constexpr (refusal_reason_v<Format, Value> != refusal_reason::none) {
        refuse_for_reason<refusal_reason_v<Format, Value>>();
    } else if constexpr (format_refused<Format, Value, formats_of_t<Value>>) {
        // Qualified, so that the failed requirement names the trait and the type's list.
        static_assert(!webcpp::crypto::detail::format_refused<Format, Value, formats_of_t<Value>>,
                      "webcpp::crypto: this type has no such format; the formats it has are the "
                      "format_list named in this assertion");
    } else if constexpr (Decoding) {
        static_assert(codecs::decodable<Value, Format>,
                      "webcpp::crypto: this type lists the format, and no codecs::value_codec of "
                      "the pair decodes it");
    } else {
        static_assert(codecs::encodable<Value, Format>,
                      "webcpp::crypto: this type lists the format, and no codecs::value_codec of "
                      "the pair encodes it");
    }
}

/**
 * Whether `crypto::encode` of the pair, with `Rest`, cannot throw: codecs' verb's own answer for a
 * pair that passes the check (a pair of crypto's is `noexcept`).
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 * @tparam Rest The output or the token, if any.
 * @return Whether the call is `noexcept`.
 */
template <class Format, class Value, class... Rest>
consteval bool encode_is_noexcept() {
    if constexpr (pair_accepted<false, Format, Value>()) {
        return noexcept(codecs::encode(std::declval<Format const&>(), std::declval<Value const&>(),
                                       std::declval<Rest>()...));
    } else {
        return true;
    }
}

/**
 * The inner format of a PEM format, `type`; none for another format.
 *
 * @tparam Format The format's type.
 */
template <class Format>
struct pem_inner {};

/** The inner link of a PEM. */
template <class Inner>
struct pem_inner<formats::pem_t<Inner>> {
    /** The DER format inside the armor. */
    using type = Inner;
};

/**
 * Whether a call of `Format` on `Value` runs with the inner format's fixed label (owner decision
 * 1, "the label can never be wrong"): `Format` is a PEM and the pair is crypto's. A hand-built
 * `formats::pem_t` whose armor holds another label, or none, encodes and decodes with
 * `pem_label_v<Inner>` all the same; any other pair keeps its own armor.
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 */
template <class Format, class Value>
inline constexpr bool fixes_pem_label_v = false;

/** A PEM of crypto's pair has its inner format's label. */
template <class Inner, class Value>
inline constexpr bool fixes_pem_label_v<formats::pem_t<Inner>, Value> =
    checked_by_crypto_v<formats::pem_t<Inner>, Value>;

/**
 * The armor a PEM call of `Value` in `format` runs: codecs' armor with `pem_label_v<Inner>` for a
 * pair of crypto's (`fixes_pem_label_v`), whatever armor `format` holds; `format`'s own for any
 * other pair.
 *
 * @tparam Value The value's type.
 * @tparam Inner The DER format inside the armor.
 * @param format The PEM format.
 * @return The armor.
 */
template <class Value, class Inner>
[[nodiscard]] constexpr codecs::formats::armor_t pem_armor_of(
    formats::pem_t<Inner> const& format) noexcept {
    if constexpr (fixes_pem_label_v<formats::pem_t<Inner>, Value>) {
        return codecs::formats::armor(pem_label_v<Inner>);
    } else {
        return format.outer;
    }
}

/**
 * Whether `Text` is a text a PEM decodes from, as codecs takes one: a type that converts to
 * `std::string_view`, or a contiguous sized range of `char` (`std::span<char const>`,
 * `std::vector<char>`).
 *
 * @tparam Text The input's type.
 */
template <class Text>
concept pem_text =
    std::is_convertible_v<Text const&, std::string_view> ||
    (std::ranges::contiguous_range<Text const> && std::ranges::sized_range<Text const> &&
     std::is_same_v<std::ranges::range_value_t<Text const>, char>);

/**
 * Whether the inner value codec of a PEM of `Value` states its decode bound, which sizes the
 * in-place decode (owner decision 23).
 *
 * @tparam Inner The PEM's inner format.
 * @tparam Value The value's type.
 */
template <class Inner, class Value>
inline constexpr bool states_decode_bound_v =
    requires { codecs::value_codec<Inner, Value>::max_decode_input_size; };

/**
 * Whether `crypto::decode<Value>(format, input)` decodes in place (design R24): `Format` is a PEM,
 * and either the pair is crypto's, which never goes to codecs' heap path (`decode_pem` stops the
 * build on an input that is no text or an inner pair without its decode bound), or `Input` is a
 * text and the inner value codec decodes bytes into `Value` and states its decode bound.
 *
 * @tparam Value The value's type.
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 */
template <class Value, class Format, class Input>
inline constexpr bool decodes_in_place_v = false;

/** A PEM of crypto's pair, or of a text whose inner value codec states its bound, is in place. */
template <class Value, class Inner, class Input>
inline constexpr bool decodes_in_place_v<Value, formats::pem_t<Inner>, Input> =
    checked_by_crypto_v<formats::pem_t<Inner>, Value> || requires {
        requires pem_text<Input>;
        requires codecs::decodable<Value, Inner>;
        requires codecs::value_codec<Inner, Value>::output == codecs::output_kind::bytes;
        requires codecs::value_codec<Inner, Value>::max_decode_input_size > 0;
    };

/**
 * Whether the in-place decode of a PEM in `Format` into a `Value` cannot throw: the armor's step
 * cannot, so it is as the inner value codec's decode of bytes, as codecs calls it; `noexcept` for
 * every pair of crypto's but a key pair whose decode allocates from a memory resource (secp256k1's
 * signing context).
 *
 * @tparam Value The value's type.
 * @tparam Format The PEM format's type, `formats::pem_t<Inner>`.
 * @return Whether the decode is `noexcept`.
 */
template <class Value, class Format>
consteval bool pem_decode_is_noexcept() {
    using inner_type = pem_inner<Format>::type;
    if constexpr (requires {
                      codecs::decode<Value>(std::declval<inner_type const&>(),
                                            std::declval<std::span<std::uint8_t const>>());
                  }) {
        return noexcept(codecs::decode<Value>(std::declval<inner_type const&>(),
                                              std::declval<std::span<std::uint8_t const>>()));
    } else {
        return true;
    }
}

/**
 * Whether `crypto::decode<Value>` of `Input` in `Format` cannot throw: the in-place PEM decode is
 * as its inner value codec's decode; any other is as codecs' verb, `noexcept` for every pair of
 * crypto's but a key pair whose decode allocates from a memory resource.
 *
 * @tparam Value The value's type.
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @return Whether the call is `noexcept`.
 */
template <class Value, class Format, class Input>
consteval bool decode_is_noexcept() {
    if constexpr (!pair_accepted<true, Format, Value>()) {
        return true;
    } else if constexpr (decodes_in_place_v<Value, Format, Input>) {
        return pem_decode_is_noexcept<Value, Format>();
    } else {
        return noexcept(
            codecs::decode<Value>(std::declval<Format const&>(), std::declval<Input const&>()));
    }
}

/**
 * The text of `text` as a `std::string_view`: its conversion, or its characters.
 *
 * @tparam Text A `pem_text`.
 * @param text The text.
 * @return A view of its characters.
 */
template <pem_text Text>
[[nodiscard]] std::string_view pem_text_view(Text const& text) noexcept {
    if constexpr (std::is_convertible_v<Text const&, std::string_view>) {
        return text;
    } else {
        return {std::ranges::data(text), std::ranges::size(text)};
    }
}

/**
 * The two steps of the in-place PEM decode into `der`: the armor through codecs' buffer form, then
 * `inner_decode` over the bytes it wrote. A payload longer than `der` is crypto's
 * `invalid_encoding`; every other error of either step is returned unchanged.
 *
 * @tparam Value The value's type.
 * @tparam InnerDecode The inner step's type.
 * @param armor The armor, `pem_armor_of`'s.
 * @param text The PEM text.
 * @param der The buffer of the inner format's decode bound.
 * @param inner_decode The inner step: the value of the DER's bytes, or the error.
 * @return The value, or the error.
 */
template <class Value, class InnerDecode>
[[nodiscard]] codecs::result<Value> decode_pem_into(
    codecs::formats::armor_t const& armor, std::string_view text, std::span<std::uint8_t> der,
    InnerDecode const&
        inner_decode) noexcept(noexcept(inner_decode(std::span<std::uint8_t const>{}))) {
    codecs::result<std::size_t> const written = codecs::decode(armor, text, der);
    if (!written) {
        if (written.error() == codecs::error::output_too_small) {
            return error::invalid_encoding;
        }
        return written.error();
    }
    // Read unchecked: the error was returned above.
    return inner_decode(std::span<std::uint8_t const>(der.first(written.unsafe_value())));
}

/**
 * The stack buffer of the in-place PEM decode, wiped by `secure::erase_secret` when it goes, on
 * every path, when the decode is secret.
 *
 * @tparam Size The inner format's decode bound.
 * @tparam Secret Whether the decode is secret.
 */
template <std::size_t Size, bool Secret>
struct pem_buffer {
    /** The DER the armor writes. */
    std::array<std::uint8_t, Size> bytes{};

    /** Zeroed bytes. */
    pem_buffer() = default;
    /** Not copied: the bytes stay in one place, where they are wiped. */
    pem_buffer(pem_buffer const&) = delete;
    /** Not copied. */
    pem_buffer& operator=(pem_buffer const&) = delete;
    /** Not moved: the bytes stay in one place, where they are wiped. */
    pem_buffer(pem_buffer&&) = delete;
    /** Not moved. */
    pem_buffer& operator=(pem_buffer&&) = delete;

    /** Wipes the bytes of a secret decode. */
    ~pem_buffer() {
        if constexpr (Secret) {
            secure::erase_secret(bytes);
        }
    }
};

/**
 * Decodes the PEM `text` into a `Value` in place (design R24), the inner step `inner_decode`: the
 * armor through codecs' buffer form into a stack buffer of the inner format's decode bound,
 * `max_decode_input_size` (owner decision 23), then `inner_decode` over the DER, allocating
 * nothing of its own. `decode_pem`'s inner step is the inner value codec, as codecs calls it; a
 * secp256k1 key pair's decode with a memory resource gives its own, which takes the key pair's
 * signing context from the caller's resource (design R2).
 *
 * `text` converts to a `std::string_view` or is a contiguous sized range of `char`, as codecs
 * takes a text; any other input, and an inner pair that states no decode bound, stop the build. A
 * payload longer than the buffer is crypto's `invalid_encoding`; the armor's errors are codecs',
 * unchanged, and come first, as `codecs::decode` gives them. When the inner value codec is secret,
 * or the value is (`codecs::is_secret_v`), the call holds `secure::timing_guard` and the buffer is
 * wiped by `secure::erase_secret` on every path, an exception's (a key pair's memory resource)
 * included.
 *
 * @tparam Value The value's type.
 * @tparam Format The PEM format's type, `formats::pem_t<Inner>`.
 * @tparam Text The text's type.
 * @tparam InnerDecode The inner step's type.
 * @param format The PEM format.
 * @param text The PEM text.
 * @param inner_decode The inner step: the value of the DER's bytes, or the error.
 * @return The value, or the error.
 */
template <class Value, class Format, class Text, class InnerDecode>
[[nodiscard]] codecs::result<Value>
decode_pem_with(Format const& format, Text const& text, InnerDecode const& inner_decode) noexcept(
    noexcept(inner_decode(std::span<std::uint8_t const>{}))) {
    using inner_type = pem_inner<Format>::type;
    constexpr bool secret = value_codec_secret_v<inner_type, Value> || codecs::is_secret_v<Value>;
    secure::timing_guard const timing_scope{secret};
    static_assert(pem_text<Text>,
                  "webcpp::crypto: a PEM decodes from a text: a std::string_view, or a contiguous "
                  "range of char");
    if constexpr (pem_text<Text>) {
        static_assert(states_decode_bound_v<inner_type, Value>,
                      "webcpp::crypto: a value codec that decodes states max_decode_input_size, "
                      "its decode bound");
        if constexpr (states_decode_bound_v<inner_type, Value>) {
            pem_buffer<formats::max_decode_input_size<inner_type, Value>, secret> der;
            return decode_pem_into<Value>(pem_armor_of<Value>(format), pem_text_view(text),
                                          std::span(der.bytes), inner_decode);
        } else {
            return error::invalid_encoding;
        }
    } else {
        return error::invalid_encoding;
    }
}

/**
 * Decodes the PEM `text` into a `Value` in place (design R24): `decode_pem_with` whose inner step
 * is the inner value codec, as `codecs::decode<Value>` calls it, holding `secure::timing_guard`
 * when the decode is secret, as `decode_pem_with` does.
 *
 * @tparam Value The value's type.
 * @tparam Format The PEM format's type, `formats::pem_t<Inner>`.
 * @tparam Text The text's type.
 * @param format The PEM format.
 * @param text The PEM text.
 * @return The value, or the error.
 */
template <class Value, class Format, class Text>
[[nodiscard]] codecs::result<Value> decode_pem(Format const& format, Text const& text) noexcept(
    pem_decode_is_noexcept<Value, Format>()) {
    using inner_type = pem_inner<Format>::type;
    // Its own guard first, as every function of crypto's that a secret decode enters.
    constexpr bool secret = value_codec_secret_v<inner_type, Value> || codecs::is_secret_v<Value>;
    secure::timing_guard const timing_scope{secret};
    return decode_pem_with<Value>(
        format, text,
        // Generic, so that its body is instantiated only where the armor's step reaches it.
        [&format](auto const der_bytes) noexcept(pem_decode_is_noexcept<Value, Format>())
            -> codecs::result<Value> { return codecs::decode<Value>(format.inner, der_bytes); });
}

}  // namespace detail

/**
 * Encodes `value` in `format`: checks the pair against crypto's list, then returns
 * `codecs::encode(format, value, rest...)` (design R18), codecs' default result (`bytes<N>`,
 * `text<N>`, `secret_bytes<N>`, `secret_text<N>`, `N` the value codec's `max_encoded_size`), the
 * result of a token of codecs' (`codecs::tokens::append_to(text)`), or, into a caller's
 * `std::span<std::uint8_t>` or `std::span<char>`, the size written.
 *
 * For a type of crypto's and a format of crypto's, the build stops when the type's curve's formats
 * header is not included, when the pair has a reason of its own (an Ed25519 signature has no DER
 * form), when the type's list lacks the format or its point form (the list printed in the failed
 * requirement), or when no value codec encodes the pair. A PEM of crypto's pair is written with
 * its inner format's label, `PUBLIC KEY` or `PRIVATE KEY`, whatever armor a hand-built
 * `formats::pem_t` holds. Any other pair is passed to codecs untouched. The span form refuses an
 * output shorter than the exact encoding with `codecs::error::output_too_small` and writes nothing
 * on any error (design R34).
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 * @tparam Rest The output or the token, if any.
 * @param format The format.
 * @param value The value.
 * @param rest Nothing, a token of codecs', or the caller's output.
 * @return The encoding, or the error.
 */
template <class Format, class Value, class... Rest>
[[nodiscard]] auto encode(Format const& format, Value const& value, Rest&&... rest) noexcept(
    detail::encode_is_noexcept<Format, Value, Rest...>()) {
    if constexpr (!detail::pair_accepted<false, Format, Value>()) {
        detail::refuse_pair<false, Format, Value>();
        return codecs::result<std::size_t>{std::size_t{0}};
    } else if constexpr (detail::fixes_pem_label_v<Format, Value>) {
        return codecs::encode(Format{detail::pem_armor_of<Value>(format), format.inner}, value,
                              std::forward<Rest>(rest)...);
    } else {
        return codecs::encode(format, value, std::forward<Rest>(rest)...);
    }
}

/**
 * Decodes `input` in `format` into a `Value`: checks the pair against crypto's list, as `encode`
 * does, then decodes a PEM text in place (design R24), and anything else with
 * `codecs::decode<Value>(format, input)` (design R18).
 *
 * `input` is a `std::span<std::uint8_t const>` (or any byte input) for a binary format and a
 * `std::string_view` (or any text) for a PEM, as the value codec's output kind says (design R4).
 * The PEM's armor is codecs': lines ended by a line feed or a carriage return and a line feed, the
 * last ending optional, nothing before BEGIN or after END; its errors are codecs'; a payload longer
 * than the inner format's decode bound is `crypto::error::invalid_encoding`. A PEM of crypto's pair
 * is always decoded in place, never on codecs' heap path, and read with its inner format's label,
 * whatever armor a hand-built `formats::pem_t` holds: another label is codecs'
 * `invalid_prefix`. `noexcept` on every pair of crypto's but a key pair whose decode allocates from
 * a memory resource (secp256k1's signing context); a pair crypto does not check is as
 * `codecs::decode<Value>` is, which allocates for a heap result.
 *
 * @tparam Value The value's type.
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The bytes, or the text.
 * @return The value, or the error.
 */
template <class Value, class Format, class Input>
[[nodiscard]] codecs::result<Value> decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<Value, Format, Input>()) {
    if constexpr (!detail::pair_accepted<true, Format, Value>()) {
        detail::refuse_pair<true, Format, Value>();
        return error::invalid_encoding;
    } else if constexpr (detail::decodes_in_place_v<Value, Format, Input>) {
        return detail::decode_pem<Value>(format, input);
    } else {
        return codecs::decode<Value>(format, input);
    }
}

}  // namespace webcpp::crypto

namespace webcpp::crypto::detail {

/**
 * Encodes the signature in `format`: the member form of `crypto::encode`, which every signature
 * type of crypto's declares (`detail/signature.hpp`).
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `crypto::encode(format, *this)` returns.
 */
template <class Tag, std::size_t Size>
template <class Format>
auto basic_signature<Tag, Size>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_signature>()) {
    return crypto::encode(format, *this);
}

/**
 * Decodes a signature from `input` in `format`: the member form of `crypto::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `crypto::decode<basic_signature>(format, input)` returns.
 */
template <class Tag, std::size_t Size>
template <class Format, class Input>
auto basic_signature<Tag, Size>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_signature, Format, Input>()) {
    return crypto::decode<basic_signature>(format, input);
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_FORMATS_HPP
