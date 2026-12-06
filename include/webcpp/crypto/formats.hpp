// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 The formats of keys and signatures, registered into webcpp::codecs (design D1, D2, D3 and D11):
 the format tags `formats::raw`, `formats::spki`, `formats::pkcs8` and `formats::der`, each a
 `codecs::format`; the point forms `formats::compressed`, `formats::uncompressed` and
 `formats::xonly`, which `raw(form)` and `spki(form)` take; `formats::pem(inner)`, codecs'
 `basic_armor` over `spki` or `pkcs8` with the inner format's label in its type
 (`detail::pem_label`); the library's one list of formats, `detail::all_formats`, and the traits
 each value type declares its own with (`detail::formats_of`, `detail::forms_of`,
 `detail::curve_of_v`, the refusal reasons); the two bounds of a value codec,
 `formats::max_encoded_size` and `formats::max_decode_input_size`; crypto's declaration of every
 one of its value types to codecs, `codecs::value_formats` (the type's list and the reasons of
 crypto's sentences), through which `codecs::encode` and `codecs::decode<T>` check every pair; the
 members `encode` and `decode` of every signature type (`detail::basic_signature`), which call
 codecs' verbs. crypto has no verbs of its own: `codecs::encode` and `codecs::decode<T>` are the
 one pair.

 Each pair of a format and a type is a `codecs::value_codec` specialization in the type's curve's
 `curves/<curve>/formats.hpp`; this header includes no curve and no backend, and is the only one,
 with those, that includes a codecs header. codecs' verbs check every pair: a pair a type does not
 have stops the build with one error, crypto's sentence (reported in this header) for a reason of
 crypto's, or codecs' message with the type's list (reported in codecs' header).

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

#include <algorithm>
#include <cstddef>
#include <cstdint>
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
 * The label of the PEM of `Inner`, the `Label` of codecs' `basic_armor` in `formats::pem_t<Inner>`
 * (RFC 7468): its `value` is `"PUBLIC KEY"` for every `formats::spki_t<Form>` and `"PRIVATE KEY"`
 * for `formats::pkcs8_t`. Undefined for any other format, which `pem` refuses.
 *
 * @tparam Inner The format inside the armor.
 */
template <class Inner>
struct pem_label;

/** An SPKI's armor is labelled `PUBLIC KEY`, whatever its point form. */
template <class Form>
struct pem_label<formats::spki_t<Form>> {
    /** The label. */
    static constexpr std::string_view value = "PUBLIC KEY";
};

/** A PKCS#8's armor is labelled `PRIVATE KEY`. */
template <>
struct pem_label<formats::pkcs8_t> {
    /** The label. */
    static constexpr std::string_view value = "PRIVATE KEY";
};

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

/**
 * The format `formats::pem(inner)` gives for an `Inner` that is no DER format of a key, never a
 * program's: `pem`'s assertion has stopped the build. crypto's declaration to codecs gives every
 * pair of it a reason whose refusal adds no error (`refuse_with_sentence`), so that the assertion
 * stays the build's only error when the format reaches codecs' verbs or a member on a type of
 * crypto's. Its links are named as `codecs::over`'s: `outer`, an armor without a label, and
 * `inner`.
 *
 * @tparam Inner The format that is no DER format of a key.
 */
template <class Inner>
struct refused_pem_t {
    /** The format's name. */
    static constexpr std::string_view name = "pem of no DER key";

    /** An armor without a label. */
    codecs::formats::armor_t outer = codecs::formats::armor;
    /** The format given to `pem`. */
    Inner inner;
};

/**
 * Whether `Format` is a `refused_pem_t`.
 *
 * @tparam Format The format's type.
 */
template <class Format>
inline constexpr bool is_refused_pem_v = false;

/** A `refused_pem_t`. */
template <class Inner>
inline constexpr bool is_refused_pem_v<refused_pem_t<Inner>> = true;

}  // namespace detail

namespace formats {

/**
 * The type of `formats::pem(inner)`: codecs' armor whose label is in its type, over `Inner`
 * (design D3, codecs' D11).
 *
 * The label is `Inner`'s, `detail::pem_label<Inner>::value`: `PUBLIC KEY` for `spki_t<Form>` and
 * `PRIVATE KEY` for `pkcs8_t`, so that no value of the type holds another, and every verb writes
 * and reads that label. The links are the chain's members `outer`, the armor, and `inner`. Its
 * default result is exactly as long as the armor of the inner pair's `max_encoded_size` bytes with
 * that label (codecs' R24).
 *
 * @tparam Inner The DER format inside the armor, `spki_t<Form>` or `pkcs8_t`.
 */
template <class Inner>
using pem_t = codecs::over<codecs::formats::basic_armor<detail::pem_label<Inner>>, Inner>;

/**
 * The type of @ref pem, which makes the PEM format of a DER format of a key.
 *
 * Its explicit default constructor keeps `{}` from standing for it.
 */
struct pem_builder_t {
    /** Makes the builder; explicit, so that only its name makes one. */
    explicit pem_builder_t() = default;

    /**
     * The PEM of `inner`: codecs' `formats::basic_armor` with `inner`'s label in its type, over
     * `inner`, a `pem_t<Inner>`.
     *
     * The label is `PUBLIC KEY` for `spki` (any point form) and `PRIVATE KEY` for `pkcs8`: no
     * function of crypto takes a label from its caller. Any other `inner`, `raw` or `der`, stops
     * the build, with that error alone, also where the format is then given to codecs' verbs or
     * to a member on a type of crypto's.
     *
     * @tparam Inner The inner format's type.
     * @param inner The inner format.
     * @return The PEM format.
     */
    template <class Inner>
    [[nodiscard]] constexpr auto operator()(Inner inner) const noexcept {
        static_assert(detail::is_pem_inner_v<Inner>,
                      "webcpp::crypto: PEM carries a DER key: pem(formats::spki) or "
                      "pem(formats::pkcs8)");
        if constexpr (detail::is_pem_inner_v<Inner>) {
            return pem_t<Inner>{codecs::formats::basic_armor<detail::pem_label<Inner>>{}, inner};
        } else {
            // Never a program's: the assertion above stops the build. A format that names no
            // pem_label of `Inner`, which has none, and that crypto's declaration refuses with no
            // error of its own, so that the assertion is the build's only error.
            return detail::refused_pem_t<Inner>{.inner = inner};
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
 * result of `codecs::encode(format, value)` (design R20).
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr std::size_t max_encoded_size = codecs::value_codec<Format, T>::max_encoded_size;

/**
 * The decode bound of the value codec of `Format` and `T`: the longest encoded input its decode
 * accepts (owner decision 23, design R37), the pair's acceptance contract.
 *
 * codecs refuses a longer input with `codecs::error::input_too_long` before the value codec reads
 * a byte, directly and through PEM (codecs' owner decision 29); it sizes the in-place intermediate
 * of the pair's PEM in codecs' `over`, and equals @ref max_encoded_size for every pair of crypto's
 * until a change rules otherwise.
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
 * The library's one list of formats (design D1), a `codecs::format_list`: the formats of keys and
 * signatures, each of its base form, from which `is_format_v`, crypto's declaration of every type
 * to codecs, the tests and the guide's table derive. A later format (JWK) is one more entry.
 */
using all_formats =
    codecs::format_list<formats::raw_t<>, formats::spki_t<>, formats::pkcs8_t, formats::der_t,
                        formats::pem_t<formats::spki_t<>>, formats::pem_t<formats::pkcs8_t>>;

/**
 * A list of point forms: the ones a value type accepts for a format, `forms_of`.
 *
 * @tparam Forms The point forms.
 */
template <class... Forms>
struct form_list {};

/**
 * Whether `Item` is one of a `codecs::format_list`'s formats or a `form_list`'s forms.
 *
 * @tparam Item The type to look for.
 * @tparam List The list.
 */
template <class Item, class List>
inline constexpr bool in_list_v = false;

/** A format is in a list of formats when it is one of them. */
template <class Item, class... Formats>
inline constexpr bool in_list_v<Item, codecs::format_list<Formats...>> =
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
 * @tparam List A `codecs::format_list`.
 */
template <class List>
inline constexpr bool known_formats_v = false;

/** A list of formats is known when each of its formats is in `all_formats`. */
template <class... Formats>
inline constexpr bool known_formats_v<codecs::format_list<Formats...>> =
    (in_list_v<Formats, all_formats> && ...);

/**
 * The formats a value type of crypto's has: a `codecs::format_list` of formats of `all_formats`,
 * declared by the type's curve's `formats.hpp`, in one place beside its value codecs; `void` for a
 * type whose formats header is not included. crypto's declaration to codecs states it as the type's
 * `formats`.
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
 * or the x-only key's own 32 bytes). crypto's declaration stops the build on a list without it,
 * before the type's list is read.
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
 * `Format` is not in `List`, or the point form it names is not in `forms_of`. crypto's declaration
 * to codecs states the type's `has_format` as its negation (design D2); false for a type that
 * declares no list.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 * @tparam List The type's `codecs::format_list`.
 */
template <class Format, class T, class List>
inline constexpr bool format_refused = false;

/** Refused when the base form is not listed, or the point form is not accepted. */
template <class Format, class T, class... Formats>
inline constexpr bool format_refused<Format, T, codecs::format_list<Formats...>> =
    !in_list_v<base_format_t<Format>, codecs::format_list<Formats...>> ||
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
 * A pair's own reason for its refusal, whose fixed sentence crypto's declaration gives codecs
 * (design D2, `formats`' D3).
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
    /** `raw` of a key pair whose backend keeps its keys (design D3's amendment). */
    private_kept_raw,
    /** `pkcs8` or `pem(pkcs8)` of a key pair whose backend keeps its keys, as `private_kept_raw`.
     */
    private_kept_pkcs8,
    /**
     * A private format encoded from a key pair whose backend imports secret keys and lets none
     * leave (`exports_secret_keys_v` false, `imports_secret_keys_v` true: the browser's), whose
     * decode is the key pair's `from_secret`.
     */
    private_export_kept,
};

/**
 * The reason of a private format refused because its backend keeps its keys: `raw`'s, or the one
 * `pkcs8` and `pem(pkcs8)` share.
 *
 * @tparam Raw Whether the format is `raw`.
 */
template <bool Raw>
inline constexpr refusal_reason private_kept_reason_v =
    Raw ? refusal_reason::private_kept_raw : refusal_reason::private_kept_pkcs8;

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
 * The reason a curve gives for refusing `Format` on `T` when decoding alone, consulted by crypto's
 * declaration before `refusal_reason_v` (an encode-only pair, as `raw(xonly)` of a
 * `curves::secp256k1::public_key`); `none` unless the curve's formats header specializes it.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr refusal_reason decode_refusal_reason_v = refusal_reason::none;

/**
 * The reason a curve gives for refusing `Format` on `T` when encoding alone, consulted by crypto's
 * declaration before `refusal_reason_v` (a private format of a key pair whose backend imports its
 * secret keys and lets none leave); `none` unless the curve's formats header specializes it.
 *
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <class Format, class T>
inline constexpr refusal_reason encode_refusal_reason_v = refusal_reason::none;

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
 * Whether `Label`, the label type of a `basic_armor` over `Inner`, holds another label than
 * `Inner`'s: its `value` is not `pem_label<Inner>::value`, or it has none. False for an `Inner`
 * that is no DER format of a key, whose label is never read.
 *
 * @tparam Label The armor's label type.
 * @tparam Inner The format inside the armor.
 * @return Whether the label is not `Inner`'s.
 */
template <class Label, class Inner>
[[nodiscard]] consteval bool other_label() noexcept {
    if constexpr (!is_pem_inner_v<Inner>) {
        return false;
    } else if constexpr (requires { std::string_view{Label::value}; }) {
        return std::string_view{Label::value} != pem_label<Inner>::value;
    } else {
        return true;
    }
}

/**
 * Whether `Format` is an armor over a DER format of a key whose label is not the inner format's
 * (design D2's fifth reason, R5): codecs' `armor_t`, with any label, or a `basic_armor` whose
 * label's value is not the inner format's, over `formats::spki_t<Form>` or `formats::pkcs8_t`. A
 * key's PEM is `formats::pem(inner)`, whose label is in its type; a `basic_armor` of the same
 * label's value composes, as `basic_armor<pem_label<spki_t<>>>` over `spki_t<compressed_t>` does.
 * An armor over `raw` or `der` is a composition, as `codecs::over{codecs::formats::base64, inner}`
 * is, and no reason of crypto's.
 *
 * @tparam Format The format's type.
 */
template <class Format>
inline constexpr bool other_armor_v = false;

/** codecs' armor over a DER format of a key, whatever its label. */
template <class Inner, class Allocator>
inline constexpr bool other_armor_v<codecs::over<codecs::formats::armor_t, Inner, Allocator>> =
    is_pem_inner_v<Inner>;

/** codecs' armor with its label in its type over a DER format of a key, the label not its own. */
template <class Label, class Inner, class Allocator>
inline constexpr bool
    other_armor_v<codecs::over<codecs::formats::basic_armor<Label>, Inner, Allocator>> =
        other_label<Label, Inner>();

/**
 * Whether `T` refuses `Format` for a reason of crypto's, in the direction `Decoding` says: what
 * crypto's declaration to codecs states as `has_reason` (design D2), in its order. The type's
 * formats header is not included; its `forms_of` for the format lacks the default form; decoding,
 * the pair's reason of decoding alone; encoding, the pair's reason of encoding alone; the pair's
 * reason of both directions; or the format is an
 * armor over a DER format of a key other than `formats::pem_t` of it; or the format is what
 * `formats::pem` gives for no DER format of a key (`refused_pem_t`), whose refusal is `pem`'s.
 *
 * @tparam Decoding Whether the conversion decodes.
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <bool Decoding, class Format, class T>
inline constexpr bool refused_for_reason_v =
    is_refused_pem_v<Format> || !formats_declared_v<T> || !default_form_listed_v<Format, T> ||
    (Decoding && decode_refusal_reason_v<Format, T> != refusal_reason::none) ||
    (!Decoding && encode_refusal_reason_v<Format, T> != refusal_reason::none) ||
    refusal_reason_v<Format, T> != refusal_reason::none || other_armor_v<Format>;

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
    static_assert(Reason != refusal_reason::private_kept_raw,
                  "webcpp::crypto: this backend keeps its keys: no secret key leaves or enters it "
                  "(crypto::exports_secret_keys_v or crypto::imports_secret_keys_v is false), so a "
                  "key pair's formats::raw, its secret key's bytes, is not available on it");
    static_assert(
        Reason != refusal_reason::private_kept_pkcs8,
        "webcpp::crypto: this backend keeps its keys: no secret key leaves or enters it "
        "(crypto::exports_secret_keys_v or crypto::imports_secret_keys_v is false), so a key "
        "pair's formats::pkcs8 and formats::pem(formats::pkcs8) are not available on it");
    static_assert(
        Reason != refusal_reason::private_export_kept,
        "webcpp::crypto: this backend keeps its secret keys (crypto::exports_secret_keys_v is "
        "false for it): secret(), the private formats (pkcs8, pem(pkcs8), a key pair's raw) and "
        "every call that hands out a secret key's bytes are not available. Generate the key on a "
        "backend that exports secret keys and import it with from_secret where you must keep its "
        "secret");
}

/**
 * Stops the build for a pair `refused_for_reason_v` holds for, with the first of crypto's
 * sentences that applies (design D2): the formats header to include; a `forms_of` without the
 * default form; the pair's reason when decoding, or when encoding, then in both directions; or
 * that a key's PEM is `formats::pem(formats::spki)` or `formats::pem(formats::pkcs8)`. What
 * crypto's declaration to codecs states as `refuse`, which codecs calls in place of converting. A
 * `refused_pem_t` adds no error: `formats::pem`'s assertion has stopped the build, and codecs'
 * operation returns an error.
 *
 * @tparam Decoding Whether the conversion decodes.
 * @tparam Format The format's type.
 * @tparam T The value's type.
 */
template <bool Decoding, class Format, class T>
constexpr void refuse_with_sentence() noexcept {
    if constexpr (is_refused_pem_v<Format>) {
        // formats::pem's assertion is the build's only error.
    } else if constexpr (!formats_declared_v<T>) {
        static_assert(curve_of_v<T> != curve_id::ed25519 || formats_declared_v<T>,
                      "webcpp::crypto: include <webcpp/crypto/curves/ed25519/formats.hpp> to "
                      "encode or decode this type");
        static_assert(curve_of_v<T> != curve_id::x25519 || formats_declared_v<T>,
                      "webcpp::crypto: include <webcpp/crypto/curves/x25519/formats.hpp> to "
                      "encode or decode this type");
        static_assert(curve_of_v<T> != curve_id::p256 || formats_declared_v<T>,
                      "webcpp::crypto: include <webcpp/crypto/curves/p256/formats.hpp> to encode "
                      "or decode this type");
        static_assert(curve_of_v<T> != curve_id::secp256k1 || formats_declared_v<T>,
                      "webcpp::crypto: include <webcpp/crypto/curves/secp256k1/formats.hpp> to "
                      "encode or decode this type");
    } else if constexpr (!default_form_listed_v<Format, T>) {
        static_assert(default_form_listed_v<Format, T>,
                      "webcpp::crypto: a forms_of specialization lists formats::default_form_t, "
                      "the form of a format named without one");
    } else if constexpr (Decoding && decode_refusal_reason_v<Format, T> != refusal_reason::none) {
        refuse_for_reason<decode_refusal_reason_v<Format, T>>();
    } else if constexpr (!Decoding && encode_refusal_reason_v<Format, T> != refusal_reason::none) {
        refuse_for_reason<encode_refusal_reason_v<Format, T>>();
    } else if constexpr (refusal_reason_v<Format, T> != refusal_reason::none) {
        refuse_for_reason<refusal_reason_v<Format, T>>();
    } else {
        static_assert(!other_armor_v<Format>,
                      "webcpp::crypto: a key's PEM is formats::pem(formats::spki) or "
                      "formats::pem(formats::pkcs8), whose label is the inner format's");
    }
}

/**
 * Whether `codecs::encode` of `Value` in `Format`, with `Rest`, cannot throw: codecs' verb's own
 * answer, which each member `encode` gives (design D1).
 *
 * @tparam Format The format's type.
 * @tparam Value The value's type.
 * @tparam Rest The output or the token, if any.
 * @return Whether the call is `noexcept`.
 */
template <class Format, class Value, class... Rest>
consteval bool encode_is_noexcept() {
    return noexcept(codecs::encode(std::declval<Format const&>(), std::declval<Value const&>(),
                                   std::declval<Rest>()...));
}

/**
 * Whether `codecs::decode<Value>` of `Input` in `Format` cannot throw: codecs' verb's own answer,
 * which each member `decode` gives (design D1); `noexcept` for every pair of crypto's but a key
 * pair whose decode allocates from a memory resource (secp256k1's signing context).
 *
 * @tparam Value The value's type.
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @return Whether the call is `noexcept`.
 */
template <class Value, class Format, class Input>
consteval bool decode_is_noexcept() {
    return noexcept(
        codecs::decode<Value>(std::declval<Format const&>(), std::declval<Input const&>()));
}

}  // namespace detail

}  // namespace webcpp::crypto

namespace webcpp::codecs {

/**
 * crypto's declaration of every one of its value types to codecs (design D2, codecs' D9): each type
 * whose `crypto::detail::curve_of_v` names a curve, its formats header included or not, so that
 * `codecs::encode`, `codecs::decode<T>`, `codecs::encodable`, `codecs::decodable`,
 * `codecs::check_conversion` and the members convert exactly crypto's pairs and refuse any other
 * with one error.
 *
 * Its `formats` is the type's `crypto::detail::formats_of_t`, `codecs::format_list<>` for a type
 * whose formats header is not included; `has_format<Format>` holds when the format's base form is
 * listed and its point form accepted (`crypto::detail::format_refused`, negated); `has_reason` and
 * `refuse` are crypto's reasons, in the order of design D2: the formats header to include, a
 * `forms_of` without the default form, the pair's reason of decoding, its reason of both
 * directions, and an armor over `spki` or `pkcs8` other than `crypto::formats::pem` of it. Each
 * reason stops the build with crypto's sentence, reported in this header; a format the type does
 * not have is refused with codecs' message that names the type's `codecs::format_list`, and a
 * listed pair with no value codec with codecs' message, both in codecs' header. A composition of a
 * format of the type under another codec, `codecs::over{codecs::formats::base64,
 * crypto::formats::spki}`, converts as its inner format does.
 *
 * @tparam T The value's type.
 */
template <class T>
    requires(crypto::detail::curve_of_v<T> != crypto::detail::curve_id::none)
struct value_formats<T> {
    /** The type's formats, or none when its formats header is not included. */
    using formats = std::conditional_t<crypto::detail::formats_declared_v<T>,
                                       crypto::detail::formats_of_t<T>, format_list<>>;

    /**
     * Whether the type has `Format`: its base form is listed, and its point form accepted.
     *
     * @tparam Format The format's type.
     */
    template <class Format>
    static constexpr bool has_format =
        crypto::detail::formats_declared_v<T> &&
        !crypto::detail::format_refused<Format, T, crypto::detail::formats_of_t<T>>;

    /**
     * Whether the pair of `Format` has a reason of crypto's in `Direction`.
     *
     * @tparam Format The format's type.
     * @tparam Direction The direction of the conversion.
     */
    template <class Format, direction Direction>
    static constexpr bool has_reason =
        crypto::detail::refused_for_reason_v<Direction == direction::decode, Format, T>;

    /**
     * Stops the build with crypto's sentence for the pair's reason in `Direction`.
     *
     * @tparam Format The format's type.
     * @tparam Direction The direction of the conversion.
     */
    template <class Format, direction Direction>
    static constexpr void refuse() noexcept {
        crypto::detail::refuse_with_sentence<Direction == direction::decode, Format, T>();
    }
};

}  // namespace webcpp::codecs

namespace webcpp::crypto::detail {

/**
 * Encodes the signature in `format`: the member form of `codecs::encode`, which every signature
 * type of crypto's declares (`detail/signature.hpp`).
 *
 * @tparam Format The format's type.
 * @param format The format.
 * @return What `codecs::encode(format, *this)` returns.
 */
template <class Tag, std::size_t Size>
template <class Format>
auto basic_signature<Tag, Size>::encode(Format const& format) const
    noexcept(detail::encode_is_noexcept<Format, basic_signature>()) {
    return codecs::encode(format, *this);
}

/**
 * Decodes a signature from `input` in `format`: the member form of `codecs::decode`.
 *
 * @tparam Format The format's type.
 * @tparam Input The input's type.
 * @param format The format.
 * @param input The encoding.
 * @return What `codecs::decode<basic_signature>(format, input)` returns.
 */
template <class Tag, std::size_t Size>
template <class Format, class Input>
auto basic_signature<Tag, Size>::decode(Format const& format, Input const& input) noexcept(
    detail::decode_is_noexcept<basic_signature, Format, Input>()) {
    return codecs::decode<basic_signature>(format, input);
}

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_FORMATS_HPP
