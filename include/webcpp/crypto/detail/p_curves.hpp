// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_P_CURVES_HPP
#define WEBCPP_CRYPTO_DETAIL_P_CURVES_HPP

#include <webcpp/crypto/config.hpp>

#include <webcpp/crypto/detail/capabilities.hpp>
#include <webcpp/secure/declassify.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

/*
 * WEBCPP_CRYPTO_DETAIL_P_CURVE_ENGINE_ENTERED() runs first in each function of a backend's P-curve
 * engine that calls the backend's code. Nothing in a program's build; a test defines it before its
 * first include to count those calls, so that it sees a refusal that the family's header makes
 * before the backend (test/p256_keys_bearssl_test.cpp).
 */
#ifndef WEBCPP_CRYPTO_DETAIL_P_CURVE_ENGINE_ENTERED
/** Marks a call of a P-curve engine's backend code: nothing in a program's build. */
#define WEBCPP_CRYPTO_DETAIL_P_CURVE_ENGINE_ENTERED() static_cast<void>(0)
#endif

namespace webcpp::crypto::detail {

/**
 * A P-curve's constants: its sizes, the group order and its half, the field prime and the curve's
 * b, big-endian; the curve's a is -3, as on every NIST P-curve.
 */
template <class Curve>
struct p_curve_traits;

/** P-256's constants (FIPS 186-5; SEC 2). */
template <>
struct p_curve_traits<families::p256> {
    /** The size of a scalar, and of a coordinate. */
    static constexpr std::size_t scalar_size = 32;
    /** p, the field prime, 2^256 - 2^224 + 2^192 + 2^96 - 1 (FIPS 186-5; SEC 2). */
    static constexpr std::array<std::uint8_t, 32> field_prime{
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    };
    /** b, of the curve's equation y^2 = x^3 - 3x + b (FIPS 186-5; SEC 2). */
    static constexpr std::array<std::uint8_t, 32> curve_b{
        0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
        0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
        0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
    };
    /** The size of the digest ECDSA signs, SHA-256's. */
    static constexpr std::size_t digest_size = 32;
    /** The longest strict DER encoding of an ECDSA signature. */
    static constexpr std::size_t max_der_size = 72;
    /** n, the group order (FIPS 186-5; SEC 2). */
    static constexpr std::array<std::uint8_t, 32> order{
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
        0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    };
    /** (n - 1) / 2, the largest S of a low-S signature. */
    static constexpr std::array<std::uint8_t, 32> half_order{
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b,
        0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
    };
};

/**
 * Whether 0 < `scalar_bytes` < `bound_bytes`, both big-endian of N bytes, in time independent of
 * `scalar_bytes`: the borrow of the difference and the OR of the scalar's bytes over every byte, as
 * BearSSL's br_ec_keygen computes them. The verdict alone is declassified: whether a key is valid
 * is public.
 *
 * @param scalar_bytes The secret scalar.
 * @param bound_bytes The group order.
 * @return Whether the scalar is in range.
 */
template <std::size_t N>
[[nodiscard]] bool p_curve_scalar_valid(std::span<std::uint8_t const, N> scalar_bytes,
                                        std::array<std::uint8_t, N> const& bound_bytes) noexcept {
    unsigned borrow_bit = 0;
    unsigned nonzero_bits = 0;
    for (std::size_t limb_index = N; limb_index-- > 0;) {
        borrow_bit = ((static_cast<unsigned>(scalar_bytes[limb_index]) - bound_bytes[limb_index] -
                       borrow_bit) >>
                      8U) &
                     1U;
        nonzero_bits |= scalar_bytes[limb_index];
    }
    // Not const: the comparison below must read the variable again after the declassifying
    // client request, whose memory clobber reaches a mutable object only.
    // NOLINTNEXTLINE(misc-const-correctness): see above
    unsigned scalar_verdict = borrow_bit & ((nonzero_bits + 0xffU) >> 8U);
    secure::declassify(scalar_verdict);
    return scalar_verdict != 0;
}

/**
 * Whether an ECDSA signature r || s has 0 < r < n and 0 < s < n, each checked by
 * `p_curve_scalar_valid`: a signature is public, the same check serves.
 *
 * @tparam Curve The curve's family tag.
 * @param signature_bytes r then s, big-endian, each of the curve's scalar size.
 * @return Whether both are in range.
 */
template <class Curve>
[[nodiscard]] bool p_curve_signature_in_range(
    std::span<std::uint8_t const, 2 * p_curve_traits<Curve>::scalar_size>
        signature_bytes) noexcept {
    constexpr std::size_t byte_count = p_curve_traits<Curve>::scalar_size;
    bool const r_valid = p_curve_scalar_valid(signature_bytes.template first<byte_count>(),
                                              p_curve_traits<Curve>::order);
    bool const s_valid = p_curve_scalar_valid(signature_bytes.template last<byte_count>(),
                                              p_curve_traits<Curve>::order);
    return r_valid && s_valid;
}

/**
 * Whether an ECDSA signature's s, already checked 0 < s < n, is low: s <= (n - 1) / 2, the borrow
 * of (n - 1) / 2 - s over every byte, the same arithmetic as `p_curve_scalar_valid`'s. The
 * verdict alone is declassified: a signature is public once it is made, but a constant-time
 * checker (memcheck, MemorySanitizer) still holds secret one computed from the secret scalar where
 * `is_low_s()` or `low_s()` of the signature branches on this verdict; `sign` itself normalizes
 * without a branch, with `p_curve_high_s_mask`.
 *
 * @tparam Curve The curve's family tag.
 * @param s_bytes The signature's s, big-endian.
 * @return Whether s is at most half the group order.
 */
template <class Curve>
[[nodiscard]] bool p_curve_low_s(
    std::span<std::uint8_t const, p_curve_traits<Curve>::scalar_size> s_bytes) noexcept {
    constexpr auto const& half_order = p_curve_traits<Curve>::half_order;
    unsigned borrow_bit = 0;
    for (std::size_t limb_index = s_bytes.size(); limb_index-- > 0;) {
        borrow_bit =
            ((static_cast<unsigned>(half_order[limb_index]) - s_bytes[limb_index] - borrow_bit) >>
             8U) &
            1U;
    }
    // Not const: the comparison below must read the variable again after the declassifying
    // client request, whose memory clobber reaches a mutable object only.
    // NOLINTNEXTLINE(misc-const-correctness): see above
    unsigned high_borrow = borrow_bit;
    secure::declassify(high_borrow);
    return high_borrow == 0;
}

/**
 * Whether an ECDSA signature's s, already checked 0 < s < n, is high, s > (n - 1) / 2, as a mask:
 * 0xff when high, 0x00 when low, from the borrow of (n - 1) / 2 - s over every byte, with no branch
 * and nothing declassified, so that signing can normalize a signature it has just made, still
 * secret to a constant-time checker, in constant time (libsecp256k1's
 * `secp256k1_scalar_cond_negate` does the same).
 *
 * @tparam Curve The curve's family tag.
 * @param s_bytes The signature's s, big-endian.
 * @return 0xff when s is above half the group order, 0x00 otherwise.
 */
template <class Curve>
[[nodiscard]] std::uint8_t p_curve_high_s_mask(
    std::span<std::uint8_t const, p_curve_traits<Curve>::scalar_size> s_bytes) noexcept {
    constexpr auto const& half_order = p_curve_traits<Curve>::half_order;
    unsigned borrow_bit = 0;
    for (std::size_t limb_index = s_bytes.size(); limb_index-- > 0;) {
        borrow_bit =
            ((static_cast<unsigned>(half_order[limb_index]) - s_bytes[limb_index] - borrow_bit) >>
             8U) &
            1U;
    }
    return static_cast<std::uint8_t>(0U - borrow_bit);
}

/**
 * n - s, the other s of the same signature, for an s already checked 0 < s < n, so that the
 * result is in that range too: the borrow arithmetic of `p_curve_scalar_valid`, over every byte.
 *
 * @tparam Curve The curve's family tag.
 * @param s_bytes The signature's s, big-endian.
 * @param output_bytes n - s, big-endian; it may not overlap `s_bytes`.
 */
template <class Curve>
void p_curve_negate_scalar(
    std::span<std::uint8_t const, p_curve_traits<Curve>::scalar_size> s_bytes,
    std::span<std::uint8_t, p_curve_traits<Curve>::scalar_size> output_bytes) noexcept {
    constexpr auto const& curve_order = p_curve_traits<Curve>::order;
    unsigned borrow_bit = 0;
    for (std::size_t limb_index = s_bytes.size(); limb_index-- > 0;) {
        unsigned const limb_difference =
            static_cast<unsigned>(curve_order[limb_index]) - s_bytes[limb_index] - borrow_bit;
        output_bytes[limb_index] = static_cast<std::uint8_t>(limb_difference);
        borrow_bit = (limb_difference >> 8U) & 1U;
    }
}

/**
 * An element of a P-curve's field, below p: N limbs of 32 bits, the least significant first.
 *
 * @tparam N The number of limbs.
 */
template <std::size_t N>
using p_field_element = std::array<std::uint32_t, N>;

/**
 * The element of big-endian bytes, as they are: nothing is reduced.
 *
 * @tparam N The number of limbs.
 * @param input_bytes 4 * N bytes, big-endian.
 * @return The limbs.
 */
template <std::size_t N>
[[nodiscard]] constexpr p_field_element<N> p_field_from_bytes(
    std::span<std::uint8_t const, 4 * N> input_bytes) noexcept {
    p_field_element<N> limbs{};
    for (std::size_t byte_index = 0; byte_index < 4 * N; ++byte_index) {
        std::size_t const from_end = (4 * N) - 1 - byte_index;
        limbs[from_end / 4] |= std::uint32_t{input_bytes[byte_index]} << (8U * (from_end % 4));
    }
    return limbs;
}

/**
 * Writes an element as big-endian bytes.
 *
 * @tparam N The number of limbs.
 * @param limbs The element.
 * @param output_bytes 4 * N bytes.
 */
template <std::size_t N>
constexpr void p_field_to_bytes(p_field_element<N> const& limbs,
                                std::span<std::uint8_t, 4 * N> output_bytes) noexcept {
    for (std::size_t byte_index = 0; byte_index < 4 * N; ++byte_index) {
        std::size_t const from_end = (4 * N) - 1 - byte_index;
        output_bytes[byte_index] =
            static_cast<std::uint8_t>(limbs[from_end / 4] >> (8U * (from_end % 4)));
    }
}

/**
 * Whether `left` < `right`, as numbers.
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @return The comparison.
 */
template <std::size_t N>
[[nodiscard]] constexpr bool p_field_less(p_field_element<N> const& left,
                                          p_field_element<N> const& right) noexcept {
    for (std::size_t limb_index = N; limb_index-- > 0;) {
        if (left[limb_index] != right[limb_index]) {
            return left[limb_index] < right[limb_index];
        }
    }
    return false;
}

/**
 * `left` - `right` over N limbs, and the borrow out.
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @param difference The difference modulo 2^(32 N); it may be `left`.
 * @return The borrow out, 0 or 1.
 */
template <std::size_t N>
constexpr std::uint32_t p_field_subtract_limbs(p_field_element<N> const& left,
                                               p_field_element<N> const& right,
                                               p_field_element<N>& difference) noexcept {
    std::uint64_t borrow_bit = 0;
    for (std::size_t limb_index = 0; limb_index < N; ++limb_index) {
        std::uint64_t const limb_difference =
            std::uint64_t{left[limb_index]} - right[limb_index] - borrow_bit;
        difference[limb_index] = static_cast<std::uint32_t>(limb_difference);
        borrow_bit = (limb_difference >> 63U) & 1U;
    }
    return static_cast<std::uint32_t>(borrow_bit);
}

/**
 * `left` + `right` over N limbs, and the carry out.
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @param sum The sum modulo 2^(32 N); it may be `left`.
 * @return The carry out, 0 or 1.
 */
template <std::size_t N>
constexpr std::uint32_t p_field_add_limbs(p_field_element<N> const& left,
                                          p_field_element<N> const& right,
                                          p_field_element<N>& sum) noexcept {
    std::uint64_t carry_bits = 0;
    for (std::size_t limb_index = 0; limb_index < N; ++limb_index) {
        carry_bits += std::uint64_t{left[limb_index]} + right[limb_index];
        sum[limb_index] = static_cast<std::uint32_t>(carry_bits);
        carry_bits >>= 32U;
    }
    return static_cast<std::uint32_t>(carry_bits);
}

/**
 * (`left` + `right`) mod p, both below p.
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @param prime p.
 * @return The sum, below p.
 */
template <std::size_t N>
[[nodiscard]] constexpr p_field_element<N> p_field_add(p_field_element<N> const& left,
                                                       p_field_element<N> const& right,
                                                       p_field_element<N> const& prime) noexcept {
    p_field_element<N> sum{};
    std::uint32_t const carry_bit = p_field_add_limbs(left, right, sum);
    if (carry_bit != 0 || !p_field_less(sum, prime)) {
        static_cast<void>(p_field_subtract_limbs(sum, prime, sum));
    }
    return sum;
}

/**
 * (`left` - `right`) mod p, both below p.
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @param prime p.
 * @return The difference, below p.
 */
template <std::size_t N>
[[nodiscard]] constexpr p_field_element<N> p_field_subtract(
    p_field_element<N> const& left, p_field_element<N> const& right,
    p_field_element<N> const& prime) noexcept {
    p_field_element<N> difference{};
    if (p_field_subtract_limbs(left, right, difference) != 0) {
        static_cast<void>(p_field_add_limbs(difference, prime, difference));
    }
    return difference;
}

/**
 * -p^-1 mod 2^32, Montgomery's constant of an odd p, by Newton's iteration: each step doubles the
 * bits of the inverse that are right, from the 3 of p itself.
 *
 * @param lowest_limb p mod 2^32, odd.
 * @return -p^-1 mod 2^32.
 */
[[nodiscard]] constexpr std::uint32_t p_field_montgomery_constant(
    std::uint32_t lowest_limb) noexcept {
    std::uint32_t inverse = lowest_limb;
    for (int step = 0; step < 5; ++step) {
        inverse *= 2U - (lowest_limb * inverse);
    }
    return 0U - inverse;
}

/**
 * Montgomery's product `left` * `right` / 2^(32 N) mod p, both below p (the coarsely integrated
 * operand scanning of Koc, Acar and Kaliski, 1996).
 *
 * @tparam N The number of limbs.
 * @param left The first.
 * @param right The second.
 * @param prime p.
 * @param montgomery_constant -p^-1 mod 2^32.
 * @return The product, below p.
 */
template <std::size_t N>
[[nodiscard]] constexpr p_field_element<N> p_field_montgomery_multiply(
    p_field_element<N> const& left, p_field_element<N> const& right,
    p_field_element<N> const& prime, std::uint32_t montgomery_constant) noexcept {
    std::array<std::uint32_t, N + 2> partial{};
    for (std::size_t outer = 0; outer < N; ++outer) {
        std::uint64_t carry_bits = 0;
        for (std::size_t inner = 0; inner < N; ++inner) {
            carry_bits +=
                std::uint64_t{partial[inner]} + (std::uint64_t{left[inner]} * right[outer]);
            partial[inner] = static_cast<std::uint32_t>(carry_bits);
            carry_bits >>= 32U;
        }
        carry_bits += partial[N];
        partial[N] = static_cast<std::uint32_t>(carry_bits);
        partial[N + 1] = static_cast<std::uint32_t>(carry_bits >> 32U);
        std::uint32_t const multiple = partial[0] * montgomery_constant;
        carry_bits = (std::uint64_t{partial[0]} + (std::uint64_t{multiple} * prime[0])) >> 32U;
        for (std::size_t inner = 1; inner < N; ++inner) {
            carry_bits += std::uint64_t{partial[inner]} + (std::uint64_t{multiple} * prime[inner]);
            partial[inner - 1] = static_cast<std::uint32_t>(carry_bits);
            carry_bits >>= 32U;
        }
        carry_bits += partial[N];
        partial[N - 1] = static_cast<std::uint32_t>(carry_bits);
        partial[N] = partial[N + 1] + static_cast<std::uint32_t>(carry_bits >> 32U);
    }
    p_field_element<N> product{};
    std::ranges::copy(std::span<std::uint32_t const>(partial).first(N), product.begin());
    if (partial[N] != 0 || !p_field_less(product, prime)) {
        static_cast<void>(p_field_subtract_limbs(product, prime, product));
    }
    return product;
}

/**
 * A P-curve's field, as Montgomery's arithmetic needs it: p, its constant, and 2^(64 N) mod p,
 * which turns an element into Montgomery's form by one product, computed by doubling 1.
 *
 * @tparam Curve The curve's family tag.
 */
template <class Curve>
struct p_field {
    /** The number of limbs of an element. */
    static constexpr std::size_t limb_count = p_curve_traits<Curve>::scalar_size / 4;
    /** The type of an element. */
    using element = p_field_element<limb_count>;
    /** p. */
    static constexpr element prime = p_field_from_bytes<limb_count>(
        std::span<std::uint8_t const, 4 * limb_count>(p_curve_traits<Curve>::field_prime));
    /** -p^-1 mod 2^32. */
    static constexpr std::uint32_t montgomery_constant = p_field_montgomery_constant(prime[0]);
    /** 2^(64 N) mod p, by 64 N doublings of 1 modulo p. */
    static constexpr element montgomery_square = [] {
        element doubled{1};
        for (std::size_t step = 0; step < 64 * limb_count; ++step) {
            doubled = p_field_add(doubled, doubled, prime);
        }
        return doubled;
    }();
};

/**
 * The y of a compressed point of a P-curve whose p is 3 mod 4, as SEC 1's section 2.3.4 decodes
 * it: the square root y = (x^3 - 3x + b)^((p + 1) / 4) mod p, checked by squaring it (no root:
 * false), then negated when its parity is not the prefix's. Arithmetic on public data, with no
 * backend: a public key's point is public. The point is not yet a key: the caller checks it as
 * `from_bytes` checks every point.
 *
 * @tparam Curve The curve's family tag.
 * @param prefix The compressed point's first byte, 02 (y even) or 03 (y odd).
 * @param x_bytes x, big-endian.
 * @param y_bytes y, big-endian, written on success.
 * @return False, with nothing written, for another prefix, an x not below p, or an x for which
 * x^3 - 3x + b has no square root (no point has that x).
 */
template <class Curve>
[[nodiscard]] constexpr bool p_curve_decompress(
    std::uint8_t prefix, std::span<std::uint8_t const, p_curve_traits<Curve>::scalar_size> x_bytes,
    std::span<std::uint8_t, p_curve_traits<Curve>::scalar_size> y_bytes) noexcept {
    using field = p_field<Curve>;
    using element = field::element;
    static_assert((p_curve_traits<Curve>::field_prime.back() & 3U) == 3U,
                  "webcpp::crypto: the square root (p + 1) / 4 needs p = 3 mod 4");
    if (prefix != 0x02 && prefix != 0x03) {
        return false;
    }
    element const x_value = p_field_from_bytes<field::limb_count>(x_bytes);
    if (!p_field_less(x_value, field::prime)) {
        return false;
    }
    auto const multiply = [](element const& left, element const& right) {
        return p_field_montgomery_multiply(left, right, field::prime, field::montgomery_constant);
    };
    element const one{1};
    // In Montgomery's form: x R, b R, then x^3 - 3x + b, times R.
    element const x_form = multiply(x_value, field::montgomery_square);
    element const b_form = multiply(
        p_field_from_bytes<field::limb_count>(
            std::span<std::uint8_t const, 4 * field::limb_count>(p_curve_traits<Curve>::curve_b)),
        field::montgomery_square);
    element const x_cubed = multiply(multiply(x_form, x_form), x_form);
    element const three_x =
        p_field_add(p_field_add(x_form, x_form, field::prime), x_form, field::prime);
    element const right_side =
        p_field_add(p_field_subtract(x_cubed, three_x, field::prime), b_form, field::prime);
    // (p + 1) / 4 = floor(p / 4) + 1, since p = 3 mod 4: p shifted right by two bits, plus one.
    element exponent{};
    for (std::size_t limb_index = 0; limb_index < field::limb_count; ++limb_index) {
        std::uint32_t const next_limb =
            limb_index + 1 < field::limb_count ? field::prime[limb_index + 1] : 0U;
        exponent[limb_index] = (field::prime[limb_index] >> 2U) | (next_limb << 30U);
    }
    static_cast<void>(p_field_add_limbs(exponent, one, exponent));
    // Square and multiply, from the exponent's top bit: the exponent is public, as x is.
    element root = multiply(one, field::montgomery_square);
    for (std::size_t bit_index = 32 * field::limb_count; bit_index-- > 0;) {
        root = multiply(root, root);
        if (((exponent[bit_index / 32] >> (bit_index % 32)) & 1U) != 0) {
            root = multiply(root, right_side);
        }
    }
    if (multiply(root, root) != right_side) {
        return false;
    }
    element y_value = multiply(root, one);
    if ((y_value[0] & 1U) != (prefix & 1U)) {
        if (y_value == element{}) {
            return false;  // y = 0 has no odd form; no point of P-256 has it
        }
        y_value = p_field_subtract(element{}, y_value, field::prime);
    }
    p_field_to_bytes<field::limb_count>(y_value, y_bytes);
    return true;
}

/**
 * What a P-curve key pair stores on a backend whose header does not specialise it: nothing, since
 * its engine refuses the backend where the family is called.
 */
template <class Curve, class Backend>
struct p_curve_state {};

/**
 * The work of a P-curve on a backend: a backend's header specialises it per curve, and each
 * curve's header defines the refusal for the others (`curves/p256.hpp`).
 */
template <class Curve, class Backend>
struct p_curve_engine;

/**
 * The one door into a P-curve's opaque types (a public key, whose default constructor is
 * private), for the family's own functions alone: they make one through it and write its point
 * before they return it. A key made through it is not validated: only a point a key pair
 * computed or the backend checked may be written into it.
 */
struct p_curve_access {
    /**
     * An object of an opaque type, not yet written: the function that returns it writes it
     * first.
     *
     * @tparam Opaque The type, whose default constructor is private.
     * @return The unwritten object.
     */
    template <class Opaque>
    [[nodiscard]] static Opaque blank() noexcept {
        return Opaque();
    }

    /**
     * A public key's point, to be written by the function that makes the key.
     *
     * @tparam PublicKey The public key's type.
     * @param key_object The public key.
     * @return Its encoded point.
     */
    template <class PublicKey>
    [[nodiscard]] static auto& point(PublicKey& key_object) noexcept {
        return key_object.point_;
    }
};

}  // namespace webcpp::crypto::detail

#endif  // WEBCPP_CRYPTO_DETAIL_P_CURVES_HPP
