// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

/**
 Ed25519's canonical encodings, the checks `crypto::verification_policies::canonical` makes before
 a backend whose own verification does not make them all (design D7): libsodium's strict rules, S
 below the group order L, R's and A's y below p, neither R nor A of small order. Each check reads
 every byte whatever its verdict, in constant time over its public inputs.
*/
#ifndef WEBCPP_CRYPTO_DETAIL_ED25519_CANONICAL_HPP
#define WEBCPP_CRYPTO_DETAIL_ED25519_CANONICAL_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace webcpp::crypto::detail {

namespace ed25519_canonical_checks {

/** The group order L, 2^252 + 27742317777372353535851937790883648493, little-endian. */
inline constexpr std::array<std::uint8_t, 32> group_order{
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

/**
 The seven encodings of the points of small order, their sign bit clear: libsodium's list (0, 1,
 the two of order 8, p - 1, p and p + 1); with the sign bit set, fourteen.
*/
inline constexpr std::array<std::array<std::uint8_t, 32>, 7> small_order_points{
    {
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        },
        {
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        },
        {
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4,
            0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6,
            0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
        },
        {
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b,
            0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39,
            0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
        },
        {
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        },
        {
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        },
        {
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        },
    },
};

/**
 Whether a scalar, little-endian, is below L, as libsodium's `sc25519_is_canonical`: from the most
 significant byte, the first that differs from L's decides.

 @param scalar 32 bytes. @return Whether it is below L.
*/
[[nodiscard]] constexpr bool scalar_below_order(std::span<std::uint8_t const, 32> scalar) noexcept {
    unsigned int below = 0;
    unsigned int equal_so_far = 1;
    for (std::size_t index = 32; index-- != 0;) {
        unsigned int const byte = scalar[index];
        unsigned int const order = group_order[index];
        below |= ((byte - order) >> 8U) & equal_so_far;
        equal_so_far &= ((byte ^ order) - 1U) >> 8U;
    }
    return (below & 1U) != 0;
}

/**
 Whether a point's encoding has its y below p = 2^255 - 19, its sign bit aside, as libsodium's
 `ge25519_is_canonical`: y is at least p only when bytes 1 to 30 are 0xff, byte 31 (its sign bit
 clear) 0x7f and byte 0 at least 0xed.

 @param point 32 bytes. @return Whether y is below p.
*/
[[nodiscard]] constexpr bool point_below_field(std::span<std::uint8_t const, 32> point) noexcept {
    unsigned int top = (point[31] & 0x7fU) ^ 0x7fU;
    for (std::size_t index = 30; index > 0; --index) {
        top |= point[index] ^ 0xffU;
    }
    unsigned int const top_all_ones = (top - 1U) >> 8U;
    unsigned int const low_at_least_p = (0xedU - 1U - point[0]) >> 8U;
    return (top_all_ones & low_at_least_p & 1U) == 0;
}

/**
 Whether a point's encoding, its sign bit aside, is one of `small_order_points`, as libsodium's
 `ge25519_has_small_order`.

 @param point 32 bytes. @return Whether it is of small order.
*/
[[nodiscard]] constexpr bool small_order(std::span<std::uint8_t const, 32> point) noexcept {
    std::array<unsigned int, small_order_points.size()> differs{};
    for (std::size_t index = 0; index < 32; ++index) {
        unsigned int const byte = index == 31 ? (point[index] & 0x7fU) : point[index];
        for (std::size_t which = 0; which < small_order_points.size(); ++which) {
            differs[which] |= byte ^ small_order_points[which][index];
        }
    }
    unsigned int any_equal = 0;
    for (unsigned int const difference : differs) {
        any_equal |= difference - 1U;
    }
    return ((any_equal >> 8U) & 1U) != 0;
}

}  // namespace ed25519_canonical_checks

/**
 Whether an Ed25519 signature and its public key are canonical, as libsodium's strict
 verification asks before its equation: S below L, R's and A's y below p, neither R nor A of small
 order. A signature that passes is then judged by the equation alone.

 @param signature R then S, 64 bytes. @param public_key A, 32 bytes.
 @return Whether every check passes.
*/
[[nodiscard]] constexpr bool ed25519_canonical(
    std::span<std::uint8_t const, 64> signature,
    std::span<std::uint8_t const, 32> public_key) noexcept {
    namespace checks = ed25519_canonical_checks;
    auto const point = signature.first<32>();
    auto const scalar = signature.last<32>();
    // Every check runs, whatever the others say: & evaluates each operand.
    auto const passes = [](bool verdict) noexcept { return static_cast<unsigned int>(verdict); };
    unsigned int const verdict =
        passes(checks::scalar_below_order(scalar)) & passes(checks::point_below_field(point)) &
        passes(!checks::small_order(point)) & passes(checks::point_below_field(public_key)) &
        passes(!checks::small_order(public_key));
    return verdict != 0;
}

}  // namespace webcpp::crypto::detail

#endif
