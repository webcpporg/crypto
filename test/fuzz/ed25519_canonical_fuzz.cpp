// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The fuzz target of detail::ed25519_canonical (design D7), the checks the browser's Ed25519 makes
// before WebCrypto. An input's first 64 bytes are a signature, R then S, its next 32 a public key,
// both padded with zeros when the input is shorter, and the rest the message. The verdict must
// equal a plain reference's, which compares bytes with branches and no care for time, and each of
// the three checks must equal the reference's; libsodium's strict verification of the message
// must refuse what the verdict refuses, since its checks are the same ones before its equation.

#include "target.hpp"

#include <webcpp/crypto/detail/ed25519_canonical.hpp>

#include <sodium/core.h>
#include <sodium/crypto_sign_ed25519.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>

namespace {

namespace checks = webcpp::crypto::detail::ed25519_canonical_checks;
using bytes32 = std::array<std::uint8_t, 32>;

/** Whether `left` is below `right`, both little-endian, compared from the top byte. */
bool below(bytes32 const& left, bytes32 const& right) {
    return std::ranges::lexicographical_compare(std::views::reverse(left),
                                                std::views::reverse(right));
}

/** p = 2^255 - 19, little-endian. */
constexpr bytes32 field_prime = [] {
    bytes32 out{};
    out.fill(0xff);
    out[0] = 0xed;
    out[31] = 0x7f;
    return out;
}();

/** The encoding with its sign bit cleared. */
bytes32 unsigned_of(bytes32 point) {
    point[31] &= 0x7fU;
    return point;
}

bool reference_small_order(bytes32 const& point) {
    bytes32 const plain = unsigned_of(point);
    return std::ranges::find(checks::small_order_points, plain) != checks::small_order_points.end();
}

bool reference_canonical(bytes32 const& point, bytes32 const& scalar, bytes32 const& key) {
    return below(scalar, checks::group_order) && below(unsigned_of(point), field_prime) &&
           !reference_small_order(point) && below(unsigned_of(key), field_prime) &&
           !reference_small_order(key);
}

}  // namespace

// NOLINTNEXTLINE(readability-identifier-naming): libFuzzer's name for the target
extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    namespace fuzz = webcpp::crypto::test::fuzz_detail;
    static bool const initialized = sodium_init() >= 0;
    fuzz::expect(initialized, "sodium_init");

    std::span<std::uint8_t const> const input{data, size};
    std::array<std::uint8_t, 96> head{};
    std::ranges::copy(input.first(std::min(input.size(), head.size())), head.begin());
    auto const message = input.subspan(std::min(input.size(), head.size()));
    std::span<std::uint8_t const, 64> const signature{head.data(), 64};
    std::span<std::uint8_t const, 32> const public_key{head.data() + 64, 32};
    bytes32 point{};
    bytes32 scalar{};
    bytes32 key{};
    std::ranges::copy(signature.first<32>(), point.begin());
    std::ranges::copy(signature.last<32>(), scalar.begin());
    std::ranges::copy(public_key, key.begin());

    fuzz::expect(checks::scalar_below_order(scalar) == below(scalar, checks::group_order),
                 "scalar_below_order");
    fuzz::expect(checks::point_below_field(point) == below(unsigned_of(point), field_prime),
                 "point_below_field of R");
    fuzz::expect(checks::point_below_field(key) == below(unsigned_of(key), field_prime),
                 "point_below_field of A");
    fuzz::expect(checks::small_order(point) == reference_small_order(point), "small_order of R");
    fuzz::expect(checks::small_order(key) == reference_small_order(key), "small_order of A");

    bool const canonical = webcpp::crypto::detail::ed25519_canonical(signature, public_key);
    fuzz::expect(canonical == reference_canonical(point, scalar, key), "ed25519_canonical");
    bool const accepted = crypto_sign_ed25519_verify_detached(signature.data(), message.data(),
                                                              message.size(), key.data()) == 0;
    fuzz::expect(canonical || !accepted, "libsodium accepted what is not canonical");
    return 0;
}
