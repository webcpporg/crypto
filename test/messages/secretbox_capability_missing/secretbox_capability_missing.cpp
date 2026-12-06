// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// On a test-only backend whose XSalsa20-Poly1305 secret box engine, marked as its own, seals and
// does not open, the box's open stops with the assertion that names the family's capability,
// secretbox_xsalsa20poly1305, and the compiler's notes name the concept and the operation the
// engine lacks, open (backend-concepts design D5, D9: the boxes). The box is a parameter of its
// caller.

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so each
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/secret_key_encryption/secretbox.hpp:* {{webcpp::crypto: this backend has the XSalsa20-Poly1305 secret box but not crypto::capabilities::secretbox_xsalsa20poly1305: the box is not available on it.}}
// expected-note@webcpp/crypto/secret_key_encryption/secretbox.hpp:* {{because 'backend::authenticated_box<}}
// expected-note@webcpp/crypto/detail/backend/symmetric.hpp:* {{no member named 'open'}}
// clang-format on
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/families.hpp>
#include <webcpp/crypto/error.hpp>
#include <webcpp/crypto/secret_key_encryption/secretbox.hpp>

#include <boost/hash2/digest.hpp>
#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace {

/** A test-only backend whose secret box engine seals and does not open. */
struct sealing_only {};

}  // namespace

namespace webcpp::crypto::detail {

/** The XSalsa20-Poly1305 secret box's engine on that backend: no open. */
template <>
struct secretbox_engine<families::secretbox_xsalsa20poly1305, sealing_only> {
    /** The state. */
    using state = secretbox_state<families::secretbox_xsalsa20poly1305, sealing_only>;

    /** Keys a state. */
    [[nodiscard]] static boost::system::result<void> init(
        state& /*box_state*/, std::span<std::uint8_t const> /*key_bytes*/) noexcept {
        return error::backend_failure;
    }

    /** Seals in place. */
    [[nodiscard]] static boost::system::result<void> seal(
        state& /*box_state*/, std::span<std::uint8_t const, 24> /*nonce_bytes*/,
        std::span<std::uint8_t> /*data_bytes*/, boost::hash2::digest<16>& /*tag_output*/) noexcept {
        return error::backend_failure;
    }

    /** Moves a state. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Wipes a state. */
    static void reset(state& /*box_state*/) noexcept {}
};

/** The engine is this program's own, as a shipped backend's is (design D9). */
template <>
inline constexpr bool
    specialized_engine_v<secretbox_engine<families::secretbox_xsalsa20poly1305, sealing_only>> =
        true;

}  // namespace webcpp::crypto::detail

namespace {

using box_type = webcpp::crypto::secret_key_encryption::secretbox<sealing_only>;

/** Opens a box with the secret box of that backend. */
bool opened(box_type& box, std::span<std::uint8_t> data_bytes,
            std::span<std::uint8_t const> tag_bytes) {
    std::array<std::uint8_t, 24> const nonce_bytes{};
    return box.open(nonce_bytes, data_bytes, tag_bytes).has_value();
}

}  // namespace

// The function is compiled, which is the test; it is never run.
int main() {
    static_cast<void>(&opened);
    return 0;
}
