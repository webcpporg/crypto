// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The MSVC twin of test/messages/chacha20_capability_missing/chacha20_capability_missing.cpp: the
// same program does not compile on MSVC, whose text is not checked; clang checks it there.
//
// On a test-only backend whose ChaCha20 engine, marked as its own, is keyed but has no apply, the
// cipher's from_key and apply_keystream stop with the assertion that names the family's capability,
// chacha20, and the compiler's notes name the concept and the operation the engine lacks, apply;
// one error, the capability's, asked by both members (backend-concepts design D5, D9: the symmetric
// families).

#include <webcpp/crypto/ciphers/stream_cipher.hpp>
#include <webcpp/crypto/detail/engines.hpp>
#include <webcpp/crypto/detail/families.hpp>
#include <webcpp/crypto/error.hpp>

#include <boost/system/result.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace {

/** A test-only backend whose ChaCha20 engine is keyed but has no apply. */
struct keyed_only {};

}  // namespace

namespace webcpp::crypto::detail {

/** ChaCha20's engine on that backend: init, move and reset, and no apply. */
template <>
struct stream_engine<families::chacha20, keyed_only> {
    /** The state. */
    using state = stream_state<families::chacha20, keyed_only>;

    /** Keys a state. */
    [[nodiscard]] static boost::system::result<void> init(
        state& /*cipher_state*/, std::span<std::uint8_t const> /*key_bytes*/) noexcept {
        return error::backend_failure;
    }

    /** Moves a state. */
    static void move(state& /*target_state*/, state& /*source_state*/) noexcept {}

    /** Wipes a state. */
    static void reset(state& /*cipher_state*/) noexcept {}
};

/** The engine is this program's own, as a shipped backend's is (design D9). */
template <>
inline constexpr bool specialized_engine_v<stream_engine<families::chacha20, keyed_only>> = true;

}  // namespace webcpp::crypto::detail

namespace {

using cipher_type =
    webcpp::crypto::ciphers::basic_chacha20<webcpp::crypto::families::chacha20, keyed_only>;

/** Makes the cipher under a key on that backend. */
bool keyed() {
    std::array<std::uint8_t, 32> const key_bytes{};
    return cipher_type::from_key(key_bytes).has_value();
}

/** Applies the keystream with the cipher of that backend. */
bool applied(cipher_type& cipher, std::span<std::uint8_t> data_bytes) {
    std::array<std::uint8_t, 12> const nonce_bytes{};
    return cipher.apply_keystream(nonce_bytes, data_bytes, 1).has_value();
}

}  // namespace

// The functions are compiled, which is the test; they are never run.
int main() {
    static_cast<void>(&keyed);
    static_cast<void>(&applied);
    return 0;
}
