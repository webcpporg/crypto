// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A backend whose header specialises AES-GCM's engine, marked, with neither form of the cipher
// stops at the assertion that names both capabilities: on MSVC the compile fails. The text is
// checked on clang, in test/messages/gcm_engine_without_capability.

#include <webcpp/crypto/ciphers/aes.hpp>
#include <webcpp/crypto/ciphers/gcm.hpp>
#include <webcpp/crypto/detail/engines.hpp>

#include <array>
#include <cstdint>

namespace {

/** A backend whose AES-GCM engine has neither form. */
struct formless {};

}  // namespace

namespace webcpp::crypto::detail {

/** AES-256-GCM's engine on the backend: specialised, and empty. */
template <>
struct gcm_engine<formless, 32> {};

/** Marked: the backend's header states it does the work. */
template <>
inline constexpr bool specialized_engine_v<gcm_engine<formless, 32>> = true;

}  // namespace webcpp::crypto::detail

int main() {
    std::array<std::uint8_t, 32> const key{};
    return webcpp::crypto::ciphers::gcm<webcpp::crypto::ciphers::aes256<formless>>::from_key(key)
               ? 0
               : 1;
}
