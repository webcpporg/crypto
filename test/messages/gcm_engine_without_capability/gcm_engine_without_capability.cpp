// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// A backend whose header specialises AES-GCM's engine, marked, with neither form of the cipher:
// no incremental members (crypto::capabilities::gcm) and no one-shot seal and open
// (crypto::capabilities::gcm_one_shot, the browser's, T75). from_key stops with the assertion that
// names both capabilities, and with that error alone (review 7 m2).

// clang's -verify reads a directive from one comment line: wrapped, it checks nothing, so the
// whole text stays on one line.
// clang-format off
// expected-error@webcpp/crypto/ciphers/gcm.hpp:* {{webcpp::crypto: this backend has AES-GCM but neither crypto::capabilities::gcm nor crypto::capabilities::gcm_one_shot: the cipher is not available on it.}}
// clang-format on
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
