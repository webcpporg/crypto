// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_DETAIL_BACKEND_ENTROPY_HPP
#define WEBCPP_CRYPTO_DETAIL_BACKEND_ENTROPY_HPP

#include <webcpp/crypto/detail/backend/common.hpp>

#include <cstdint>
#include <span>

namespace webcpp::crypto::detail::backend {

/**
 * The entropy source (design D4): `fill(bytes)` fills every byte or fails, with
 * `entropy_unavailable`, or `errc::not_supported` where there is no source; never a partial fill
 * reported as success.
 *
 * Beyond the concept (design D2): `fill` holds no state, so programs call it concurrently from any
 * thread; it allocates nothing of the C++ heap or the program's; a source that is a backend
 * library reads its canary before its first call, as every engine does.
 */
template <class Source>
concept entropy_source = requires(std::span<std::uint8_t> output_bytes) {
    { Source::fill(output_bytes) } noexcept -> fallible;
};

}  // namespace webcpp::crypto::detail::backend

#endif  // WEBCPP_CRYPTO_DETAIL_BACKEND_ENTROPY_HPP
