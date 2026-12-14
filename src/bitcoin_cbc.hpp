// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#ifndef WEBCPP_CRYPTO_SRC_BITCOIN_CBC_HPP
#define WEBCPP_CRYPTO_SRC_BITCOIN_CBC_HPP

#include <webcpp/crypto/unauthenticated_encryption/aes256_cbc_no_padding.hpp>

#include <webcpp/secure/erase_secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <new>
#include <span>

namespace webcpp::crypto::unauthenticated_encryption::detail {

using cbc = aes256_cbc_no_padding;
using read_bytes = std::span<std::uint8_t const>;
using write_bytes = std::span<std::uint8_t>;

// Both ranges are nonempty. std::less also orders pointers into unrelated arrays.
inline bool overlaps(read_bytes left, read_bytes right) noexcept {
    std::less<> const before;
    return before(left.data(), right.data() + right.size()) &&
           before(right.data(), left.data() + left.size());
}

// Core 31 keeps the expanded key in the object. Wipe storage after destruction, even
// if construction fails. Core 32 manages its own separate secure allocations.
template <typename Engine>
struct storage {
    alignas(Engine) std::array<std::byte, sizeof(Engine)> bytes{};

    ~storage() { secure::erase_secret(bytes); }
};

template <typename Engine, auto Transform>
boost::system::result<void> apply(cbc::key_type key, cbc::iv_type iv, read_bytes input,
                                  write_bytes output) noexcept {
    if (input.size() > cbc::max_input_size) {
        return error::message_too_long;
    }
    if (input.size() != output.size() || input.size() % cbc::block_size != 0) {
        return error::invalid_input_size;
    }
    if (input.empty()) {
        return {};
    }
    if (overlaps(output, input) || overlaps(output, key) || overlaps(output, iv)) {
        return error::invalid_input_size;
    }

    storage<Engine> state;
    try {
        auto* engine = ::new (state.bytes.data()) Engine(key.data(), iv.data(), false);
        auto const destroy = [](Engine* object) noexcept { std::destroy_at(object); };
        std::unique_ptr<Engine, decltype(destroy)> const owner(engine, destroy);
        int const length = static_cast<int>(input.size());
        if ((engine->*Transform)(input.data(), length, output.data()) == length) {
            return {};
        }
    } catch (...) {
        secure::erase_secret(output);
        return error::backend_failure;
    }
    secure::erase_secret(output);
    return error::backend_failure;
}

}  // namespace webcpp::crypto::unauthenticated_encryption::detail

#endif
