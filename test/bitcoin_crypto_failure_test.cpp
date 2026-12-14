// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

#include "support/wipe_record.hpp"

#include "../src/bitcoin_cbc.hpp"

#include <boost/core/lightweight_test.hpp>
#include <boost/throw_exception.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <new>

namespace {
namespace mode = webcpp::crypto::unauthenticated_encryption;

struct throwing_engine {
    std::array<std::uint8_t, 64> schedule{};

    throwing_engine(std::uint8_t const* /*key*/, std::uint8_t const* /*iv*/, bool /*pad*/) {
        schedule.fill(0xa5);
        boost::throw_exception(std::bad_alloc{});
    }

    int encrypt(std::uint8_t const* /*in*/, int /*length*/, std::uint8_t* /*out*/) const {
        return schedule.front();
    }
};
}  // namespace

int main() {
    std::array<std::uint8_t, 32> const key{};
    std::array<std::uint8_t, 16> const iv{};
    std::array<std::uint8_t, 16> const input{};
    std::array<std::uint8_t, 16> output{};
    output.fill(0x5a);
    webcpp::test::clear_wipes();
    auto const result =
        mode::detail::apply<throwing_engine, &throwing_engine::encrypt>(key, iv, input, output);
    BOOST_TEST(!result && result.error() == webcpp::crypto::error::backend_failure);
    BOOST_TEST(output == input);
    auto const sizes = webcpp::test::wiped_sizes();
    BOOST_TEST(std::ranges::count(sizes, sizeof(throwing_engine)) == 1);
    return boost::report_errors();
}
