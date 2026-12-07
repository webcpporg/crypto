// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// Prepared-input measurements must reject contamination from preparing zero/random keys,
// while still detecting an early exit on those keys. The negative cases use the ordinary
// verdict and CI judge; both fixed seeds must detect the explicitly planted positive case.
#include "dudect.hpp"

#include <webcpp/crypto/authenticators/poly1305.hpp>
#include <webcpp/crypto/backends/sodium.hpp>
#include <webcpp/secure/timing_guard.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

namespace {

namespace test = webcpp::test;
using poly1305 = webcpp::crypto::authenticators::poly1305<webcpp::crypto::backends::sodium>;
using key_type = std::array<std::uint8_t, poly1305::key_size>;

/**
 * A planted early exit inside the library's timing guard, so DIT must not hide the leak.
 * @param key The zero or random key whose bytes control the early exit.
 */
void planted_early_exit(key_type const& key) {
    webcpp::secure::timing_guard const timing_scope;
    for (int scan = 0; scan < 16; ++scan) {
        for (auto const& byte : key) {
            if (static_cast<std::uint8_t const volatile&>(byte) != 0) {
                break;
            }
        }
    }
}

}  // namespace

// NOLINTNEXTLINE(misc-const-correctness): main's arguments have the type the standard gives them
int main(int argc, char** argv) {
    auto const selection =
        test::select_case(argc, argv, {"empty", "fixed_key", "planted_early_exit"});
    if (!selection) {
        return 2;
    }
    if (!test::report_data_independent_timing()) {
        return 1;
    }
    test::report_machine();
    constexpr std::size_t count = 2'000'000;
    std::vector<key_type> keys(count);
    std::span<key_type> const inputs(keys);
    key_type const zero{};
    key_type independent{};
    independent.fill(0x42);
    std::array<std::uint8_t, 64> message{};
    message.fill(0x17);
    if (!poly1305::authenticate(independent, message)) {
        return 1;
    }
    auto const prepare = [&](int which, auto& generator, key_type& input) {
        test::choose(which, generator, zero, input);
    };
    test::case_results results;
    if (selection->runs("empty")) {
        auto const measured = test::twice_prepared(inputs, prepare, [](key_type&) {});
        results.record("empty", "prepared empty", measured, true,
                       {{"prepared_key", keys.front().data()}});
    }
    if (selection->runs("fixed_key")) {
        auto const measured = test::twice_prepared(inputs, prepare, [&](key_type&) {
            static_cast<void>(poly1305::authenticate(independent, message));
        });
        results.record("fixed_key", "prepared fixed-key Poly1305", measured, true,
                       {
                           {"prepared_key", keys.front().data()},
                           {"key", independent.data()},
                           {"message", message.data()},
                       });
    }
    bool positive_passed = true;
    if (selection->runs("planted_early_exit")) {
        for (std::uint64_t seed : {20261011ULL, 20261012ULL}) {
            auto const measured = test::measure_prepared(seed, inputs, prepare, planted_early_exit);
            bool const found = test::printed(measured.t) >= 10;
            std::printf(
                "dudect expected_positive case=planted_early_exit seed=%llu t=%.2f "
                "threshold=10 detected=%s\n",
                static_cast<unsigned long long>(seed), test::printed(measured.t),
                found ? "yes" : "no");
            positive_passed = positive_passed && found;
        }
    }
    results.print();
    return positive_passed ? test::verdict(results.passes()) : 1;
}
