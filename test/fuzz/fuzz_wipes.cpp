// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The wipe record of a fuzz program, linked into the replay and the libFuzzer build alike: this
// translation unit includes support/wipe_record.hpp, which defines secure's seam once for the
// program, and reads the record for target.hpp's fuzz_wipes, allocating nothing (the record's
// storage is fixed). Every program of test/fuzz/Jamfile is built with
// WEBCPP_SECURE_TEST_WIPE_RECORD.

#include "target.hpp"

#include "../support/wipe_record.hpp"

#include <algorithm>
#include <cstddef>

webcpp::crypto::test::fuzz_wipe_summary webcpp::crypto::test::fuzz_wipes(
    std::size_t size) noexcept {
    ::webcpp::test::wipe_log& log = ::webcpp::test::wipes;
    std::size_t const kept = std::min(log.count, log.entries.size());
    fuzz_wipe_summary summary{.count = log.count,
                              .not_zero = log.not_zero,
                              .of_size = 0,
                              .all_kept = log.count <= log.entries.size()};
    for (std::size_t index = 0; index < kept; ++index) {
        if (log.entries[index].size == size) {
            ++summary.of_size;
        }
    }
    log = {};
    return summary;
}
