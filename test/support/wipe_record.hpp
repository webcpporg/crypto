// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The test seam of webcpp::secure::detail::wipe, which every secure::erase_secret runs (crypto's,
// and codecs' in its secret results), recorded, as hash's test/support/wipe_record.hpp records it:
// a program built with WEBCPP_SECURE_TEST_WIPE_RECORD includes this header once, which defines the
// seam's function webcpp::secure::test::wipe_record. Each wipe is recorded in wipes, with where it
// began; wiped_sizes() returns the sizes of the wipes since its last call, wiped(first, count) says
// whether one of them covered count bytes from first, and clear_wipes() discards them, however
// many. Every one of them must have left only zero bytes.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_WIPE_RECORD_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_WIPE_RECORD_HPP

#ifndef WEBCPP_SECURE_TEST_WIPE_RECORD
#error "support/wipe_record.hpp is for a program built with WEBCPP_SECURE_TEST_WIPE_RECORD"
#endif

#include <webcpp/secure/detail/wipe.hpp>

#include <boost/core/lightweight_test.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace webcpp::test {

/** One wipe: the address of its first byte, as a number, and its size. */
struct wipe_entry {
    std::uintptr_t first = 0;
    std::size_t size = 0;
};

/**
 * The wipes since the last clear: the first ones, in order, how many, and how many found a byte
 * that was not zero. Fixed storage: the seam is noexcept and allocates nothing, so a wipe past the
 * storage is counted but not kept, and wiped_sizes() and wiped() report it.
 */
struct wipe_log {
    std::array<wipe_entry, 32> entries{};
    std::size_t count = 0;
    std::size_t not_zero = 0;
};

/** The seam's record, which secure::detail::wipe reaches through secure::test::wipe_record. */
// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the seam's record
inline wipe_log wipes;

/** The entries kept since the last clear; every wipe must have fit the record's storage. */
inline std::vector<wipe_entry> kept_wipes() {
    BOOST_TEST_LE(wipes.count, wipes.entries.size());
    return {wipes.entries.begin(), wipes.entries.begin() + static_cast<std::ptrdiff_t>(std::min(
                                                               wipes.count, wipes.entries.size()))};
}

/**
 * The sizes of the wipes since the last call, which clears the record; every wipe must have left
 * only zero bytes, and every one must have fit the record's storage.
 */
inline std::vector<std::size_t> wiped_sizes() {
    std::vector<std::size_t> sizes;
    for (wipe_entry const& entry : kept_wipes()) {
        sizes.push_back(entry.size);
    }
    BOOST_TEST_EQ(wipes.not_zero, 0U);
    wipes = {};
    return sizes;
}

/**
 * Whether a wipe since the last clear covered the `byte_count` bytes from `first`; every wipe must
 * have left only zero bytes. The record is kept.
 */
inline bool wiped(void const* first, std::size_t byte_count) {
    BOOST_TEST_EQ(wipes.not_zero, 0U);
    auto const begin = reinterpret_cast<std::uintptr_t>(first);
    std::vector<wipe_entry> const kept = kept_wipes();
    return std::ranges::any_of(kept, [&](wipe_entry const& entry) {
        return entry.first <= begin && begin + byte_count <= entry.first + entry.size;
    });
}

/**
 * Clears the record without reading it, however many wipes it counted (the work before a checked
 * step, which may wipe more often than the record keeps); every wipe must still have left only
 * zero bytes.
 */
inline void clear_wipes() {
    BOOST_TEST_EQ(wipes.not_zero, 0U);
    wipes = {};
}

}  // namespace webcpp::test

// The seam's function, declared by <webcpp/secure/detail/wipe.hpp>, defined once by the program
// that includes this header.
// NOLINTBEGIN(misc-definitions-in-headers)
void webcpp::secure::test::wipe_record(void const* wiped_data, std::size_t byte_count) noexcept {
    auto& log = ::webcpp::test::wipes;
    auto const* const bytes = static_cast<unsigned char const*>(wiped_data);
    // Checked here, so that the store cannot throw: the seam is noexcept. A wipe past the storage
    // is only counted, and the readers fail the test on it.
    if (log.count < log.entries.size()) {
        log.entries[log.count] = {.first = reinterpret_cast<std::uintptr_t>(wiped_data),
                                  .size = byte_count};
    }
    ++log.count;
    if (!std::all_of(bytes, bytes + byte_count, [](unsigned char b) { return b == 0; })) {
        ++log.not_zero;
    }
}

// NOLINTEND(misc-definitions-in-headers)

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_WIPE_RECORD_HPP
