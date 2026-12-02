// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The heap counter of the libFuzzer build, codecs' test/fuzz/libfuzzer_hooks.cpp copied:
// AddressSanitizer owns the allocator there, so the replay's replaced allocation functions
// (support/counting.hpp) cannot be, and the sanitizer's own malloc hooks count instead, called on
// every allocation of the program, through operator new or the C library. A hook counts the calling
// thread's allocations alone, so that another thread of libFuzzer's (its RSS watcher) cannot change
// a target's count; the count is a thread_local of the executable, read without allocating.

#include "target.hpp"

#include <sanitizer/allocator_interface.h>

#include <cstddef>

namespace {

// NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables): the hook's count
thread_local std::size_t counted_allocations = 0;

/** The malloc hook: counts one allocation of the calling thread. */
void count_allocation(void const volatile* /*block*/, std::size_t /*size*/) {
    ++counted_allocations;
}

/** The free hook, which the interface requires: a release changes no count. */
void ignore_release(void const volatile* /*block*/) {}

/**
 Installs the hooks; the sanitizer's C function throws nothing, which its declaration cannot say.

 @return Whether they are installed: the sanitizer holds five pairs at most.
*/
bool install_hooks() noexcept {
    return __sanitizer_install_malloc_and_free_hooks(&count_allocation, &ignore_release) != 0;
}

/** Whether the hooks are installed, at static initialisation, before libFuzzer runs a target. */
bool const hooks_installed = install_hooks();

}  // namespace

std::size_t webcpp::crypto::test::fuzz_allocations() noexcept {
    if (!hooks_installed) {
        fuzz_detail::mismatch("the sanitizer's malloc hooks are not installed");
    }
    return counted_allocations;
}
