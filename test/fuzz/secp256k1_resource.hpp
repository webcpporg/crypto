// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The memory a secp256k1 key pair a fuzz target decodes takes its signing context from: a key
// pair's value codecs make it with from_secret's default resource, std::pmr::get_default_resource()
// (curves/secp256k1/formats.hpp), which a target sets, once, to two blocks of its own, so that the
// decode allocates nothing from the heap, as target.hpp's fuzz_decode requires, and a block not
// given back, or a third asked for, ends the program.

#ifndef WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP
#define WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP

#include "target.hpp"

#include <array>
#include <cstddef>
#include <memory_resource>

namespace webcpp::crypto::test {

/** Two blocks in buffers of their own, each a key pair's signing context; no allocator is called.
 */
class fuzz_context_resource final : public std::pmr::memory_resource {
private:
    /** The size of a block, more than libsecp256k1's preallocated context. */
    static constexpr std::size_t block_size = 1024;

    void* do_allocate(std::size_t size, std::size_t alignment) override {
        fuzz_detail::expect(size <= block_size && alignment <= alignof(std::max_align_t),
                            "a key pair asked for a block larger than the context's");
        for (std::size_t index = 0; index < blocks_.size(); ++index) {
            if (!taken_[index]) {
                taken_[index] = true;
                return blocks_[index].bytes.data();
            }
        }
        fuzz_detail::mismatch("a key pair's context was not given back");
    }

    void do_deallocate(void* block, std::size_t /*size*/, std::size_t /*alignment*/) override {
        for (std::size_t index = 0; index < blocks_.size(); ++index) {
            if (block == blocks_[index].bytes.data()) {
                taken_[index] = false;
                return;
            }
        }
        fuzz_detail::mismatch("a block not this resource's was given back");
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }

    /** One block, aligned for any object. */
    struct block {
        /** Its bytes. */
        alignas(std::max_align_t) std::array<std::byte, block_size> bytes{};
    };

    std::array<block, 2> blocks_{};
    std::array<bool, 2> taken_{};
};

/** Makes the program's default memory resource a fuzz_context_resource, at its first call. */
inline void lend_context_resource() noexcept {
    static fuzz_context_resource resource;
    static std::pmr::memory_resource const* const previous =
        std::pmr::set_default_resource(&resource);
    static_cast<void>(previous);
}

}  // namespace webcpp::crypto::test

#endif  // WEBCPP_CRYPTO_TEST_FUZZ_SECP256K1_RESOURCE_HPP
