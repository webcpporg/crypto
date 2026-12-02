// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The memory resources the tests lend a secp256k1 key pair: a key pair decoded without a resource
// takes its signing context from std::pmr::get_default_resource(), as from_secret without one
// does (curves/secp256k1/formats.hpp). lent_default_resource sets a resource as the program's
// default while it lives and puts the previous one back when it goes, an exception's unwinding
// included; block_resource serves a few signing contexts from blocks of its own, counted, with no
// allocator called (the formats test and the fuzz targets lend it); throwing_resource throws
// std::bad_alloc at every allocation, where exceptions are on.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_DEFAULT_RESOURCE_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_DEFAULT_RESOURCE_HPP

#include <webcpp/crypto/config.hpp>

#include <array>
#include <cstddef>
#include <memory_resource>
#include <new>

namespace webcpp::test {

/** Sets a resource as the program's default while it lives, and puts the previous one back. */
class lent_default_resource {
public:
    /**
     * Sets `lent` as the default.
     *
     * @param lent The resource, which outlives this object.
     */
    explicit lent_default_resource(std::pmr::memory_resource& lent) noexcept
        : previous_(std::pmr::set_default_resource(&lent)) {}

    lent_default_resource(lent_default_resource const&) = delete;
    lent_default_resource& operator=(lent_default_resource const&) = delete;
    lent_default_resource(lent_default_resource&&) = delete;
    lent_default_resource& operator=(lent_default_resource&&) = delete;

    /** Puts the previous default back. */
    ~lent_default_resource() { std::pmr::set_default_resource(previous_); }

private:
    std::pmr::memory_resource* previous_;
};

/**
 * `Blocks` blocks of `block_size` bytes, each a key pair's signing context, in buffers of its own:
 * it counts what it is asked and calls no allocator, so that a key pair decoded with it lent as
 * the default takes nothing from the heap. A request it cannot serve (a block larger than
 * `block_size` or more aligned than `std::max_align_t`, or none free) and a block not its own
 * given back are faults: `Fault::fail(what)`, which does not return.
 *
 * @tparam Blocks The number of blocks.
 * @tparam Fault The fault's handler: a type whose static `[[noreturn]] fail(char const*)` ends the
 * program the way its test fails.
 */
template <std::size_t Blocks, class Fault>
class block_resource final : public std::pmr::memory_resource {
public:
    /** The size of a block, more than libsecp256k1's preallocated context. */
    static constexpr std::size_t block_size = 1024;

    /** The blocks given out. */
    std::size_t allocated = 0;
    /** The blocks given back. */
    std::size_t deallocated = 0;

private:
    void* do_allocate(std::size_t size, std::size_t alignment) override {
        if (size > block_size || alignment > alignof(std::max_align_t)) {
            Fault::fail("a key pair asked for a block larger than the context's");
        }
        for (std::size_t index = 0; index < Blocks; ++index) {
            if (!taken_[index]) {
                taken_[index] = true;
                ++allocated;
                return blocks_[index].bytes.data();
            }
        }
        Fault::fail("a key pair's context was not given back: no block is free");
    }

    void do_deallocate(void* block, std::size_t /*size*/, std::size_t /*alignment*/) override {
        for (std::size_t index = 0; index < Blocks; ++index) {
            if (taken_[index] && block == blocks_[index].bytes.data()) {
                taken_[index] = false;
                ++deallocated;
                return;
            }
        }
        Fault::fail("a block not this resource's, or not given out, was given back");
    }

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }

    /** One block, aligned for any object. */
    struct block {
        /** Its bytes. */
        alignas(std::max_align_t) std::array<std::byte, block_size> bytes{};
    };

    std::array<block, Blocks> blocks_{};
    std::array<bool, Blocks> taken_{};
};

#ifndef WEBCPP_CRYPTO_NO_EXCEPTIONS
/** A memory resource whose every allocation throws `std::bad_alloc`. */
class throwing_resource final : public std::pmr::memory_resource {
private:
    void* do_allocate(std::size_t /*bytes*/, std::size_t /*alignment*/) override {
        throw std::bad_alloc();
    }

    void do_deallocate(void* /*pointer*/, std::size_t /*bytes*/,
                       std::size_t /*alignment*/) override {}

    [[nodiscard]] bool do_is_equal(std::pmr::memory_resource const& other) const noexcept override {
        return this == &other;
    }
};
#endif

}  // namespace webcpp::test

#endif  // WEBCPP_TEST_CRYPTO_SUPPORT_DEFAULT_RESOURCE_HPP
