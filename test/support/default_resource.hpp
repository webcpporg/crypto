// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The memory resources the tests lend a secp256k1 key pair: a key pair decoded without a resource
// takes its signing context from std::pmr::get_default_resource(), as from_secret without one
// does (curves/secp256k1/formats.hpp). lent_default_resource sets a resource as the program's
// default while it lives and puts the previous one back when it goes, an exception's unwinding
// included; throwing_resource throws std::bad_alloc at every allocation, where exceptions are on.

#ifndef WEBCPP_TEST_CRYPTO_SUPPORT_DEFAULT_RESOURCE_HPP
#define WEBCPP_TEST_CRYPTO_SUPPORT_DEFAULT_RESOURCE_HPP

#include <webcpp/crypto/config.hpp>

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
