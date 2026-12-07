// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// An empty measurement cannot pass. With exceptions disabled, the repository's
// boost::throw_exception handler must terminate before either callback runs.
#include "dudect.hpp"

#include <cstdlib>
#include <span>

int main() {
    std::span<int> const inputs;
    static_cast<void>(webcpp::test::twice_prepared(
        inputs, [](int, auto&, int&) { std::exit(0); }, [](int&) { std::exit(0); }));
    return 0;
}
