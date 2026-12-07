// Copyright (c) 2026 WebCpp.org
//
// Distributed under the Boost Software License, Version 1.0. (See
// accompanying file LICENSE_1_0.txt or copy at
// https://www.boost.org/LICENSE_1_0.txt)

// The lane browser's preparation target (firefox-image): on macOS, the Playwright image the
// _firefox drives run in (container.mjs), pulled by digest unless it is here, outside any drive's
// bound, so that the lane is one green b2 command on a fresh Mac; elsewhere nothing. A docker
// that is missing or not running, or a pull that fails, fails the target.
//
//   node prepare_image.mjs

import {image, prepareImage} from './container.mjs'

try {
    console.log(`prepare_image.mjs: ${image}: ${prepareImage({})}`)
} catch (error) {
    console.error(error.message)
    process.exitCode = 1
}
