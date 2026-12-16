/*
 * This file is part of libnunchuk (https://github.com/nunchuk-io/libnunchuk).
 * Copyright (c) 2026 Enigmo.
 *
 * libnunchuk is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * libnunchuk is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with libnunchuk. If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef NUNCHUK_BIP138_LIANA_H
#define NUNCHUK_BIP138_LIANA_H

#include "bip138.hpp"

#include <nunchuk.h>

#include <string>

namespace nunchuk::bip138 {

// `data` is a raw Liana `.bip138` file, or the same backup in base64.
// `xpub` is any spendable extended key from that descriptor.
Wallet ParseLiana(const std::string& data, const std::string& xpub);

}  // namespace nunchuk::bip138

#endif  // NUNCHUK_BIP138_LIANA_H
