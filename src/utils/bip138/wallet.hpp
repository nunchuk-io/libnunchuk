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

#ifndef NUNCHUK_BIP138_WALLET_H
#define NUNCHUK_BIP138_WALLET_H

#include "bip138.hpp"

#include <nunchuk.h>

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace nunchuk::bip138 {

// Base64 BIP 138 backup of one wallet. The nonce and decoys are generated
// here. Each signer's account path is stored, including common paths.
// The wallet name is not part of the document.
std::string ExportWalletBackup(const Wallet& wallet);

// Decrypt with an extended public key already in hand (32-byte x-only or
// 33-byte compressed) and rebuild the wallet from the BIP 380 descriptor.
// `name` is assigned to the wallet; the backup does not carry a name.
// birth_time, when set, becomes the create date. archived is set only when
// the document says the wallet is archived.
Wallet ImportWalletBackup(std::string_view backup, std::span<const uint8_t> key,
                          const std::string& name);

}  // namespace nunchuk::bip138

#endif  // NUNCHUK_BIP138_WALLET_H
