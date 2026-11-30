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

#include "bip138.hpp"

#include <utils/bip388.hpp>

namespace nunchuk::bip138 {

std::vector<ContentItem> BackupDocuments(const ::nunchuk::Wallet& wallet) {
  const auto policy = ::nunchuk::GetBip388Policy(wallet);
  PolicyKeySet keys;
  keys.policy = policy.descriptor_template;
  keys.keys = policy.keys_info;
  const auto created = static_cast<int64_t>(wallet.get_create_date());
  return EncodeWalletBackup(AccountBackup(
      wallet.get_descriptor(DescriptorPath::EXTERNAL_INTERNAL), std::move(keys),
      created > 0 ? created : 0, wallet.is_archived()));
}

}  // namespace nunchuk::bip138
