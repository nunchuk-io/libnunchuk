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

#include "wallet.hpp"

#include <descriptor.h>
#include <random.h>
#include <utils/bip388.hpp>

#include <algorithm>
#include <array>
#include <ctime>

namespace nunchuk::bip138 {
namespace {

template <size_t N>
bool IsZero(const std::array<uint8_t, N>& value) {
  return std::all_of(value.begin(), value.end(),
                      [](uint8_t byte) { return byte == 0; });
}

template <size_t N>
void RandomBytes(std::array<uint8_t, N>& out) {
  std::array<unsigned char, N> bytes{};
  GetStrongRandBytes(bytes);
  std::copy(bytes.begin(), bytes.end(), out.begin());
}

Nonce RandomNonce() {
  Nonce nonce{};
  do {
    RandomBytes(nonce);
  } while (IsZero(nonce));
  return nonce;
}

std::vector<Secret> RandomDecoys(size_t count,
                                 const std::vector<Secret>& reserved) {
  std::vector<Secret> used = reserved;
  std::vector<Secret> decoys;
  decoys.reserve(count);
  while (decoys.size() < count) {
    Secret decoy{};
    RandomBytes(decoy);
    if (IsZero(decoy) ||
        std::find(used.begin(), used.end(), decoy) != used.end()) {
      continue;
    }
    used.push_back(decoy);
    decoys.push_back(decoy);
  }
  return decoys;
}

std::vector<DerivationPath> SignerPaths(const ::nunchuk::Wallet& wallet) {
  std::vector<DerivationPath> paths;
  for (const auto& signer : wallet.get_signers()) {
    const std::string& path = signer.get_derivation_path();
    if (path.empty() || path == "m") continue;
    paths.push_back(ParseDerivationPath(path));
  }
  return paths;
}

WalletBackup Documents(const ::nunchuk::Wallet& wallet) {
  const auto policy = ::nunchuk::GetBip388Policy(wallet);
  PolicyKeySet keys;
  keys.policy = policy.descriptor_template;
  keys.keys = policy.keys_info;
  const auto created = static_cast<int64_t>(wallet.get_create_date());
  return AccountBackup(
      wallet.get_descriptor(DescriptorPath::EXTERNAL_INTERNAL), std::move(keys),
      created > 0 ? created : 0, wallet.is_archived());
}

}  // namespace

std::vector<ContentItem> BackupDocuments(const ::nunchuk::Wallet& wallet) {
  return EncodeWalletBackup(Documents(wallet));
}

std::string ExportWalletBackup(const ::nunchuk::Wallet& wallet) {
  const auto documents = Documents(wallet);
  std::vector<std::string> descriptors;
  descriptors.reserve(documents.descriptors.sets.size());
  for (const auto& set : documents.descriptors.sets) {
    descriptors.push_back(set.descriptor);
  }
  std::vector<PolicyKeySet> policies;
  policies.reserve(documents.policies.sets.size());
  for (const auto& set : documents.policies.sets) {
    policies.push_back(PolicyKeySet{set.policy, set.keys});
  }

  const auto recipients = SelectRecipientKeys(descriptors, policies);
  std::vector<std::vector<uint8_t>> keys;
  keys.reserve(recipients.size());
  for (const auto& recipient : recipients) {
    keys.emplace_back(recipient.begin(), recipient.end());
  }
  const auto derived = DeriveSecrets(keys);

  EncryptBackupRequest request;
  request.keys = std::move(keys);
  request.items = EncodeWalletBackup(documents);
  request.derivation_paths = SignerPaths(wallet);
  request.store_common_paths = true;
  request.nonce = RandomNonce();
  request.decoys = RandomDecoys(DecoyBucket(derived.individual_secrets.size()) -
                                    derived.individual_secrets.size(),
                                derived.individual_secrets);
  return ToBase64(EncryptBackup(request));
}

::nunchuk::Wallet ImportWalletBackup(std::string_view backup,
                                     std::span<const uint8_t> key,
                                     const std::string& name) {
  const auto parsed = ParseWalletBackup(DecryptBackup(FromBase64(backup), key));
  if (parsed.descriptors.sets.size() != 1 ||
      parsed.descriptors.sets.front().change_descriptor) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "BIP138 backup does not contain one descriptor");
  }

  const auto& set = parsed.descriptors.sets.front();
  std::string error;
  auto wallet = ParseDescriptors(set.descriptor, error);
  if (!wallet) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           error.empty() ? "invalid BIP138 descriptor" : error);
  }
  wallet->set_name(name);
  if (set.birth_time.value_or(0) > 0) {
    wallet->set_create_date(static_cast<std::time_t>(*set.birth_time));
  }
  if (set.archived == true) wallet->set_archived(true);
  return *wallet;
}

}  // namespace nunchuk::bip138
