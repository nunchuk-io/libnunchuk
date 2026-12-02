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

#ifndef NUNCHUK_BIP138_H
#define NUNCHUK_BIP138_H

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace nunchuk {
class Wallet;
}

namespace nunchuk::bip138 {

inline constexpr char kMagic[] = "BIP138";
inline constexpr uint8_t kVersion = 0x01;
inline constexpr uint8_t kEncryptionChaCha20Poly1305 = 0x01;
inline constexpr size_t kXOnlySize = 32;
inline constexpr size_t kNonceSize = 12;
inline constexpr size_t kTagSize = 16;
inline constexpr uint8_t kContentEnd = 0x00;
inline constexpr uint8_t kContentBip = 0x01;
inline constexpr uint16_t kBip380 = 380;
inline constexpr uint16_t kBip388 = 388;
inline constexpr uint8_t kContentVendor = 0x02;
inline constexpr uint8_t kContentString = 0x03;
inline constexpr uint32_t kHardenedBit = 0x80000000u;

using XOnlyKey = std::array<uint8_t, kXOnlySize>;
using Secret = std::array<uint8_t, kXOnlySize>;
using Nonce = std::array<uint8_t, kNonceSize>;

struct DerivedSecrets {
  Secret decryption_secret{};
  std::vector<XOnlyKey> keys;
  std::vector<Secret> individual_secrets;
};

struct DerivationPath {
  std::vector<uint32_t> children;

  bool operator==(const DerivationPath&) const = default;
  bool operator<(const DerivationPath& other) const {
    return children < other.children;
  }
};

struct ContentType {
  uint8_t type = 0;
  std::vector<uint8_t> params;

  bool operator==(const ContentType&) const = default;

  static ContentType Bip(uint16_t number);
  static ContentType Vendor(std::vector<uint8_t> tag);
  static ContentType String();

  std::optional<uint16_t> bip_number() const;
};

struct ContentItem {
  ContentType type;
  std::vector<uint8_t> content;

  bool operator==(const ContentItem&) const = default;
};

struct ParsedContentType {
  ContentType type;
  size_t size = 0;
};

enum class PayloadPadding {
  None,
  Geometric,
};

struct Backup {
  uint8_t version = kVersion;
  std::vector<DerivationPath> derivation_paths;
  std::vector<Secret> individual_secrets;
  uint8_t encryption = kEncryptionChaCha20Poly1305;
  Nonce nonce{};
  std::vector<uint8_t> ciphertext;
};

struct EncryptBackupRequest {
  std::vector<std::vector<uint8_t>> keys;
  std::vector<DerivationPath> derivation_paths;
  std::vector<ContentItem> items;
  Nonce nonce{};
  std::vector<Secret> decoys;
  PayloadPadding padding = PayloadPadding::None;
  bool store_common_paths = false;
};

XOnlyKey NormalizeKey(std::span<const uint8_t> key);
XOnlyKey XpubRoot(std::string_view xpub);
DerivedSecrets DeriveSecrets(std::span<const std::vector<uint8_t>> keys);

std::vector<uint8_t> Encrypt(const Secret& key, const Nonce& nonce,
                             std::span<const uint8_t> plaintext);
std::vector<uint8_t> Decrypt(const Secret& key, const Nonce& nonce,
                             std::span<const uint8_t> ciphertext);

DerivationPath ParseDerivationPath(std::string_view path);
bool IsCommonDerivationPath(const DerivationPath& path);
std::vector<uint8_t> EncodeDerivationPaths(std::vector<DerivationPath> paths);
std::vector<DerivationPath> DecodeDerivationPaths(
    std::span<const uint8_t> bytes);

size_t DecoyBucket(size_t real_count);
std::vector<uint8_t> EncodeIndividualSecrets(std::vector<Secret> secrets);
std::vector<Secret> DecodeIndividualSecrets(std::span<const uint8_t> bytes);

std::vector<uint8_t> EncodeContentType(const ContentType& type);
ParsedContentType ParseContentType(std::span<const uint8_t> bytes);

size_t GeometricPayloadSize(size_t length);
std::vector<uint8_t> EncodePayload(const std::vector<ContentItem>& items,
                                   PayloadPadding padding = PayloadPadding::None);
std::vector<ContentItem> DecodePayload(std::span<const uint8_t> bytes);

std::vector<uint8_t> EncodeBackup(const Backup& backup);
Backup DecodeBackup(std::span<const uint8_t> bytes);

// Derivation paths stored in the cleartext header, as `m/...h`.
// Empty when the backup does not record any. No decryption key is required.
std::vector<std::string> BackupDerivationPaths(std::string_view backup);

std::string ToBase64(std::span<const uint8_t> bytes);
std::vector<uint8_t> FromBase64(std::string_view text);

std::vector<uint8_t> EncryptBackup(const EncryptBackupRequest& request);
std::vector<ContentItem> DecryptBackup(std::span<const uint8_t> backup,
                                       std::span<const uint8_t> key);

// BIP 388 policy: the template indexes keys_info with @0, @1, ...
struct PolicyKeySet {
  std::string policy;
  std::vector<std::string> keys;
};

// X-only roots that may decrypt every descriptor and policy in one backup.
// Sorted and unique. A root is eligible when its extended key has a trailing
// derivation, or it is a musig() participant. Literal keys and bare extended
// keys outside musig() are not recipients, and they also exclude that x-only
// root wherever else it appears. Throws when the set is empty.
std::vector<XOnlyKey> SelectRecipientKeys(
    std::span<const std::string> descriptors,
    std::span<const PolicyKeySet> policies = {});

// One BIP 380 descriptor set. A multipath descriptor covers receive and change,
// so change_descriptor is only used when descriptor has no `/<...>` expression.
struct DescriptorSet {
  std::string descriptor;
  std::optional<std::string> change_descriptor;
  std::optional<bool> archived;
  std::optional<std::pair<uint32_t, uint32_t>> range;
  std::optional<int64_t> birth_time;

  bool operator==(const DescriptorSet&) const = default;
};

struct DescriptorBackup {
  std::vector<DescriptorSet> sets;

  bool operator==(const DescriptorBackup&) const = default;
};

// One BIP 388 policy. keys are `[fingerprint/path]xpub` items, without a child step.
struct PolicySet {
  std::string policy;
  std::vector<std::string> keys;
  std::optional<bool> archived;
  std::optional<std::pair<uint32_t, uint32_t>> range;
  std::optional<int64_t> birth_time;

  bool operator==(const PolicySet&) const = default;
};

struct PolicyBackup {
  std::vector<PolicySet> sets;

  bool operator==(const PolicyBackup&) const = default;
};

struct WalletBackup {
  DescriptorBackup descriptors;
  PolicyBackup policies;

  bool operator==(const WalletBackup&) const = default;
};

std::string EncodeDescriptorBackup(const DescriptorBackup& backup);
DescriptorBackup ParseDescriptorBackup(std::string_view text);
std::string EncodePolicyBackup(const PolicyBackup& backup);
PolicyBackup ParsePolicyBackup(std::string_view text);

// Descriptor item first, then the policy item.
std::vector<ContentItem> EncodeWalletBackup(const WalletBackup& backup);
WalletBackup ParseWalletBackup(std::span<const ContentItem> items);

// One account: a checksummed multipath descriptor plus a BIP 388 policy.
// birth_time 0 is omitted. The policy checksum, if present, is removed.
WalletBackup AccountBackup(std::string descriptor, PolicyKeySet policy,
                           int64_t birth_time = 0, bool archived = false);

// BIP 380 uses DescriptorPath::EXTERNAL_INTERNAL. BIP 388 uses GetBip388Policy.
std::vector<ContentItem> BackupDocuments(const ::nunchuk::Wallet& wallet);

}  // namespace nunchuk::bip138

#endif  // NUNCHUK_BIP138_H
