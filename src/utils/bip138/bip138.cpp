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

#include <nunchuk.h>

#include <base58.h>
#include <crypto/sha256.h>
#include <util/strencodings.h>
#include <utils/json.hpp>

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <set>
#include <utility>

namespace nunchuk::bip138 {
namespace {

constexpr char kDecryptionTag[] = "BIP138_DECRYPTION_SECRET";
constexpr char kIndividualTag[] = "BIP138_INDIVIDUAL_SECRET";
constexpr XOnlyKey kNumsXOnly = {
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b,
    0x60, 0x35, 0xe9, 0x7a, 0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec,
    0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0};

[[noreturn]] void Fail(int code, const char* message) {
  throw NunchukException(code, message);
}

bool IsZero(std::span<const uint8_t> bytes) {
  return std::all_of(bytes.begin(), bytes.end(),
                      [](uint8_t byte) { return byte == 0; });
}

const unsigned char* Bytes(const uint8_t* data) {
  return reinterpret_cast<const unsigned char*>(data);
}

unsigned char* Bytes(uint8_t* data) {
  return reinterpret_cast<unsigned char*>(data);
}

Secret Sha256(std::span<const uint8_t> data) {
  Secret out{};
  CSHA256().Write(Bytes(data.data()), data.size()).Finalize(Bytes(out.data()));
  return out;
}

Secret TaggedHash(std::string_view tag, std::span<const uint8_t> message) {
  const auto tag_hash = Sha256(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(tag.data()), tag.size()));
  std::vector<uint8_t> buffer;
  buffer.reserve(tag_hash.size() * 2 + message.size());
  buffer.insert(buffer.end(), tag_hash.begin(), tag_hash.end());
  buffer.insert(buffer.end(), tag_hash.begin(), tag_hash.end());
  buffer.insert(buffer.end(), message.begin(), message.end());
  return Sha256(buffer);
}

Secret Xor(const Secret& left, const Secret& right) {
  Secret out{};
  for (size_t i = 0; i < out.size(); ++i) out[i] = left[i] ^ right[i];
  return out;
}

void AppendCompact(std::vector<uint8_t>& out, uint64_t value) {
  if (value < 253) {
    out.push_back(static_cast<uint8_t>(value));
    return;
  }
  if (value <= 0xffff) {
    out.push_back(253);
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
    return;
  }
  if (value <= 0xffffffffu) {
    out.push_back(254);
    for (int shift = 0; shift < 4; ++shift) {
      out.push_back(static_cast<uint8_t>(value >> (8 * shift)));
    }
    return;
  }
  out.push_back(255);
  for (int shift = 0; shift < 8; ++shift) {
    out.push_back(static_cast<uint8_t>(value >> (8 * shift)));
  }
}

void AppendU32BE(std::vector<uint8_t>& out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value >> 24));
  out.push_back(static_cast<uint8_t>(value >> 16));
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

class Cursor {
 public:
  explicit Cursor(std::span<const uint8_t> input) : input_(input) {}

  size_t offset() const { return offset_; }
  size_t remaining() const { return input_.size() - offset_; }
  std::span<const uint8_t> rest() const { return input_.subspan(offset_); }

  uint8_t ReadU8() {
    Require(1);
    return input_[offset_++];
  }

  void Read(std::span<uint8_t> out) {
    Require(out.size());
    std::copy(input_.begin() + offset_, input_.begin() + offset_ + out.size(),
              out.begin());
    offset_ += out.size();
  }

  uint32_t ReadU32BE() {
    uint8_t raw[4];
    Read(raw);
    return (uint32_t(raw[0]) << 24) | (uint32_t(raw[1]) << 16) |
           (uint32_t(raw[2]) << 8) | raw[3];
  }

  uint64_t ReadCompact() {
    Require(1);
    const uint8_t first = input_[offset_];
    if (first < 253) {
      ++offset_;
      return first;
    }
    if (first == 253) {
      Require(3);
      ++offset_;
      const uint64_t value =
          uint64_t(input_[offset_]) | (uint64_t(input_[offset_ + 1]) << 8);
      offset_ += 2;
      return value;
    }
    if (first == 254) {
      Require(5);
      ++offset_;
      uint64_t value = 0;
      for (int shift = 0; shift < 4; ++shift) {
        value |= uint64_t(input_[offset_++]) << (8 * shift);
      }
      return value;
    }
    Require(9);
    ++offset_;
    uint64_t value = 0;
    for (int shift = 0; shift < 8; ++shift) {
      value |= uint64_t(input_[offset_++]) << (8 * shift);
    }
    return value;
  }

  std::vector<uint8_t> ReadVector(uint64_t length) {
    if (length > remaining()) {
      Fail(NunchukException::INVALID_FORMAT, "truncated BIP138 field");
    }
    std::vector<uint8_t> out(static_cast<size_t>(length));
    Read(out);
    return out;
  }

 private:
  void Require(size_t count) const {
    if (remaining() < count) {
      Fail(NunchukException::INVALID_FORMAT, "truncated BIP138 encoding");
    }
  }

  std::span<const uint8_t> input_;
  size_t offset_ = 0;
};

bool BitAt(const std::vector<uint32_t>& limbs, size_t bit) {
  const size_t limb = bit / 32;
  if (limb >= limbs.size()) return false;
  return ((limbs[limb] >> (bit % 32)) & 1u) != 0;
}

struct BitWindow {
  uint64_t value = 0;
  bool higher = false;
};

BitWindow WindowAt(const std::vector<uint32_t>& limbs, size_t shift) {
  BitWindow window;
  for (int bit = 0; bit < 64; ++bit) {
    if (BitAt(limbs, shift + bit)) window.value |= uint64_t(1) << bit;
  }
  const size_t total_bits = limbs.size() * 32;
  for (size_t bit = shift + 64; bit < total_bits; ++bit) {
    if (BitAt(limbs, bit)) {
      window.higher = true;
      break;
    }
  }
  return window;
}

void MultiplyBy5(std::vector<uint32_t>& limbs) {
  uint64_t carry = 0;
  for (uint32_t& limb : limbs) {
    const uint64_t value = uint64_t(limb) * 5 + carry;
    limb = static_cast<uint32_t>(value);
    carry = value >> 32;
  }
  if (carry != 0) limbs.push_back(static_cast<uint32_t>(carry));
}

bool IsUtf8(std::span<const uint8_t> bytes) {
  size_t index = 0;
  while (index < bytes.size()) {
    const uint8_t lead = bytes[index];
    size_t width = 0;
    if (lead <= 0x7f) {
      width = 1;
    } else if ((lead & 0xe0) == 0xc0 && lead >= 0xc2) {
      width = 2;
    } else if ((lead & 0xf0) == 0xe0) {
      width = 3;
    } else if ((lead & 0xf8) == 0xf0 && lead <= 0xf4) {
      width = 4;
    } else {
      return false;
    }
    if (index + width > bytes.size()) return false;
    for (size_t extra = 1; extra < width; ++extra) {
      if ((bytes[index + extra] & 0xc0) != 0x80) return false;
    }
    if (width == 3 && lead == 0xe0 && bytes[index + 1] < 0xa0) return false;
    if (width == 3 && lead == 0xed && bytes[index + 1] >= 0xa0) return false;
    if (width == 4 && lead == 0xf0 && bytes[index + 1] < 0x90) return false;
    if (width == 4 && lead == 0xf4 && bytes[index + 1] > 0x8f) return false;
    index += width;
  }
  return true;
}

std::optional<std::vector<uint8_t>> ChaChaDecrypt(
    const Secret& key, const Nonce& nonce, std::span<const uint8_t> ciphertext) {
  if (ciphertext.size() < kTagSize) return std::nullopt;
  const size_t body_size = ciphertext.size() - kTagSize;
  if (body_size > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return std::nullopt;
  }
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (context == nullptr) return std::nullopt;
  const bool started =
      EVP_DecryptInit_ex(context, EVP_chacha20_poly1305(), nullptr, nullptr,
                         nullptr) == 1 &&
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_IVLEN, kNonceSize,
                          nullptr) == 1 &&
      EVP_DecryptInit_ex(context, nullptr, nullptr, Bytes(key.data()),
                         Bytes(nonce.data())) == 1;
  std::vector<uint8_t> plain(body_size + 1);
  int written = 0;
  int final_written = 0;
  const bool updated =
      started &&
      (body_size == 0 ||
       EVP_DecryptUpdate(context, Bytes(plain.data()), &written,
                         Bytes(ciphertext.data()),
                         static_cast<int>(body_size)) == 1);
  const auto tag = ciphertext.subspan(body_size);
  const bool verified =
      updated &&
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_TAG, kTagSize,
                          const_cast<uint8_t*>(tag.data())) == 1 &&
      EVP_DecryptFinal_ex(context, Bytes(plain.data()) + written,
                          &final_written) == 1;
  EVP_CIPHER_CTX_free(context);
  if (!verified) return std::nullopt;
  plain.resize(static_cast<size_t>(written + final_written));
  return plain;
}

template <typename T>
void SortUnique(std::vector<T>& values) {
  std::sort(values.begin(), values.end());
  values.erase(std::unique(values.begin(), values.end()), values.end());
}

uint32_t Hardened(uint32_t index) { return index | kHardenedBit; }

}  // namespace

ContentType ContentType::Bip(uint16_t number) {
  ContentType type;
  type.type = kContentBip;
  type.params = {static_cast<uint8_t>(number >> 8),
                 static_cast<uint8_t>(number)};
  return type;
}

ContentType ContentType::Vendor(std::vector<uint8_t> tag) {
  ContentType type;
  type.type = kContentVendor;
  type.params = std::move(tag);
  return type;
}

ContentType ContentType::String() {
  ContentType type;
  type.type = kContentString;
  return type;
}

std::optional<uint16_t> ContentType::bip_number() const {
  if (type != kContentBip || params.size() != 2) return std::nullopt;
  return static_cast<uint16_t>((uint16_t(params[0]) << 8) | params[1]);
}

XOnlyKey NormalizeKey(std::span<const uint8_t> key) {
  XOnlyKey out{};
  if (key.size() == kXOnlySize) {
    std::copy(key.begin(), key.end(), out.begin());
    return out;
  }
  if (key.size() == kXOnlySize + 1 && (key[0] == 0x02 || key[0] == 0x03)) {
    std::copy(key.begin() + 1, key.end(), out.begin());
    return out;
  }
  Fail(NunchukException::INVALID_PARAMETER,
       "BIP138 key must be x-only or compressed");
}

DerivedSecrets DeriveSecrets(std::span<const std::vector<uint8_t>> keys) {
  DerivedSecrets derived;
  for (const auto& key : keys) {
    const XOnlyKey xonly = NormalizeKey(key);
    if (xonly == kNumsXOnly) continue;
    derived.keys.push_back(xonly);
  }
  SortUnique(derived.keys);
  if (derived.keys.empty() || derived.keys.size() > 255) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 recipient set is empty");
  }

  std::vector<uint8_t> material;
  material.reserve(derived.keys.size() * kXOnlySize);
  for (const auto& key : derived.keys) {
    material.insert(material.end(), key.begin(), key.end());
  }
  derived.decryption_secret = TaggedHash(kDecryptionTag, material);
  derived.individual_secrets.reserve(derived.keys.size());
  for (const auto& key : derived.keys) {
    const Secret individual = TaggedHash(kIndividualTag, key);
    const Secret masked = Xor(derived.decryption_secret, individual);
    if (IsZero(masked)) {
      Fail(NunchukException::INVALID_STATE, "BIP138 individual secret is zero");
    }
    derived.individual_secrets.push_back(masked);
  }
  return derived;
}

std::vector<uint8_t> Encrypt(const Secret& key, const Nonce& nonce,
                             std::span<const uint8_t> plaintext) {
  if (IsZero(nonce)) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 nonce is zero");
  }
  if (plaintext.empty() ||
      plaintext.size() >
          static_cast<size_t>(std::numeric_limits<int>::max())) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 plaintext is empty");
  }
  EVP_CIPHER_CTX* context = EVP_CIPHER_CTX_new();
  if (context == nullptr ||
      EVP_EncryptInit_ex(context, EVP_chacha20_poly1305(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_SET_IVLEN, kNonceSize,
                          nullptr) != 1 ||
      EVP_EncryptInit_ex(context, nullptr, nullptr, Bytes(key.data()),
                         Bytes(nonce.data())) != 1) {
    EVP_CIPHER_CTX_free(context);
    Fail(NunchukException::INVALID_STATE, "BIP138 encryption failed");
  }
  std::vector<uint8_t> out(plaintext.size() + kTagSize);
  int written = 0;
  int final_written = 0;
  const bool updated =
      EVP_EncryptUpdate(context, Bytes(out.data()), &written,
                        Bytes(plaintext.data()),
                        static_cast<int>(plaintext.size())) == 1 &&
      EVP_EncryptFinal_ex(context, Bytes(out.data()) + written,
                          &final_written) == 1 &&
      EVP_CIPHER_CTX_ctrl(context, EVP_CTRL_AEAD_GET_TAG, kTagSize,
                          out.data() + written + final_written) == 1;
  EVP_CIPHER_CTX_free(context);
  if (!updated) Fail(NunchukException::INVALID_STATE, "BIP138 encryption failed");
  out.resize(static_cast<size_t>(written + final_written) + kTagSize);
  return out;
}

std::vector<uint8_t> Decrypt(const Secret& key, const Nonce& nonce,
                             std::span<const uint8_t> ciphertext) {
  if (IsZero(nonce)) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 nonce is zero");
  }
  auto plain = ChaChaDecrypt(key, nonce, ciphertext);
  if (!plain) Fail(NunchukException::DECRYPT_FAIL, "BIP138 decryption failed");
  return *plain;
}

DerivationPath ParseDerivationPath(std::string_view path) {
  if (path.size() < 3 || path[0] != 'm' || path[1] != '/') {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 derivation path");
  }
  DerivationPath parsed;
  size_t cursor = 2;
  while (cursor < path.size()) {
    const size_t start = cursor;
    while (cursor < path.size() && path[cursor] >= '0' && path[cursor] <= '9') {
      ++cursor;
    }
    if (start == cursor) {
      Fail(NunchukException::INVALID_PARAMETER,
           "invalid BIP138 derivation path");
    }
    unsigned long long index = 0;
    try {
      index = std::stoull(std::string(path.substr(start, cursor - start)));
    } catch (const std::exception&) {
      Fail(NunchukException::INVALID_PARAMETER,
           "invalid BIP138 derivation path");
    }
    if (index > 0x7fffffffull) {
      Fail(NunchukException::INVALID_PARAMETER,
           "BIP138 derivation index is out of range");
    }
    bool hardened = false;
    if (cursor < path.size() && (path[cursor] == '\'' || path[cursor] == 'h')) {
      hardened = true;
      ++cursor;
    }
    if (cursor < path.size()) {
      if (path[cursor] != '/') {
        Fail(NunchukException::INVALID_PARAMETER,
             "invalid BIP138 derivation path");
      }
      ++cursor;
      if (cursor == path.size()) {
        Fail(NunchukException::INVALID_PARAMETER,
             "invalid BIP138 derivation path");
      }
    }
    uint32_t child = static_cast<uint32_t>(index);
    if (hardened) child |= kHardenedBit;
    parsed.children.push_back(child);
  }
  if (parsed.children.empty() || parsed.children.size() > 255) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 derivation path");
  }
  return parsed;
}

bool IsCommonDerivationPath(const DerivationPath& path) {
  const auto& children = path.children;
  const auto matches_account = [&](uint32_t child) {
    for (uint32_t account = 0; account <= 9; ++account) {
      if (child == Hardened(account)) return true;
    }
    return false;
  };
  const bool coin = children.size() >= 2 &&
                    (children[1] == Hardened(0) || children[1] == Hardened(1));
  if (children.size() == 4 && children[0] == Hardened(48) && coin &&
      matches_account(children[2]) &&
      (children[3] == Hardened(1) || children[3] == Hardened(2))) {
    return true;
  }
  if (children.size() == 3 && coin && matches_account(children[2])) {
    for (uint32_t purpose : {44u, 49u, 84u, 86u, 87u}) {
      if (children[0] == Hardened(purpose)) return true;
    }
  }
  return false;
}

std::vector<uint8_t> EncodeDerivationPaths(std::vector<DerivationPath> paths) {
  SortUnique(paths);
  if (paths.size() > 255) {
    Fail(NunchukException::INVALID_PARAMETER,
         "too many BIP138 derivation paths");
  }
  std::vector<uint8_t> out;
  out.push_back(static_cast<uint8_t>(paths.size()));
  for (const auto& path : paths) {
    if (path.children.empty() || path.children.size() > 255) {
      Fail(NunchukException::INVALID_PARAMETER,
           "invalid BIP138 derivation path");
    }
    out.push_back(static_cast<uint8_t>(path.children.size()));
    for (uint32_t child : path.children) AppendU32BE(out, child);
  }
  return out;
}

std::vector<DerivationPath> DecodeDerivationPaths(
    std::span<const uint8_t> bytes) {
  Cursor cursor(bytes);
  const uint8_t count = cursor.ReadU8();
  std::vector<DerivationPath> paths;
  paths.reserve(count);
  for (uint8_t index = 0; index < count; ++index) {
    const uint8_t child_count = cursor.ReadU8();
    if (child_count == 0) {
      Fail(NunchukException::INVALID_FORMAT, "empty BIP138 derivation path");
    }
    DerivationPath path;
    path.children.reserve(child_count);
    for (uint8_t child = 0; child < child_count; ++child) {
      path.children.push_back(cursor.ReadU32BE());
    }
    paths.push_back(std::move(path));
  }
  if (cursor.remaining() != 0) {
    Fail(NunchukException::INVALID_FORMAT, "trailing BIP138 derivation bytes");
  }
  SortUnique(paths);
  return paths;
}

size_t DecoyBucket(size_t real_count) {
  if (real_count == 0 || real_count > 255) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 secret count");
  }
  size_t bucket = 5;
  while (bucket < real_count) bucket *= 2;
  return std::min(bucket, size_t{255});
}

std::vector<uint8_t> EncodeIndividualSecrets(std::vector<Secret> secrets) {
  SortUnique(secrets);
  if (secrets.empty() || secrets.size() > 255) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 secret count");
  }
  std::vector<uint8_t> out;
  out.reserve(1 + secrets.size() * kXOnlySize);
  out.push_back(static_cast<uint8_t>(secrets.size()));
  for (const auto& secret : secrets) {
    out.insert(out.end(), secret.begin(), secret.end());
  }
  return out;
}

std::vector<Secret> DecodeIndividualSecrets(std::span<const uint8_t> bytes) {
  Cursor cursor(bytes);
  const uint8_t count = cursor.ReadU8();
  if (count == 0) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 secret list is empty");
  }
  std::vector<Secret> secrets;
  secrets.reserve(count);
  for (uint8_t index = 0; index < count; ++index) {
    Secret secret{};
    cursor.Read(secret);
    secrets.push_back(secret);
  }
  if (cursor.remaining() != 0) {
    Fail(NunchukException::INVALID_FORMAT, "trailing BIP138 secret bytes");
  }
  SortUnique(secrets);
  return secrets;
}

std::vector<uint8_t> EncodeContentType(const ContentType& type) {
  if (type.type == kContentEnd || type.type >= 0x80) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 content type");
  }
  std::vector<uint8_t> out;
  out.push_back(type.type);
  if (type.type == kContentBip) {
    if (type.params.size() != 2) {
      Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 BIP number");
    }
    out.insert(out.end(), type.params.begin(), type.params.end());
    return out;
  }
  if (type.type == kContentString && !type.params.empty()) {
    Fail(NunchukException::INVALID_PARAMETER,
         "BIP138 string content has metadata");
  }
  AppendCompact(out, type.params.size());
  out.insert(out.end(), type.params.begin(), type.params.end());
  return out;
}

ParsedContentType ParseContentType(std::span<const uint8_t> bytes) {
  Cursor cursor(bytes);
  ParsedContentType parsed;
  parsed.type.type = cursor.ReadU8();
  if (parsed.type.type == kContentEnd || parsed.type.type >= 0x80) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 content type");
  }
  if (parsed.type.type == kContentBip) {
    parsed.type.params.resize(2);
    cursor.Read(parsed.type.params);
  } else {
    parsed.type.params = cursor.ReadVector(cursor.ReadCompact());
    if (parsed.type.type == kContentString && !parsed.type.params.empty()) {
      Fail(NunchukException::INVALID_FORMAT,
           "BIP138 string content has metadata");
    }
  }
  parsed.size = cursor.offset();
  return parsed;
}

size_t GeometricPayloadSize(size_t length) {
  std::vector<uint32_t> numerator = {10240};
  size_t shift = 0;
  while (true) {
    const BitWindow window = WindowAt(numerator, shift);
    if (window.higher) {
      Fail(NunchukException::INVALID_PARAMETER, "BIP138 padding is too large");
    }
    if (window.value >= length) return static_cast<size_t>(window.value);
    MultiplyBy5(numerator);
    shift += 2;
  }
}

std::vector<uint8_t> EncodePayload(const std::vector<ContentItem>& items,
                                   PayloadPadding padding) {
  if (items.empty()) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 payload is empty");
  }
  std::vector<uint8_t> out;
  for (const auto& item : items) {
    if (item.content.empty() ||
        item.content.size() >
            static_cast<size_t>(std::numeric_limits<int>::max())) {
      Fail(NunchukException::INVALID_PARAMETER, "BIP138 content is empty");
    }
    if (item.type.type == kContentString && !IsUtf8(item.content)) {
      Fail(NunchukException::INVALID_PARAMETER,
           "BIP138 string content is not UTF-8");
    }
    const auto header = EncodeContentType(item.type);
    out.insert(out.end(), header.begin(), header.end());
    AppendCompact(out, item.content.size());
    out.insert(out.end(), item.content.begin(), item.content.end());
  }
  if (padding == PayloadPadding::Geometric) {
    out.resize(GeometricPayloadSize(out.size()), 0);
  }
  return out;
}

std::vector<ContentItem> DecodePayload(std::span<const uint8_t> bytes) {
  if (bytes.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 payload is empty");
  }
  Cursor cursor(bytes);
  std::vector<ContentItem> items;
  while (cursor.remaining() != 0) {
    if (bytes[cursor.offset()] == kContentEnd) break;
    const auto header = ParseContentType(cursor.rest());
    // ParseContentType reads a prefix. Advance by its consumed size.
    std::vector<uint8_t> skip(header.size);
    cursor.Read(skip);
    ContentItem item;
    item.type = header.type;
    item.content = cursor.ReadVector(cursor.ReadCompact());
    if (item.type.type == kContentString && !IsUtf8(item.content)) {
      Fail(NunchukException::INVALID_FORMAT,
           "BIP138 string content is not UTF-8");
    }
    items.push_back(std::move(item));
  }
  if (items.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 payload is empty");
  }
  return items;
}

std::vector<uint8_t> EncodeBackup(const Backup& backup) {
  if (backup.version != kVersion) {
    Fail(NunchukException::INVALID_PARAMETER, "unsupported BIP138 version");
  }
  if (backup.encryption != kEncryptionChaCha20Poly1305) {
    Fail(NunchukException::INVALID_PARAMETER,
         "unsupported BIP138 encryption");
  }
  if (IsZero(backup.nonce)) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 nonce is zero");
  }
  if (backup.ciphertext.empty()) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 ciphertext is empty");
  }
  std::vector<uint8_t> out;
  out.insert(out.end(), kMagic, kMagic + 6);
  out.push_back(backup.version);
  const auto paths = EncodeDerivationPaths(backup.derivation_paths);
  const auto secrets = EncodeIndividualSecrets(backup.individual_secrets);
  out.insert(out.end(), paths.begin(), paths.end());
  out.insert(out.end(), secrets.begin(), secrets.end());
  out.push_back(backup.encryption);
  out.insert(out.end(), backup.nonce.begin(), backup.nonce.end());
  AppendCompact(out, backup.ciphertext.size());
  out.insert(out.end(), backup.ciphertext.begin(), backup.ciphertext.end());
  return out;
}

Backup DecodeBackup(std::span<const uint8_t> bytes) {
  Cursor cursor(bytes);
  uint8_t magic[6];
  cursor.Read(magic);
  if (std::memcmp(magic, kMagic, 6) != 0) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 magic");
  }
  Backup backup;
  backup.version = cursor.ReadU8();
  if (backup.version != kVersion) {
    Fail(NunchukException::INVALID_FORMAT, "unsupported BIP138 version");
  }
  const uint8_t path_count = cursor.ReadU8();
  for (uint8_t index = 0; index < path_count; ++index) {
    const uint8_t child_count = cursor.ReadU8();
    if (child_count == 0) {
      Fail(NunchukException::INVALID_FORMAT, "empty BIP138 derivation path");
    }
    DerivationPath path;
    for (uint8_t child = 0; child < child_count; ++child) {
      path.children.push_back(cursor.ReadU32BE());
    }
    backup.derivation_paths.push_back(std::move(path));
  }
  SortUnique(backup.derivation_paths);
  const uint8_t secret_count = cursor.ReadU8();
  if (secret_count == 0) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 secret list is empty");
  }
  for (uint8_t index = 0; index < secret_count; ++index) {
    Secret secret{};
    cursor.Read(secret);
    backup.individual_secrets.push_back(secret);
  }
  SortUnique(backup.individual_secrets);
  backup.encryption = cursor.ReadU8();
  if (backup.encryption == 0x00) {
    Fail(NunchukException::INVALID_FORMAT, "reserved BIP138 encryption");
  }
  cursor.Read(backup.nonce);
  if (IsZero(backup.nonce)) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 nonce is zero");
  }
  backup.ciphertext = cursor.ReadVector(cursor.ReadCompact());
  return backup;
}

namespace {

std::string FormatDerivationPath(const DerivationPath& path) {
  std::string text = "m";
  for (const uint32_t child : path.children) {
    text += '/';
    text += std::to_string(child & ~kHardenedBit);
    if ((child & kHardenedBit) != 0) text += 'h';
  }
  return text;
}

}  // namespace

std::vector<std::string> BackupDerivationPaths(std::string_view backup) {
  const Backup decoded = DecodeBackup(FromBase64(backup));
  std::vector<std::string> paths;
  paths.reserve(decoded.derivation_paths.size());
  for (const auto& path : decoded.derivation_paths) {
    paths.push_back(FormatDerivationPath(path));
  }
  return paths;
}

std::string ToBase64(std::span<const uint8_t> bytes) {
  return EncodeBase64(std::span<const unsigned char>(Bytes(bytes.data()),
                                                     bytes.size()));
}

std::vector<uint8_t> FromBase64(std::string_view text) {
  const auto decoded = DecodeBase64(text);
  if (!decoded) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 base64");
  }
  return {decoded->begin(), decoded->end()};
}

std::vector<uint8_t> EncryptBackup(const EncryptBackupRequest& request) {
  const auto derived = DeriveSecrets(request.keys);
  const size_t bucket = DecoyBucket(derived.individual_secrets.size());
  if (request.decoys.size() != bucket - derived.individual_secrets.size()) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 decoy count");
  }
  std::vector<Secret> secrets = derived.individual_secrets;
  for (const auto& decoy : request.decoys) {
    if (IsZero(decoy) ||
        std::find(secrets.begin(), secrets.end(), decoy) != secrets.end()) {
      Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 decoy");
    }
    secrets.push_back(decoy);
  }

  std::vector<DerivationPath> paths;
  for (const auto& path : request.derivation_paths) {
    if (!request.store_common_paths && IsCommonDerivationPath(path)) continue;
    paths.push_back(path);
  }

  const auto payload = EncodePayload(request.items, request.padding);
  Backup backup;
  backup.derivation_paths = std::move(paths);
  backup.individual_secrets = std::move(secrets);
  backup.nonce = request.nonce;
  backup.ciphertext = Encrypt(derived.decryption_secret, request.nonce, payload);
  return EncodeBackup(backup);
}

std::vector<ContentItem> DecryptBackup(std::span<const uint8_t> backup,
                                       std::span<const uint8_t> key) {
  const Backup decoded = DecodeBackup(backup);
  if (decoded.encryption != kEncryptionChaCha20Poly1305) {
    Fail(NunchukException::INVALID_FORMAT, "unsupported BIP138 encryption");
  }
  const XOnlyKey xonly = NormalizeKey(key);
  const Secret individual = TaggedHash(kIndividualTag, xonly);
  for (const auto& masked : decoded.individual_secrets) {
    const Secret secret = Xor(individual, masked);
    const auto plain = ChaChaDecrypt(secret, decoded.nonce, decoded.ciphertext);
    if (!plain) continue;
    return DecodePayload(*plain);
  }
  Fail(NunchukException::DECRYPT_FAIL, "BIP138 decryption failed");
}

namespace {

constexpr int kExtKeySize = 78;
constexpr int kExtPubOffset = 45;

bool IsTokenChar(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

void SkipSpace(std::string_view text, size_t& index) {
  while (index < text.size() &&
         std::isspace(static_cast<unsigned char>(text[index]))) {
    ++index;
  }
}

bool XOnlyFromExtKey(std::string_view token, XOnlyKey& out) {
  std::vector<unsigned char> decoded;
  if (!DecodeBase58Check(std::string(token), decoded, kExtKeySize) ||
      decoded.size() != kExtKeySize) {
    return false;
  }
  const unsigned char* pubkey = decoded.data() + kExtPubOffset;
  if (pubkey[0] != 0x02 && pubkey[0] != 0x03) return false;
  std::copy(pubkey + 1, pubkey + 1 + kXOnlySize, out.begin());
  return true;
}

bool XOnlyFromLiteral(std::string_view token, XOnlyKey& out) {
  if (!IsHex(token) ||
      (token.size() != 64 && token.size() != 66 && token.size() != 130)) {
    return false;
  }
  const auto bytes = ParseHex(token);
  if (token.size() == 64 && bytes.size() == kXOnlySize) {
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return true;
  }
  if (token.size() == 66 && bytes.size() == 33 &&
      (bytes[0] == 0x02 || bytes[0] == 0x03)) {
    std::copy(bytes.begin() + 1, bytes.end(), out.begin());
    return true;
  }
  if (token.size() == 130 && bytes.size() == 65 && bytes[0] == 0x04) {
    std::copy(bytes.begin() + 1, bytes.begin() + 1 + kXOnlySize, out.begin());
    return true;
  }
  return false;
}

// Consumes one derivation step. Returns false when the cursor is not on '/'.
bool ParseStep(std::string_view text, size_t& index) {
  if (index >= text.size() || text[index] != '/') return false;
  ++index;
  if (index >= text.size()) {
    Fail(NunchukException::INVALID_FORMAT, "truncated BIP138 derivation");
  }
  if (text[index] == '*') {
    ++index;
    while (index < text.size() && text[index] == '*') ++index;
    if (index < text.size() && (text[index] == '\'' || text[index] == 'h')) {
      ++index;
    }
    return true;
  }
  if (text[index] == '<') {
    ++index;
    int parts = 0;
    while (true) {
      if (index >= text.size() ||
          !std::isdigit(static_cast<unsigned char>(text[index]))) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 multipath");
      }
      while (index < text.size() &&
             std::isdigit(static_cast<unsigned char>(text[index]))) {
        ++index;
      }
      if (index < text.size() && (text[index] == '\'' || text[index] == 'h')) {
        ++index;
      }
      ++parts;
      if (index < text.size() && text[index] == ';') {
        ++index;
        continue;
      }
      if (index < text.size() && text[index] == '>') {
        ++index;
        break;
      }
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 multipath");
    }
    if (parts < 2) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 multipath");
    }
    return true;
  }
  if (!std::isdigit(static_cast<unsigned char>(text[index]))) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 derivation");
  }
  while (index < text.size() &&
         std::isdigit(static_cast<unsigned char>(text[index]))) {
    ++index;
  }
  if (index < text.size() && (text[index] == '\'' || text[index] == 'h')) {
    ++index;
  }
  return true;
}

bool ParseTrailing(std::string_view text, size_t& index) {
  bool any = false;
  while (ParseStep(text, index)) any = true;
  return any;
}

void ParseOrigin(std::string_view text, size_t& index) {
  if (index >= text.size() || text[index] != '[') {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key origin");
  }
  ++index;
  if (index + 8 > text.size()) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key origin");
  }
  for (int n = 0; n < 8; ++n) {
    if (!std::isxdigit(static_cast<unsigned char>(text[index + n]))) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key origin");
    }
  }
  index += 8;
  while (index < text.size() && text[index] == '/') {
    ++index;
    if (index >= text.size() ||
        !std::isdigit(static_cast<unsigned char>(text[index]))) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key origin");
    }
    while (index < text.size() &&
           std::isdigit(static_cast<unsigned char>(text[index]))) {
      ++index;
    }
    if (index < text.size() && (text[index] == '\'' || text[index] == 'h')) {
      ++index;
    }
  }
  if (index >= text.size() || text[index] != ']') {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key origin");
  }
  ++index;
}

struct SeenKey {
  XOnlyKey xonly{};
  bool literal = false;
  bool trailing = false;
};

SeenKey ParseKeyToken(std::string_view text, size_t& index) {
  if (index >= text.size() || !IsTokenChar(text[index])) {
    Fail(NunchukException::INVALID_FORMAT, "missing BIP138 key");
  }
  const size_t begin = index;
  while (index < text.size() && IsTokenChar(text[index])) ++index;
  const auto token = text.substr(begin, index - begin);
  if (index < text.size() && text[index] == '(') {
    Fail(NunchukException::INVALID_FORMAT, "missing BIP138 key");
  }
  SeenKey key;
  if (XOnlyFromLiteral(token, key.xonly)) {
    key.literal = true;
    if (index < text.size() && text[index] == '/') {
      Fail(NunchukException::INVALID_FORMAT, "literal BIP138 key has a path");
    }
    return key;
  }
  if (!XOnlyFromExtKey(token, key.xonly)) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 extended key");
  }
  key.trailing = ParseTrailing(text, index);
  return key;
}

SeenKey ParseKeyExpression(std::string_view text) {
  const auto checksum = text.find('#');
  if (checksum != std::string_view::npos) text = text.substr(0, checksum);
  size_t index = 0;
  SkipSpace(text, index);
  if (index < text.size() && text[index] == '[') ParseOrigin(text, index);
  SeenKey key = ParseKeyToken(text, index);
  SkipSpace(text, index);
  if (index != text.size()) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key expression");
  }
  return key;
}

void Account(const SeenKey& key, bool in_musig, std::set<XOnlyKey>& candidates,
             std::set<XOnlyKey>& exposed) {
  if (key.xonly == kNumsXOnly) return;
  if (key.literal) {
    exposed.insert(key.xonly);
    return;
  }
  if (in_musig || key.trailing) candidates.insert(key.xonly);
  if (!in_musig && !key.trailing) exposed.insert(key.xonly);
}

bool InMusig(const std::vector<uint8_t>& frames) {
  return std::find(frames.begin(), frames.end(), uint8_t{1}) != frames.end();
}

void Scan(std::string_view text, const std::vector<std::string>* keys,
          std::set<XOnlyKey>& candidates, std::set<XOnlyKey>& exposed) {
  const auto checksum = text.find('#');
  if (checksum != std::string_view::npos) text = text.substr(0, checksum);
  std::vector<uint8_t> frames;
  size_t index = 0;
  while (index < text.size()) {
    const char c = text[index];
    if (std::isspace(static_cast<unsigned char>(c)) || c == ',' || c == '{' ||
        c == '}' || c == ':') {
      ++index;
      continue;
    }
    if (c == ')') {
      if (frames.empty()) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 descriptor");
      }
      frames.pop_back();
      ++index;
      continue;
    }
    if (c == '/') {
      ParseTrailing(text, index);
      continue;
    }
    if (c == '[') {
      ParseOrigin(text, index);
      SeenKey key = ParseKeyToken(text, index);
      Account(key, InMusig(frames), candidates, exposed);
      continue;
    }
    if (c == '@') {
      if (keys == nullptr) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key placeholder");
      }
      ++index;
      if (index >= text.size() ||
          !std::isdigit(static_cast<unsigned char>(text[index]))) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key placeholder");
      }
      size_t slot = 0;
      int digits = 0;
      while (index < text.size() &&
             std::isdigit(static_cast<unsigned char>(text[index]))) {
        slot = slot * 10 + static_cast<size_t>(text[index] - '0');
        ++index;
        if (++digits > 9) {
          Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key placeholder");
        }
      }
      const bool templated = ParseTrailing(text, index);
      if (slot >= keys->size()) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 key placeholder");
      }
      SeenKey key = ParseKeyExpression((*keys)[slot]);
      key.trailing = key.trailing || templated;
      Account(key, InMusig(frames), candidates, exposed);
      continue;
    }
    if (!IsTokenChar(c)) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 descriptor");
    }
    const size_t begin = index;
    while (index < text.size() && IsTokenChar(text[index])) ++index;
    const auto token = text.substr(begin, index - begin);
    if (index < text.size() && text[index] == '(') {
      frames.push_back(token == "musig" ? 1 : 0);
      ++index;
      continue;
    }
    SeenKey key;
    if (XOnlyFromLiteral(token, key.xonly)) {
      key.literal = true;
      if (index < text.size() && text[index] == '/') {
        Fail(NunchukException::INVALID_FORMAT, "literal BIP138 key has a path");
      }
    } else if (XOnlyFromExtKey(token, key.xonly)) {
      key.trailing = ParseTrailing(text, index);
    } else if (token.size() >= 80) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 extended key");
    } else {
      continue;
    }
    Account(key, InMusig(frames), candidates, exposed);
  }
  if (!frames.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 descriptor");
  }
}

}  // namespace

XOnlyKey XpubRoot(std::string_view xpub) {
  XOnlyKey key{};
  if (!XOnlyFromExtKey(xpub, key)) {
    Fail(NunchukException::INVALID_PARAMETER, "invalid BIP138 xpub");
  }
  return key;
}

std::vector<XOnlyKey> SelectRecipientKeys(
    std::span<const std::string> descriptors,
    std::span<const PolicyKeySet> policies) {
  std::set<XOnlyKey> candidates;
  std::set<XOnlyKey> exposed;
  for (const auto& descriptor : descriptors) {
    Scan(descriptor, nullptr, candidates, exposed);
  }
  for (const auto& policy : policies) {
    Scan(policy.policy, &policy.keys, candidates, exposed);
  }
  std::vector<XOnlyKey> keys;
  for (const auto& key : candidates) {
    if (!exposed.contains(key)) keys.push_back(key);
  }
  if (keys.empty()) {
    Fail(NunchukException::INVALID_PARAMETER, "BIP138 backup has no recipient key");
  }
  return keys;
}

namespace {

using json = nlohmann::json;

constexpr std::string_view kPrivateMarks[] = {
    "xprv", "yprv", "zprv", "tprv", "uprv", "vprv",
    "Yprv", "Zprv", "Uprv", "Vprv"};

bool IsBase58Char(char c) {
  if (!std::isalnum(static_cast<unsigned char>(c))) return false;
  return c != '0' && c != 'I' && c != 'O' && c != 'l';
}

bool HasPrivateExtendedKey(std::string_view text) {
  for (size_t i = 0; i < text.size(); ++i) {
    if (i > 0 && IsBase58Char(text[i - 1])) continue;
    const auto rest = text.substr(i);
    for (const auto mark : kPrivateMarks) {
      if (rest.starts_with(mark)) return true;
    }
  }
  return false;
}

bool IsExtendedKeyInfo(std::string_view text) {
  size_t index = 0;
  while (index < text.size() &&
         std::isspace(static_cast<unsigned char>(text[index]))) {
    ++index;
  }
  if (index < text.size() && text[index] == '[') {
    ++index;
    if (index + 8 > text.size()) return false;
    for (int n = 0; n < 8; ++n) {
      if (!std::isxdigit(static_cast<unsigned char>(text[index + n]))) {
        return false;
      }
    }
    index += 8;
    while (index < text.size() && text[index] == '/') {
      ++index;
      if (index >= text.size() ||
          !std::isdigit(static_cast<unsigned char>(text[index]))) {
        return false;
      }
      while (index < text.size() &&
             std::isdigit(static_cast<unsigned char>(text[index]))) {
        ++index;
      }
      if (index < text.size() && (text[index] == '\'' || text[index] == 'h')) {
        ++index;
      }
    }
    if (index >= text.size() || text[index] != ']') return false;
    ++index;
  }
  while (index < text.size() &&
         std::isspace(static_cast<unsigned char>(text[index]))) {
    ++index;
  }
  if (index >= text.size() || text.find('/', index) != std::string_view::npos) {
    return false;
  }
  XOnlyKey ignored{};
  return XOnlyFromExtKey(text.substr(index), ignored);
}

bool HasMultipath(std::string_view descriptor) {
  return descriptor.find("/<") != std::string_view::npos;
}

std::string StripChecksum(std::string text) {
  const auto mark = text.rfind('#');
  if (mark == std::string::npos) return text;
  return text.substr(0, mark);
}

json ParseJson(std::string_view text) {
  try {
    return json::parse(std::string(text));
  } catch (const json::exception&) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 JSON document");
  }
}

int64_t RequireInteger(const json& value, const char* name) {
  if (!value.is_number_integer()) {
    Fail(NunchukException::INVALID_FORMAT, name);
  }
  return value.get<int64_t>();
}

void ReadMeta(const json& value, std::optional<bool>& archived,
              std::optional<std::pair<uint32_t, uint32_t>>& range,
              std::optional<int64_t>& birth_time) {
  if (value.contains("archived") && !value["archived"].is_null()) {
    if (!value["archived"].is_boolean()) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 archived flag");
    }
    archived = value["archived"].get<bool>();
  }
  if (value.contains("birth_time") && !value["birth_time"].is_null()) {
    const auto stamp = RequireInteger(value["birth_time"], "invalid BIP138 birth time");
    if (stamp < 0) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 birth time");
    }
    birth_time = stamp;
  }
  if (value.contains("range") && !value["range"].is_null()) {
    const auto& bounds = value["range"];
    if (!bounds.is_array() || bounds.size() != 2) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 derivation range");
    }
    const auto start = RequireInteger(bounds[0], "invalid BIP138 derivation range");
    const auto end = RequireInteger(bounds[1], "invalid BIP138 derivation range");
    if (start < 0 || end < 0 || start > 0x7fffffff || end > 0x7fffffff ||
        start > end) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP138 derivation range");
    }
    range = {static_cast<uint32_t>(start), static_cast<uint32_t>(end)};
  }
}

template <typename Set>
void WriteMeta(json& object, const Set& set) {
  if (set.archived) object["archived"] = *set.archived;
  if (set.birth_time) object["birth_time"] = *set.birth_time;
  if (set.range) {
    object["range"] = json::array({set.range->first, set.range->second});
  }
}

void RejectPrivateKey(std::string_view text) {
  if (HasPrivateExtendedKey(text)) {
    Fail(NunchukException::INVALID_PARAMETER,
         "BIP138 document contains a private key");
  }
}

void ValidateDescriptor(const DescriptorSet& set) {
  if (set.descriptor.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "missing BIP380 descriptor");
  }
  RejectPrivateKey(set.descriptor);
  if (set.change_descriptor) {
    if (set.change_descriptor->empty()) {
      Fail(NunchukException::INVALID_FORMAT, "missing BIP380 change descriptor");
    }
    RejectPrivateKey(*set.change_descriptor);
    if (HasMultipath(set.descriptor)) {
      Fail(NunchukException::INVALID_FORMAT,
           "multipath BIP380 descriptor cannot have a change descriptor");
    }
  }
}

void CheckPlaceholders(std::string_view policy, size_t key_count) {
  bool any = false;
  for (size_t i = 0; i < policy.size(); ++i) {
    if (policy[i] != '@') continue;
    const size_t number = i + 1;
    if (number >= policy.size() ||
        !std::isdigit(static_cast<unsigned char>(policy[number]))) {
      continue;
    }
    if (policy[number] == '0' && number + 1 < policy.size() &&
        std::isdigit(static_cast<unsigned char>(policy[number + 1]))) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 key placeholder");
    }
    size_t index = 0;
    size_t cursor = number;
    int digits = 0;
    while (cursor < policy.size() &&
           std::isdigit(static_cast<unsigned char>(policy[cursor]))) {
      if (++digits > 9) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 key placeholder");
      }
      index = index * 10 + static_cast<size_t>(policy[cursor] - '0');
      ++cursor;
      if (index >= key_count) {
        Fail(NunchukException::INVALID_FORMAT, "BIP388 key placeholder is out of range");
      }
    }
    any = true;
    i = cursor - 1;
  }
  if (!any) {
    Fail(NunchukException::INVALID_FORMAT, "BIP388 policy has no key placeholder");
  }
}

void ValidatePolicy(const PolicySet& set) {
  if (set.policy.empty() || set.keys.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "incomplete BIP388 policy");
  }
  RejectPrivateKey(set.policy);
  for (const auto& key : set.keys) {
    RejectPrivateKey(key);
    if (!IsExtendedKeyInfo(key)) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 key");
    }
  }
  CheckPlaceholders(set.policy, set.keys.size());
}

std::string AsText(std::string_view text) {
  if (text.find('\0') != std::string_view::npos ||
      !IsUtf8({reinterpret_cast<const uint8_t*>(text.data()), text.size()})) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 document is not UTF-8");
  }
  return std::string(text);
}

ContentItem Content(uint16_t bip, std::string text) {
  ContentItem item;
  item.type = ContentType::Bip(bip);
  item.content.assign(text.begin(), text.end());
  return item;
}

std::string ItemText(const ContentItem& item) {
  if (!IsUtf8(item.content)) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 document is not UTF-8");
  }
  return std::string(item.content.begin(), item.content.end());
}

}  // namespace

std::string EncodeDescriptorBackup(const DescriptorBackup& backup) {
  if (backup.sets.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "empty BIP380 descriptor backup");
  }
  for (const auto& set : backup.sets) ValidateDescriptor(set);
  if (backup.sets.size() == 1 && !backup.sets[0].change_descriptor &&
      !backup.sets[0].archived && !backup.sets[0].range &&
      !backup.sets[0].birth_time) {
    return backup.sets[0].descriptor;
  }
  json sets = json::array();
  for (const auto& set : backup.sets) {
    json item = json::object();
    WriteMeta(item, set);
    item["descriptor"] = set.descriptor;
    if (set.change_descriptor) item["change_descriptor"] = *set.change_descriptor;
    sets.push_back(std::move(item));
  }
  json document = json::object();
  document["version"] = 1;
  document["descriptor_sets"] = std::move(sets);
  return document.dump();
}

DescriptorBackup ParseDescriptorBackup(std::string_view text) {
  const std::string document = AsText(text);
  size_t start = 0;
  while (start < document.size() &&
         std::isspace(static_cast<unsigned char>(document[start]))) {
    ++start;
  }
  if (start == document.size()) {
    Fail(NunchukException::INVALID_FORMAT, "empty BIP380 descriptor backup");
  }
  DescriptorBackup backup;
  if (document[start] != '{') {
    DescriptorSet set;
    set.descriptor = document.substr(start);
    while (!set.descriptor.empty() &&
           std::isspace(static_cast<unsigned char>(set.descriptor.back()))) {
      set.descriptor.pop_back();
    }
    ValidateDescriptor(set);
    backup.sets.push_back(std::move(set));
    return backup;
  }
  const json parsed = ParseJson(document);
  if (!parsed.is_object() || !parsed.contains("version") ||
      RequireInteger(parsed["version"], "invalid BIP380 version") != 1 ||
      !parsed.contains("descriptor_sets") ||
      !parsed["descriptor_sets"].is_array() ||
      parsed["descriptor_sets"].empty()) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP380 descriptor backup");
  }
  for (const auto& item : parsed["descriptor_sets"]) {
    if (!item.is_object() || !item.contains("descriptor") ||
        !item["descriptor"].is_string()) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP380 descriptor set");
    }
    DescriptorSet set;
    set.descriptor = item["descriptor"].get<std::string>();
    if (item.contains("change_descriptor") &&
        !item["change_descriptor"].is_null()) {
      if (!item["change_descriptor"].is_string()) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP380 change descriptor");
      }
      set.change_descriptor = item["change_descriptor"].get<std::string>();
    }
    ReadMeta(item, set.archived, set.range, set.birth_time);
    ValidateDescriptor(set);
    backup.sets.push_back(std::move(set));
  }
  return backup;
}

std::string EncodePolicyBackup(const PolicyBackup& backup) {
  if (backup.sets.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "empty BIP388 policy backup");
  }
  for (const auto& set : backup.sets) ValidatePolicy(set);
  const auto& only = backup.sets[0];
  if (backup.sets.size() == 1 && !only.archived && !only.range &&
      !only.birth_time) {
    json document = json::object();
    document["keys"] = only.keys;
    document["policy"] = only.policy;
    return document.dump();
  }
  json sets = json::array();
  for (const auto& set : backup.sets) {
    json item = json::object();
    item["keys"] = set.keys;
    item["policy"] = set.policy;
    WriteMeta(item, set);
    sets.push_back(std::move(item));
  }
  json document = json::object();
  document["version"] = 1;
  document["policy_sets"] = std::move(sets);
  return document.dump();
}

PolicyBackup ParsePolicyBackup(std::string_view text) {
  const json document = ParseJson(AsText(text));
  if (!document.is_object()) {
    Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 policy backup");
  }
  PolicyBackup backup;
  const auto read_set = [](const json& item, bool with_meta) {
    if (!item.is_object() || !item.contains("keys") || !item["keys"].is_array() ||
        !item.contains("policy") || !item["policy"].is_string()) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 policy");
    }
    PolicySet set;
    set.policy = item["policy"].get<std::string>();
    for (const auto& key : item["keys"]) {
      if (!key.is_string()) {
        Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 key");
      }
      set.keys.push_back(key.get<std::string>());
    }
    if (with_meta) ReadMeta(item, set.archived, set.range, set.birth_time);
    ValidatePolicy(set);
    return set;
  };
  if (document.contains("policy_sets")) {
    if (!document.contains("version") ||
        RequireInteger(document["version"], "invalid BIP388 version") != 1 ||
        !document["policy_sets"].is_array() || document["policy_sets"].empty()) {
      Fail(NunchukException::INVALID_FORMAT, "invalid BIP388 policy backup");
    }
    for (const auto& item : document["policy_sets"]) {
      backup.sets.push_back(read_set(item, true));
    }
    return backup;
  }
  backup.sets.push_back(read_set(document, false));
  return backup;
}

std::vector<ContentItem> EncodeWalletBackup(const WalletBackup& backup) {
  std::vector<ContentItem> items;
  if (!backup.descriptors.sets.empty()) {
    items.push_back(
        Content(kBip380, EncodeDescriptorBackup(backup.descriptors)));
  }
  if (!backup.policies.sets.empty()) {
    items.push_back(Content(kBip388, EncodePolicyBackup(backup.policies)));
  }
  if (items.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "empty BIP138 wallet backup");
  }
  return items;
}

WalletBackup ParseWalletBackup(std::span<const ContentItem> items) {
  WalletBackup backup;
  for (const auto& item : items) {
    const auto bip = item.type.bip_number();
    if (bip == kBip380) {
      auto parsed = ParseDescriptorBackup(ItemText(item));
      backup.descriptors.sets.insert(backup.descriptors.sets.end(),
                                     parsed.sets.begin(), parsed.sets.end());
    } else if (bip == kBip388) {
      auto parsed = ParsePolicyBackup(ItemText(item));
      backup.policies.sets.insert(backup.policies.sets.end(),
                                  parsed.sets.begin(), parsed.sets.end());
    }
  }
  if (backup.descriptors.sets.empty() && backup.policies.sets.empty()) {
    Fail(NunchukException::INVALID_FORMAT, "BIP138 backup has no wallet document");
  }
  return backup;
}

WalletBackup AccountBackup(std::string descriptor, PolicyKeySet policy,
                           int64_t birth_time, bool archived) {
  WalletBackup backup;
  DescriptorSet descriptor_set;
  descriptor_set.descriptor = std::move(descriptor);
  if (birth_time > 0) descriptor_set.birth_time = birth_time;
  if (archived) descriptor_set.archived = true;
  backup.descriptors.sets.push_back(std::move(descriptor_set));

  PolicySet policy_set;
  policy_set.policy = StripChecksum(std::move(policy.policy));
  policy_set.keys = std::move(policy.keys);
  backup.policies.sets.push_back(std::move(policy_set));
  EncodeWalletBackup(backup);
  return backup;
}

}  // namespace nunchuk::bip138
