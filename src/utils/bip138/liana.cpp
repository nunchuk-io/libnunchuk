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

#include "liana.hpp"

#include <descriptor.h>

#include <base58.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cctype>
#include <ctime>
#include <span>
#include <string_view>
#include <vector>

namespace nunchuk::bip138 {
namespace {

bool IsBase58(unsigned char c) {
  return std::isalnum(c) && c != '0' && c != 'O' && c != 'I' && c != 'l';
}

std::string ExtKeyToken(std::string_view text) {
  const std::string_view prefixes[] = {"xpub", "tpub", "ypub", "zpub",
                                       "upub", "vpub", "Ypub", "Zpub",
                                       "Upub", "Vpub"};
  for (size_t i = 0; i < text.size(); ++i) {
    for (const auto prefix : prefixes) {
      if (!text.substr(i).starts_with(prefix)) continue;
      size_t end = i;
      while (end < text.size() &&
             IsBase58(static_cast<unsigned char>(text[end]))) {
        ++end;
      }
      return std::string(text.substr(i, end - i));
    }
  }
  return {};
}

bool IsNumsExtKey(std::string_view token) {
  std::vector<unsigned char> decoded;
  if (!DecodeBase58Check(std::string(token), decoded, 78) ||
      decoded.size() != 78) {
    return false;
  }
  if (decoded[45] != 0x02 && decoded[45] != 0x03) return false;
  const auto nums = ParseHex(H_POINT);
  return std::equal(nums.begin(), nums.end(), decoded.begin() + 46);
}

// Liana's taproot internal key is an origin-less NUMS xpub. Nunchuk treats
// that key as "no key path" only when the expression is the bare NUMS point.
std::string NormalizeLianaDescriptor(std::string desc) {
  const auto hash = desc.rfind('#');
  if (hash != std::string::npos) desc.resize(hash);
  if (desc.rfind("tr(", 0) != 0) return desc;

  const size_t begin = 3;
  if (desc.compare(begin, 6, "musig(") == 0) return desc;
  size_t end = begin;
  int depth = 0;
  for (; end < desc.size(); ++end) {
    const char c = desc[end];
    if (c == '(') {
      ++depth;
    } else if (c == ')') {
      if (depth == 0) break;
      --depth;
    } else if (c == ',' && depth == 0) {
      break;
    }
  }
  const std::string key = desc.substr(begin, end - begin);
  if (key.find('[') != std::string::npos) return desc;
  const std::string token = ExtKeyToken(key);
  if (token.empty() || !IsNumsExtKey(token)) return desc;
  desc.replace(begin, end - begin, H_POINT);
  return desc;
}

std::vector<uint8_t> LianaBackupBytes(const std::string& data) {
  if (data.size() >= 6 && data.compare(0, 6, kMagic) == 0) {
    return {data.begin(), data.end()};
  }
  return FromBase64(data);
}

}  // namespace

Wallet ParseLiana(const std::string& data, const std::string& xpub) {
  const std::string token = ExtKeyToken(xpub);
  if (token.empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "invalid Liana xpub");
  }
  const auto key = XpubRoot(token);
  const auto items = DecryptBackup(
      LianaBackupBytes(data), std::span<const uint8_t>(key.data(), key.size()));
  const auto parsed = ParseWalletBackup(items);
  if (parsed.descriptors.sets.size() != 1 ||
      parsed.descriptors.sets.front().change_descriptor) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Liana backup does not contain one descriptor");
  }

  const auto& set = parsed.descriptors.sets.front();
  std::string error;
  auto wallet =
      ParseOutputDescriptors(NormalizeLianaDescriptor(set.descriptor), error);
  if (!wallet) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           error.empty() ? "invalid Liana descriptor" : error);
  }
  if (set.birth_time.value_or(0) > 0) {
    wallet->set_create_date(static_cast<std::time_t>(*set.birth_time));
  }
  if (set.archived == true) wallet->set_archived(true);
  return *wallet;
}

}  // namespace nunchuk::bip138
