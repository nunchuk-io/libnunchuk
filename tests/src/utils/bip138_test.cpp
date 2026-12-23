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

#include <utils/bip138/bip138.hpp>
#include <utils/json.hpp>

#include <doctest.h>
#include <util/strencodings.h>

#include <filesystem>
#include <fstream>
#include <string>

using json = nlohmann::json;
namespace bip138 = nunchuk::bip138;

namespace {

std::filesystem::path VectorPath(const char* name) {
  return std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() /
         "data" / "bip138" / name;
}

json Load(const char* name) {
  std::ifstream input(VectorPath(name));
  REQUIRE(input.good());
  return json::parse(input);
}

std::string Hex(std::span<const uint8_t> bytes) { return HexStr(bytes); }

std::vector<uint8_t> Unhex(const std::string& hex) { return ParseHex(hex); }

bip138::Secret SecretFrom(const std::string& hex) {
  const auto bytes = Unhex(hex);
  REQUIRE(bytes.size() == bip138::kXOnlySize);
  bip138::Secret secret{};
  std::copy(bytes.begin(), bytes.end(), secret.begin());
  return secret;
}

bip138::Nonce NonceFrom(const std::string& hex) {
  const auto bytes = Unhex(hex);
  REQUIRE(bytes.size() == bip138::kNonceSize);
  bip138::Nonce nonce{};
  std::copy(bytes.begin(), bytes.end(), nonce.begin());
  return nonce;
}

void ExpectBytes(const std::string& description, std::span<const uint8_t> got,
                 const std::string& expected) {
  const std::string actual = Hex(got);
  if (actual == expected) return;
  size_t index = 0;
  const size_t shared = std::min(actual.size(), expected.size());
  while (index < shared && actual[index] == expected[index]) ++index;
  FAIL_CHECK(description << " at hex offset " << index << " got "
                         << actual.substr(index, 48) << " expected "
                         << expected.substr(index, 48) << " lengths "
                         << actual.size() << "/" << expected.size());
}

std::vector<bip138::ContentItem> ItemsFrom(const json& value) {
  std::vector<bip138::ContentItem> items;
  const auto add = [&](const json& entry) {
    const auto header = Unhex(entry["content"].get<std::string>());
    const auto parsed = bip138::ParseContentType(header);
    REQUIRE(parsed.size == header.size());
    bip138::ContentItem item;
    item.type = parsed.type;
    const auto text = entry["plaintext"].get<std::string>();
    item.content.assign(text.begin(), text.end());
    items.push_back(std::move(item));
  };
  add(value);
  if (value.contains("extra") && value["extra"].is_array()) {
    for (const auto& extra : value["extra"]) add(extra);
  }
  return items;
}

}  // namespace

TEST_CASE("bip138 encryption secrets") {
  for (const auto& entry : Load("encryption_secret.json")) {
    INFO(entry["description"].get<std::string>());
    std::vector<std::vector<uint8_t>> keys;
    for (const auto& key : entry["keys"]) keys.push_back(Unhex(key));
    const auto derived = bip138::DeriveSecrets(keys);
    CHECK(Hex(derived.decryption_secret) ==
          entry["decryption_secret"].get<std::string>());
    REQUIRE(derived.individual_secrets.size() ==
            entry["individual_secrets"].size());
    for (size_t i = 0; i < derived.individual_secrets.size(); ++i) {
      CHECK(Hex(derived.individual_secrets[i]) ==
            entry["individual_secrets"][i].get<std::string>());
    }
  }
}

TEST_CASE("bip138 chacha20-poly1305") {
  for (const auto& entry : Load("chacha20poly1305_encryption.json")) {
    INFO(entry["description"].get<std::string>());
    const auto nonce = NonceFrom(entry["nonce"]);
    const auto secret = SecretFrom(entry["secret"]);
    const auto plain = Unhex(entry["plaintext"]);
    if (entry["ciphertext"].is_null()) {
      CHECK_THROWS(bip138::Encrypt(secret, nonce, plain));
      continue;
    }
    const auto ciphertext = bip138::Encrypt(secret, nonce, plain);
    ExpectBytes(entry["description"], ciphertext, entry["ciphertext"]);
    CHECK(bip138::Decrypt(secret, nonce, ciphertext) == plain);
  }
}

TEST_CASE("bip138 content types") {
  for (const auto& entry : Load("content_type.json")) {
    INFO(entry["description"].get<std::string>());
    const auto bytes = Unhex(entry["content"]);
    if (!entry["valid"].get<bool>()) {
      CHECK_THROWS(bip138::ParseContentType(bytes));
      continue;
    }
    const auto parsed = bip138::ParseContentType(bytes);
    CHECK(parsed.size == bytes.size());
    CHECK(bip138::EncodeContentType(parsed.type) == bytes);
  }
}

TEST_CASE("bip138 payloads") {
  for (const auto& entry : Load("payload.json")) {
    INFO(entry["description"].get<std::string>());
    const auto bytes = Unhex(entry["payload"]);
    if (!entry["valid"].get<bool>()) {
      CHECK_THROWS(bip138::DecodePayload(bytes));
      continue;
    }
    const auto items = bip138::DecodePayload(bytes);
    REQUIRE(items.size() == entry["items"].size());
    for (size_t i = 0; i < items.size(); ++i) {
      CHECK(items[i].type.type == entry["items"][i]["type"].get<int>());
      CHECK(Hex(items[i].content) ==
            entry["items"][i]["content"].get<std::string>());
    }
  }

  const auto padded = bip138::EncodePayload(
      {{bip138::ContentType::String(), {'a'}}}, bip138::PayloadPadding::Geometric);
  CHECK(padded.size() == 10240);
  CHECK(bip138::GeometricPayloadSize(10240) == 10240);
  CHECK(bip138::GeometricPayloadSize(10241) == 12800);
  CHECK(bip138::GeometricPayloadSize(12801) == 16000);
  const auto decoded = bip138::DecodePayload(padded);
  REQUIRE(decoded.size() == 1);
  CHECK(decoded[0].content == std::vector<uint8_t>{'a'});
}

TEST_CASE("bip138 derivation paths") {
  for (const auto& entry : Load("derivation_path.json")) {
    INFO(entry["description"].get<std::string>());
    if (entry["expected"].is_null()) {
      CHECK_THROWS(([&] {
        std::vector<bip138::DerivationPath> paths;
        for (const auto& path : entry["paths"]) {
          paths.push_back(bip138::ParseDerivationPath(path.get<std::string>()));
        }
        return bip138::EncodeDerivationPaths(std::move(paths));
      })());
      continue;
    }
    std::vector<bip138::DerivationPath> paths;
    for (const auto& path : entry["paths"]) {
      paths.push_back(bip138::ParseDerivationPath(path.get<std::string>()));
    }
    const auto encoded = bip138::EncodeDerivationPaths(paths);
    ExpectBytes(entry["description"], encoded, entry["expected"]);
    const auto decoded = bip138::DecodeDerivationPaths(encoded);
    CHECK(bip138::EncodeDerivationPaths(decoded) == encoded);
  }
}

TEST_CASE("bip138 individual secrets") {
  for (const auto& entry : Load("individual_secrets.json")) {
    INFO(entry["description"].get<std::string>());
    std::vector<bip138::Secret> secrets;
    for (const auto& secret : entry["secrets"]) {
      secrets.push_back(SecretFrom(secret));
    }
    if (entry["expected"].is_null()) {
      CHECK_THROWS(bip138::EncodeIndividualSecrets(secrets));
      continue;
    }
    const auto encoded = bip138::EncodeIndividualSecrets(secrets);
    ExpectBytes(entry["description"], encoded, entry["expected"]);
    CHECK(bip138::EncodeIndividualSecrets(bip138::DecodeIndividualSecrets(
              encoded)) == encoded);
  }
}

TEST_CASE("bip138 encrypted backups") {
  for (const auto& entry : Load("encrypted_backup.json")) {
    INFO(entry["description"].get<std::string>());
    bip138::EncryptBackupRequest request;
    for (const auto& key : entry["keys"]) request.keys.push_back(Unhex(key));
    for (const auto& path : entry["derivation_paths"]) {
      request.derivation_paths.push_back(
          bip138::ParseDerivationPath(path.get<std::string>()));
    }
    for (const auto& decoy : entry["decoy_individual_secrets"]) {
      request.decoys.push_back(SecretFrom(decoy));
    }
    request.items.push_back(ItemsFrom(entry).front());
    if (entry.contains("extra")) {
      for (const auto& extra : entry["extra"]) {
        request.items.push_back(ItemsFrom(extra).front());
      }
    }
    request.nonce = NonceFrom(entry["nonce"]);
    const bool valid = !entry.contains("valid") || entry["valid"].get<bool>();
    if (!valid) {
      CHECK_THROWS(bip138::EncryptBackup(request));
      CHECK_THROWS(bip138::DecodeBackup(Unhex(entry["expected"])));
      continue;
    }
    const auto encoded = bip138::EncryptBackup(request);
    ExpectBytes(entry["description"], encoded, entry["expected"]);
    std::vector<bip138::DerivationPath> kept;
    for (const auto& path : request.derivation_paths) {
      if (!bip138::IsCommonDerivationPath(path)) kept.push_back(path);
    }
    std::vector<bip138::DerivationPath> listed;
    for (const auto& path :
         bip138::BackupDerivationPaths(bip138::ToBase64(encoded))) {
      listed.push_back(bip138::ParseDerivationPath(path));
    }
    CHECK(bip138::EncodeDerivationPaths(listed) ==
          bip138::EncodeDerivationPaths(kept));
    CHECK(bip138::ToBase64(encoded) ==
          entry["expected_base64"].get<std::string>());
    CHECK(bip138::FromBase64(entry["expected_base64"].get<std::string>()) ==
          encoded);
    auto with_trailing = encoded;
    if (entry.contains("trailing")) {
      const auto trailing = Unhex(entry["trailing"]);
      with_trailing.insert(with_trailing.end(), trailing.begin(), trailing.end());
    }
    for (const auto& key : request.keys) {
      CHECK(bip138::DecryptBackup(with_trailing, key) == request.items);
    }
  }
}

TEST_CASE("bip138 recipient keys") {
  const char* tpub_a =
      "tpubDEPBvXvhta3pjVaKokqC3eeMQnszj9ehFaA2zD5nSdkaccwGAizu8jVB2NeSpvmP2P52MBoZvNCixqXRJnTyXx51FQzARR63tjxQSyP3Btw";
  const char* tpub_b =
      "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
  const std::string key_a = std::string("[58b7f8dc/48h/1h/0h/2h]") + tpub_a;
  const std::string key_b = std::string("[d4ab66f1/48h/1h/1h/2h]") + tpub_b;
  const std::string x_a =
      "ebd252ca0877aae09b9d058219682775aa3cbcd049c12f07832f2cf6a3b51708";
  const std::string x_b =
      "8b42cd4776376c82791b494155151f56c2d7b471e0c7a526a7ce60dd872e3867";

  for (const auto& entry : Load("recipient_keys.json")) {
    INFO(entry["description"].get<std::string>());
    std::vector<std::string> descriptors;
    for (const auto& descriptor : entry["descriptors"]) {
      descriptors.push_back(descriptor.get<std::string>());
    }
    if (entry["expected_keys"].is_null()) {
      CHECK_THROWS(bip138::SelectRecipientKeys(descriptors));
      continue;
    }
    const auto selected = bip138::SelectRecipientKeys(descriptors);
    std::vector<std::string> got;
    for (const auto& key : selected) got.push_back(Hex(key));
    std::vector<std::string> expected;
    for (const auto& key : entry["expected_keys"]) {
      expected.push_back(key.get<std::string>());
    }
    CHECK(got == expected);
  }

  const auto with_checksum =
      bip138::SelectRecipientKeys(std::vector<std::string>{
          std::string("tr(") + tpub_a + "/0/*)#5v8xau"});
  REQUIRE(with_checksum.size() == 1);
  CHECK(Hex(with_checksum[0]) == x_a);
  CHECK(Hex(bip138::XpubRoot(tpub_b)) == x_b);

  const auto ranged = bip138::SelectRecipientKeys(
      {}, std::vector<bip138::PolicyKeySet>{{"wpkh(@0/<0;1>/*)", {key_a}}});
  REQUIRE(ranged.size() == 1);
  CHECK(Hex(ranged[0]) == x_a);

  const auto wildcard = bip138::SelectRecipientKeys(
      {}, std::vector<bip138::PolicyKeySet>{{"wpkh(@0/**)", {key_a}}});
  REQUIRE(wildcard.size() == 1);
  CHECK(Hex(wildcard[0]) == x_a);

  CHECK_THROWS(bip138::SelectRecipientKeys(
      {}, std::vector<bip138::PolicyKeySet>{{"pk(@0)", {key_a}}}));

  const auto musig = bip138::SelectRecipientKeys(
      {}, std::vector<bip138::PolicyKeySet>{
              {"tr(musig(@0,@1)/<0;1>/*)", {key_a, key_b}}});
  REQUIRE(musig.size() == 2);
  CHECK(Hex(musig[0]) == x_b);
  CHECK(Hex(musig[1]) == x_a);

  const auto exposed = bip138::SelectRecipientKeys(
      {}, std::vector<bip138::PolicyKeySet>{
              {"tr(musig(@0,@1)/0/*,pk(@0))", {key_b, key_a}}});
  REQUIRE(exposed.size() == 1);
  CHECK(Hex(exposed[0]) == x_a);
}

TEST_CASE("bip138 wallet documents") {
  const std::string x_b =
      "8b42cd4776376c82791b494155151f56c2d7b471e0c7a526a7ce60dd872e3867";
  for (const auto& entry : Load("bip380_descriptor_backup.json")) {
    INFO(entry["description"].get<std::string>());
    const auto text = entry["document"].dump();
    if (!entry["valid"].get<bool>()) {
      CHECK_THROWS(bip138::ParseDescriptorBackup(text));
      continue;
    }
    const auto parsed = bip138::ParseDescriptorBackup(text);
    CHECK(bip138::ParseDescriptorBackup(bip138::EncodeDescriptorBackup(parsed)) ==
          parsed);
    REQUIRE(!parsed.sets.empty());
    const auto recipients = bip138::SelectRecipientKeys(
        std::vector<std::string>{parsed.sets[0].descriptor});
    REQUIRE(recipients.size() == 1);
    CHECK(Hex(recipients[0]) == x_b);
  }

  for (const auto& entry : Load("bip388.json")) {
    INFO(entry["description"].get<std::string>());
    const auto text = entry["document"].dump();
    if (!entry["valid"].get<bool>()) {
      CHECK_THROWS(bip138::ParsePolicyBackup(text));
      continue;
    }
    const auto parsed = bip138::ParsePolicyBackup(text);
    CHECK(bip138::ParsePolicyBackup(bip138::EncodePolicyBackup(parsed)) ==
          parsed);
    for (const auto& set : parsed.sets) {
      CHECK(bip138::SelectRecipientKeys(
                {}, std::vector<bip138::PolicyKeySet>{{set.policy, set.keys}})
                .size() == set.keys.size());
    }
  }

  CHECK_THROWS(bip138::ParseDescriptorBackup(
      R"doc({"version":1,"descriptor_sets":[{"descriptor":"wpkh([d34db33f/84h/1h/0h]tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba/<0;1>/*)","change_descriptor":"wpkh([d34db33f/84h/1h/0h]tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba/1/*)"}]})doc"));
  CHECK_THROWS(bip138::ParseDescriptorBackup(
      "wpkh([d34db33f/84h/1h/0h]tprvDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba/0/*)"));

  const std::string descriptor =
      "wpkh([d34db33f/84h/1h/0h]tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba/<0;1>/*)#check";
  const std::string key =
      "[d34db33f/84h/1h/0h]tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
  const auto backup = bip138::AccountBackup(
      descriptor, {"wpkh(@0/**)#deadbeef", {key}}, 1710000000, true);
  REQUIRE(backup.descriptors.sets.size() == 1);
  CHECK(backup.descriptors.sets[0].descriptor == descriptor);
  CHECK(backup.descriptors.sets[0].birth_time == 1710000000);
  CHECK(backup.descriptors.sets[0].archived == true);
  REQUIRE(backup.policies.sets.size() == 1);
  CHECK(backup.policies.sets[0].policy == "wpkh(@0/**)");
  CHECK(backup.policies.sets[0].keys == std::vector<std::string>{key});

  const auto items = bip138::EncodeWalletBackup(backup);
  REQUIRE(items.size() == 2);
  CHECK(items[0].type.bip_number() == bip138::kBip380);
  CHECK(items[1].type.bip_number() == bip138::kBip388);
  const auto payload = bip138::EncodePayload(items);
  CHECK(bip138::ParseWalletBackup(bip138::DecodePayload(payload)) == backup);
  const auto recipients = bip138::SelectRecipientKeys(
      std::vector<std::string>{backup.descriptors.sets[0].descriptor},
      std::vector<bip138::PolicyKeySet>{
          {backup.policies.sets[0].policy, backup.policies.sets[0].keys}});
  REQUIRE(recipients.size() == 1);
  CHECK(Hex(recipients[0]) == x_b);
}
