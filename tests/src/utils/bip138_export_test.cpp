#include <utils/bip138/wallet.hpp>
#include <utils/bip388.hpp>

#include <nunchuk.h>

#include <ctime>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

int failures = 0;

void Expect(bool ok, const char* message) {
  if (ok) return;
  std::cerr << "FAIL " << message << '\n';
  ++failures;
}

nunchuk::Wallet Sample(time_t created, bool archived) {
  const std::string xpub =
      "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";
  nunchuk::SingleSigner signer("signer", xpub, "", "m/84h/1h/0h", {0, 1},
                               "d34db33f", 0);
  nunchuk::Wallet wallet("id", "original", 1, 1, {signer},
                         nunchuk::AddressType::NATIVE_SEGWIT,
                         nunchuk::WalletType::SINGLE_SIG, created, false);
  wallet.set_archived(archived);
  return wallet;
}

std::vector<uint8_t> Recipient(const nunchuk::Wallet& wallet) {
  const auto descriptor =
      wallet.get_descriptor(nunchuk::DescriptorPath::EXTERNAL_INTERNAL);
  const auto policy = nunchuk::GetBip388Policy(wallet);
  nunchuk::bip138::PolicyKeySet keys{policy.descriptor_template, policy.keys_info};
  const auto selected =
      nunchuk::bip138::SelectRecipientKeys(std::span<const std::string>{&descriptor, 1},
                                           std::span<const nunchuk::bip138::PolicyKeySet>{&keys, 1});
  return {selected.front().begin(), selected.front().end()};
}

}  // namespace

int main() {
  const auto source = Sample(1710000000, true);
  const auto key = Recipient(source);
  const auto first = nunchuk::bip138::ExportWalletBackup(source);
  const auto second = nunchuk::bip138::ExportWalletBackup(source);
  Expect(first != second, "nonce and decoys change between exports");
  const auto paths = nunchuk::bip138::BackupDerivationPaths(first);
  Expect(paths.size() == 1 && paths.front() == "m/84h/1h/0h",
         "account path is stored");

  const auto imported =
      nunchuk::bip138::ImportWalletBackup(first, key, "restored");
  Expect(imported.get_name() == "restored", "caller name is applied");
  Expect(imported.get_create_date() == 1710000000, "birth time is create date");
  Expect(imported.is_archived(), "archived flag is restored");
  Expect(imported.get_descriptor(nunchuk::DescriptorPath::EXTERNAL_INTERNAL) ==
             source.get_descriptor(nunchuk::DescriptorPath::EXTERNAL_INTERNAL),
         "descriptor round-trips");

  const auto again = nunchuk::bip138::ImportWalletBackup(second, key, "");
  Expect(again.get_name().empty(), "empty name stays empty");
  Expect(again.get_descriptor(nunchuk::DescriptorPath::EXTERNAL_INTERNAL) ==
             imported.get_descriptor(nunchuk::DescriptorPath::EXTERNAL_INTERNAL),
         "second export decrypts to the same descriptor");

  const auto plain = Sample(0, false);
  const auto plain_key = Recipient(plain);
  const auto plain_backup = nunchuk::bip138::ExportWalletBackup(plain);
  const auto plain_imported =
      nunchuk::bip138::ImportWalletBackup(plain_backup, plain_key, "plain");
  Expect(plain_imported.get_create_date() == 0, "omitted birth time stays unset");
  Expect(!plain_imported.is_archived(), "omitted archived stays false");

  auto wrong = key;
  wrong.front() ^= 0x01;
  bool rejected = false;
  try {
    nunchuk::bip138::ImportWalletBackup(first, wrong, "nope");
  } catch (const nunchuk::NunchukException& error) {
    rejected = error.code() == nunchuk::NunchukException::DECRYPT_FAIL;
  }
  Expect(rejected, "wrong key is rejected");

  if (failures != 0) {
    std::cerr << failures << " failed\n";
    return 1;
  }
  std::cout << "ok\n";
  return 0;
}
