/*
 * This file is part of libnunchuk (https://github.com/nunchuk-io/libnunchuk).
 * Copyright (c) 2020 Enigmo.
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

#include "nunchukimpl.h"

#include <spender.h>
#include <softwaresigner.h>
#include <key_io.h>
#include <validation.h>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <thread>
#include "bbqr/bbqr.hpp"
#include "descriptor.h"
#include "utils/chain.hpp"
#define CPPHTTPLIB_OPENSSL_SUPPORT
#include <utils/httplib.h>
#include <utils/bip32.hpp>
#include <utils/txutils.hpp>
#include <utils/addressutils.hpp>
#include <liquid/wallysigner.hpp>
#include <utils/bip138/liana.hpp>
#include <utils/bip138/wallet.hpp>
#include <utils/silentpayment.hpp>
#include <script/signingprovider.h>
#include <utils/json.hpp>
#include <utils/loguru.hpp>
#include <utils/quote.hpp>
#include <utils/multisigconfig.hpp>
#include <utils/bsms.hpp>
#include <utils/bcr2.hpp>
#include <utils/passport.hpp>
#include <utils/coldcard.hpp>
#include <utils/krux.hpp>
#include <utils/satochip.hpp>
#include <utils/onekey/qr.hpp>
#include <ur.h>
#include <ur-encoder.hpp>
#include <ur-decoder.hpp>
#include <cbor-lite.hpp>
#include <util/bip32.h>
#include <util/result.h>
#include <regex>
#include <charconv>
#include <base58.h>
#include <miniscript/compiler.h>

using json = nlohmann::json;
using namespace boost::algorithm;
using namespace tap_protocol;
using namespace nunchuk::bcr2;

namespace nunchuk {

namespace {

bool IsLedgerWalletHmac(const std::string& hmac) {
  return hmac.empty() ||
         (hmac.size() == 64 &&
          std::all_of(hmac.begin(), hmac.end(),
                      [](unsigned char c) { return std::isxdigit(c); }));
}

}  // namespace

static int MESSAGE_MIN_LEN = 8;
static int CACHE_SECOND = 600;  // 10 minutes

std::map<std::string, time_t> NunchukImpl::last_scan_;

static HWITapsigner::Chain NunchukChain2TapsignerChain(Chain chain) {
  switch (chain) {
    case Chain::MAIN:
      return HWITapsigner::Chain::MAIN;
    case Chain::TESTNET:
    case Chain::SIGNET:
    case Chain::REGTEST:
      return HWITapsigner::Chain::TESTNET;
  }
  throw NunchukException(NunchukException::INVALID_CHAIN, "Invalid chain");
}

// Nunchuk implement
NunchukImpl::NunchukImpl(const AppSettings& appsettings,
                         const std::string& passphrase,
                         const std::string& account)
    : app_settings_(appsettings),
      account_(account),
      chain_(app_settings_.get_chain()),
      hwi_(app_settings_.get_hwi_path(), chain_),
      storage_(NunchukStorage::get(account_)),
      hwi_tapsigner_(MakeHWITapsigner(NunchukChain2TapsignerChain(chain_))),
      group_service_(app_settings_.get_group_server(),
                     app_settings_.get_certificate_file()) {
  CoreUtils::getInstance().SetChain(chain_);
  storage_->SetInternalEncryptKey(app_settings_.get_internal_encrypt_key());
  storage_->Init(app_settings_.get_storage_path(), passphrase);
  storage_->MaybeMigrate(chain_);
  std::fill(estimate_fee_cached_time_,
            estimate_fee_cached_time_ + ESTIMATE_FEE_CACHE_SIZE, 0);
  std::fill(estimate_fee_cached_value_,
            estimate_fee_cached_value_ + ESTIMATE_FEE_CACHE_SIZE, 0);
  synchronizer_ = MakeSynchronizer(app_settings_, account_);
  synchronizer_->Run();
  liquid_synchronizer_ = MakeLiquidSynchronizer(app_settings_, account_);
  liquid_synchronizer_->Run();
}
Nunchuk::~Nunchuk() = default;
NunchukImpl::~NunchukImpl() {
  if (group_wallet_enable_) {
    // Stop all ongoing requests running in other threads
    group_service_.StopHttpClients();
  }
}

Synchronizer* NunchukImpl::SyncForLiquid(bool liquid) const {
  if (liquid) {
    if (!liquid_synchronizer_) {
      throw NunchukException(NunchukException::SERVER_REQUEST_ERROR,
                             "Liquid synchronizer not configured");
    }
    return liquid_synchronizer_.get();
  }
  return synchronizer_.get();
}

void NunchukImpl::SetPassphrase(const std::string& passphrase) {
  storage_->SetPassphrase(chain_, passphrase);
}

void NunchukImpl::MigrateGuestToAccount(const std::string& account, bool keep) {
  storage_->MigrateGuestToAccount(account, keep);
}

void NunchukImpl::RecoveryMode(bool value) {
  storage_->SetRecoveryMode(value);
}

Wallet NunchukImpl::CreateWallet(const std::string& name, int m, int n,
                                 const std::vector<SingleSigner>& signers,
                                 AddressType address_type, bool is_escrow,
                                 const std::string& description,
                                 bool allow_used_signer,
                                 const std::string& decoy_pin,
                                 WalletTemplate wallet_template) {
  Wallet wallet("", m, n, signers, address_type, is_escrow, 0);
  wallet.set_name(name);
  wallet.set_description(description);
  wallet.set_create_date(std::time(0));
  wallet.set_wallet_template(wallet_template);
  return CreateWallet(wallet, allow_used_signer, decoy_pin);
}

Wallet NunchukImpl::CreateWallet(const std::string& name, int m, int n,
                                 const std::vector<SingleSigner>& signers,
                                 AddressType address_type,
                                 WalletType wallet_type,
                                 const std::string& description,
                                 bool allow_used_signer,
                                 const std::string& decoy_pin,
                                 WalletTemplate wallet_template) {
  Wallet wallet("", name, m, n, signers, address_type, wallet_type, 0);
  wallet.set_description(description);
  wallet.set_create_date(std::time(0));
  wallet.set_wallet_template(wallet_template);
  return CreateWallet(wallet, allow_used_signer, decoy_pin);
}

Wallet NunchukImpl::CreateWallet(const Wallet& w, bool allow_used_signer,
                                 const std::string& decoy_pin) {
  Wallet sanitized_wallet = w;
  sanitized_wallet.set_signers(
      Utils::SanitizeSingleSigners(sanitized_wallet.get_signers()));
  sanitized_wallet.check_valid();

  if (decoy_pin.empty()) {
    Wallet wallet = storage_->CreateWallet(chain_, sanitized_wallet);
    ScanWalletAddress(wallet.get_id(), true);
    storage_listener_();
    return storage_->GetWallet(chain_, wallet.get_id(), true);
  } else {
    return storage_->CreateDecoyWallet(chain_, sanitized_wallet, decoy_pin);
  }
}

Wallet NunchukImpl::CloneWallet(const std::string& wallet_id,
                                const std::string& decoy_pin) {
  Wallet wallet = storage_->GetWallet(chain_, wallet_id, false, false);
  return storage_->CreateDecoyWallet(chain_, wallet, decoy_pin);
}

inline std::string GetDefaultName(const std::string& prefix, int id) {
  return id == 0 ? prefix : prefix + " #" + std::to_string(id + 1);
}

Wallet NunchukImpl::CreateHotWallet(const std::string& mnemonic,
                                    const std::string& passphrase,
                                    bool need_backup, bool replace) {
  std::string seed = mnemonic.empty() ? Utils::GenerateMnemonic() : mnemonic;
  auto id = storage_->GetHotWalletId();
  auto key_name = GetDefaultName("My key", id);
  auto ss = CreateSoftwareSigner(
      key_name, seed, passphrase, [](int) { return true; }, false, replace);
  auto wallet_name = GetDefaultName("My hot wallet", id);
  WalletType wt = WalletType::SINGLE_SIG;
  AddressType at = AddressType::NATIVE_SEGWIT;
  auto signer = GetDefaultSignerFromMasterSigner(ss.get_id(), wt, at);
  auto wallet = CreateWallet(wallet_name, 1, 1, {signer}, at, wt);
  if (need_backup) {
    wallet.set_need_backup(true);
    storage_->UpdateWallet(chain_, wallet);
  }
  storage_->SetHotWalletId(id + 1);
  return wallet;
}

std::string NunchukImpl::GetUnbackedUpWalletMnemonic(
    const std::string& wallet_id, const std::string& passphrase) {
  auto wallet = storage_->GetWallet(chain_, wallet_id, false);
  if (!wallet.need_backup()) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Wallet is already backed up");
  } else if (wallet.get_wallet_type() != WalletType::SINGLE_SIG &&
             wallet.get_wallet_type() != WalletType::LIQUID) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Invalid wallet type");
  }
  std::string signer_id = wallet.get_signers()[0].get_master_fingerprint();
  return storage_->GetMnemonic(chain_, signer_id, passphrase);
}

std::string NunchukImpl::GetUnbackedUpKeyMnemonic(
    const std::string& signer_id, const std::string& passphrase) {
  auto signer = storage_->GetMasterSigner(chain_, signer_id);
  if (!signer.need_backup()) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Signer is already backed up");
  } else if (signer.get_type() != SignerType::SOFTWARE) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           "Invalid signer type");
  }
  return storage_->GetMnemonic(chain_, signer_id, passphrase);
}

std::string NunchukImpl::DraftWallet(const std::string& name, int m, int n,
                                     const std::vector<SingleSigner>& signers,
                                     AddressType address_type, bool is_escrow,
                                     const std::string& description,
                                     WalletTemplate wallet_template) {
  Wallet wallet("", m, n, Utils::SanitizeSingleSigners(signers), address_type,
                is_escrow, 0);
  wallet.set_wallet_template(wallet_template);
  return wallet.get_descriptor(DefaultDescriptorPath(signers));
}

std::string NunchukImpl::DraftWallet(const std::string& name, int m, int n,
                                     const std::vector<SingleSigner>& signers,
                                     AddressType address_type,
                                     WalletType wallet_type,
                                     const std::string& description,
                                     WalletTemplate wallet_template) {
  Wallet wallet("", name, m, n, Utils::SanitizeSingleSigners(signers),
                address_type, wallet_type, 0);
  wallet.set_wallet_template(wallet_template);
  return wallet.get_descriptor(DefaultDescriptorPath(signers));
}

std::vector<Wallet> NunchukImpl::GetWallets(const std::vector<OrderBy>& orders,
                                            bool skip_balance) {
  static constexpr auto order_func = [](const Wallet& lhs, const Wallet& rhs,
                                        OrderBy order) -> int {
    switch (order) {
      case OrderBy::NAME_ASC:
        return lhs.get_name().compare(rhs.get_name());
      case OrderBy::NAME_DESC:
        return rhs.get_name().compare(lhs.get_name());
      case OrderBy::OLDEST_FIRST:
        return lhs.get_create_date() - rhs.get_create_date();
      case OrderBy::NEWEST_FIRST:
        return rhs.get_create_date() - lhs.get_create_date();
      case OrderBy::MOST_RECENTLY_USED:
        return rhs.get_last_used() - lhs.get_last_used();
      case OrderBy::LEAST_RECENTLY_USED:
        return lhs.get_last_used() - rhs.get_last_used();
        break;
    }
    throw NunchukException(NunchukException::VERSION_NOT_SUPPORTED,
                           "Version not supported");
  };

  static constexpr auto less_func =
      [](const Wallet& lhs, const Wallet& rhs,
         const std::vector<OrderBy>& orders) -> bool {
    for (auto&& order : orders) {
      int order_result = order_func(lhs, rhs, order);
      if (order_result == 0) {
        continue;
      }
      if (order_result < 0) {
        return true;
      }
      if (order_result > 0) {
        return false;
      }
    }
    return lhs.get_id() < rhs.get_id();
  };

  const auto wallet_ids = storage_->ListWallets(chain_);
  std::vector<Wallet> wallets;
  for (auto&& wallet_id : wallet_ids) {
    try {
      auto wallet =
          storage_->GetWallet(chain_, wallet_id, false, true, skip_balance);
      if (wallet.get_id() == wallet_id) wallets.push_back(std::move(wallet));
    } catch (...) {
    }
  }

  std::sort(wallets.begin(), wallets.end(),
            [&](const Wallet& lhs, const Wallet& rhs) {
              return less_func(lhs, rhs, orders);
            });

  return wallets;
}

std::vector<Wallet> NunchukImpl::GetWallets(
    const std::vector<std::string>& wallet_ids, bool skip_balance) {
  std::vector<Wallet> wallets;
  for (auto&& wallet_id : wallet_ids) {
    wallets.push_back(
        storage_->GetWallet(chain_, wallet_id, false, true, skip_balance));
  }
  return wallets;
}

std::vector<std::string> NunchukImpl::ListWalletIds(
    const std::vector<OrderBy>& orders) {
  static constexpr auto order_func = [](const Wallet& lhs, const Wallet& rhs,
                                        OrderBy order) -> int {
    switch (order) {
      case OrderBy::NAME_ASC:
        return lhs.get_name().compare(rhs.get_name());
      case OrderBy::NAME_DESC:
        return rhs.get_name().compare(lhs.get_name());
      case OrderBy::OLDEST_FIRST:
        return lhs.get_create_date() - rhs.get_create_date();
      case OrderBy::NEWEST_FIRST:
        return rhs.get_create_date() - lhs.get_create_date();
      case OrderBy::MOST_RECENTLY_USED:
        return rhs.get_last_used() - lhs.get_last_used();
      case OrderBy::LEAST_RECENTLY_USED:
        return lhs.get_last_used() - rhs.get_last_used();
        break;
    }
    throw NunchukException(NunchukException::VERSION_NOT_SUPPORTED,
                           "Version not supported");
  };

  static constexpr auto less_func =
      [](const Wallet& lhs, const Wallet& rhs,
         const std::vector<OrderBy>& orders) -> bool {
    for (auto&& order : orders) {
      int order_result = order_func(lhs, rhs, order);
      if (order_result == 0) {
        continue;
      }
      if (order_result < 0) {
        return true;
      }
      if (order_result > 0) {
        return false;
      }
    }
    return lhs.get_id() < rhs.get_id();
  };

  const auto wallet_ids = storage_->ListWallets(chain_);
  std::vector<Wallet> wallets;
  for (auto&& wallet_id : wallet_ids) {
    try {
      auto wallet = storage_->GetWallet(chain_, wallet_id, false, false, true);
      if (wallet.get_id() == wallet_id) wallets.push_back(std::move(wallet));
    } catch (...) {
    }
  }

  std::sort(wallets.begin(), wallets.end(),
            [&](const Wallet& lhs, const Wallet& rhs) {
              return less_func(lhs, rhs, orders);
            });

  std::vector<std::string> wallet_ids_sorted;
  for (auto&& wallet : wallets) {
    wallet_ids_sorted.push_back(wallet.get_id());
  }
  return wallet_ids_sorted;
}

Wallet NunchukImpl::GetWallet(const std::string& wallet_id) {
  return storage_->GetWallet(chain_, wallet_id);
}

bool NunchukImpl::HasWallet(const std::string& wallet_id) {
  return storage_->HasWallet(chain_, wallet_id);
}

bool NunchukImpl::DeleteWallet(const std::string& wallet_id) {
  bool rs = storage_->DeleteWallet(chain_, wallet_id);
  storage_listener_();
  if (group_wallet_enable_ && group_service_.HasWallet(wallet_id)) {
    storage_->RemoveGroupWalletId(chain_, wallet_id);
    group_service_.DeleteWallet(wallet_id);
  }
  return rs;
}

bool NunchukImpl::UpdateWallet(const Wallet& wallet) {
  wallet.check_valid();

  bool rs = storage_->UpdateWallet(chain_, wallet);
  if (!wallet.is_archived()) {
    ScanWalletAddress(wallet.get_id(), true, true);
  }
  storage_listener_();
  return rs;
}

std::string NunchukImpl::GetLedgerWalletHmac(const std::string& wallet_id) {
  return storage_->GetLedgerWalletHmac(chain_, wallet_id);
}

bool NunchukImpl::SetLedgerWalletHmac(const std::string& wallet_id,
                                      const std::string& hmac) {
  if (!IsLedgerWalletHmac(hmac)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Invalid Ledger wallet HMAC");
  }
  return storage_->SetLedgerWalletHmac(chain_, wallet_id, hmac);
}

std::string NunchukImpl::GetBitBoxPairingData() {
  return storage_->GetBitBoxPairingData(chain_);
}

bool NunchukImpl::SetBitBoxPairingData(const std::string& data) {
  return storage_->SetBitBoxPairingData(chain_, data);
}

bool NunchukImpl::ExportWallet(const std::string& wallet_id,
                               const std::string& file_path,
                               ExportFormat format) {
  return storage_->ExportWallet(chain_, wallet_id, file_path, format);
}

Wallet NunchukImpl::ImportWalletDb(const std::string& file_path) {
  std::string id = storage_->ImportWalletDb(chain_, file_path);
  storage_listener_();
  return storage_->GetWallet(chain_, id, true);
}

Wallet NunchukImpl::ImportWalletDescriptor(const std::string& file_path,
                                           const std::string& name,
                                           const std::string& description) {
  std::string descs = trim_copy(storage_->LoadFile(file_path));
  Wallet wallet = Utils::ParseWalletDescriptor(descs);
  wallet.set_name(name);
  wallet.set_description(description);
  return CreateWallet(wallet, true);
}

Wallet NunchukImpl::ImportWalletConfigFile(const std::string& file_path,
                                           const std::string& description) {
  std::string config = storage_->LoadFile(file_path);
  return ImportWalletFromConfig(config, description);
}

std::string NunchukImpl::ExportBip138Wallet(const std::string& wallet_id) {
  return bip138::ExportWalletBackup(GetWallet(wallet_id));
}

std::string NunchukImpl::XpubForPath(const std::string& signer_id,
                                     const std::string& path) {
  std::string xpub = storage_->GetMasterSignerXPub(chain_, signer_id, path);
  if (!xpub.empty()) return xpub;
  try {
    xpub = storage_->GetRemoteSigner(chain_, signer_id, path).get_xpub();
  } catch (const StorageException&) {
  }
  if (!xpub.empty()) return xpub;
  try {
    xpub = GetSignerFromMasterSigner(signer_id, path).get_xpub();
  } catch (const BaseException&) {
  }
  return xpub;
}

Wallet NunchukImpl::ImportBip138Wallet(const std::string& backup,
                                       const std::string& signer_id,
                                       const std::string& name,
                                       const std::string& description) {
  const bool raw =
      backup.size() >= 6 && backup.compare(0, 6, bip138::kMagic) == 0;
  const std::string encoded =
      raw ? bip138::ToBase64(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(backup.data()), backup.size()))
          : backup;

  std::vector<std::string> xpubs;
  const auto paths = bip138::BackupDerivationPaths(encoded);
  if (!paths.empty()) {
    for (const auto& path : paths) {
      const auto xpub = XpubForPath(signer_id, path);
      if (!xpub.empty()) xpubs.push_back(xpub);
    }
  } else {
    for (const auto& signer : storage_->GetSignerXpubs(chain_, signer_id)) {
      if (!signer.get_xpub().empty()) xpubs.push_back(signer.get_xpub());
    }
  }

  std::vector<std::string> unique;
  for (const auto& xpub : xpubs) {
    if (std::find(unique.begin(), unique.end(), xpub) == unique.end()) {
      unique.push_back(xpub);
    }
  }

  for (const auto& xpub : unique) {
    try {
      const auto key = bip138::XpubRoot(xpub);
      Wallet wallet = bip138::ImportWalletBackup(encoded, key, name);
      wallet.set_description(description);
      return CreateWallet(wallet, true);
    } catch (const NunchukException& error) {
      if (error.code() == NunchukException::DECRYPT_FAIL ||
          error.code() == NunchukException::INVALID_PARAMETER) {
        continue;
      }
      if (error.code() != NunchukException::INVALID_FORMAT) throw;
      try {
        Wallet wallet = bip138::ParseLiana(encoded, xpub);
        wallet.set_name(name);
        wallet.set_description(description);
        return CreateWallet(wallet, true);
      } catch (const NunchukException& liana) {
        if (liana.code() != NunchukException::DECRYPT_FAIL &&
            liana.code() != NunchukException::INVALID_PARAMETER) {
          throw;
        }
      }
    }
  }
  throw NunchukException(NunchukException::DECRYPT_FAIL,
                         "BIP138 decryption failed");
}

Wallet NunchukImpl::RecoverBip138Wallet(const std::string& backup,
                                        const std::string& name,
                                        const std::string& description,
                                        std::function<bool(int, int)> progress) {
  auto ids = storage_->ListMasterSigners(chain_);
  std::sort(ids.begin(), ids.end());
  const int total = static_cast<int>(ids.size());
  auto report = [&](int checked) {
    if (progress && !progress(checked, total)) {
      throw NunchukException(NunchukException::ACTION_CANCELED,
                             "BIP138 recovery canceled");
    }
  };
  report(0);

  int checked = 0;
  for (const auto& signer_id : ids) {
    try {
      Wallet wallet = ImportBip138Wallet(backup, signer_id, name, description);
      report(checked + 1);
      return wallet;
    } catch (const NunchukException& error) {
      if (error.code() != NunchukException::DECRYPT_FAIL) throw;
    } catch (const StorageException& error) {
      if (error.code() != StorageException::MASTERSIGNER_NOT_FOUND) throw;
    }
    checked++;
    report(checked);
  }
  throw NunchukException(NunchukException::DECRYPT_FAIL,
                         "BIP138 decryption failed");
}

Wallet NunchukImpl::ImportWalletFromConfig(const std::string& config,
                                           const std::string& description) {
  std::string name;
  AddressType address_type;
  WalletType wallet_type;
  int m;
  int n;
  std::vector<SingleSigner> signers;
  if (!ParseConfig(chain_, config, name, address_type, wallet_type, m, n,
                   signers)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Could not parse multisig config");
  }
  return CreateWallet(name, m, n, signers, address_type, wallet_type,
                      description, true);
}

void NunchukImpl::ForceRefreshWallet(const std::string& wallet_id) {
  storage_->ForceRefresh(chain_, wallet_id);
  ScanWalletAddress(wallet_id, true);
}

void NunchukImpl::ScanWalletAddress(const std::string& wallet_id, bool force,
                                    bool from_start) {
  if (wallet_id.empty()) return;
  time_t current = std::time(0);
  if (!force && current - last_scan_[wallet_id] < 600) return;
  last_scan_[wallet_id] = current;
  scan_wallet_.push_back(
      std::async(std::launch::async, [this, wallet_id, from_start] {
        RunScanWalletAddress(wallet_id, from_start);
      }));
}

void NunchukImpl::RunScanWalletAddress(const std::string& wallet_id,
                                       bool from_start) {
  auto wallet = GetWallet(wallet_id);
  auto* sync = SyncForLiquid(wallet.get_wallet_type() == WalletType::LIQUID);
  int index = -1;
  std::string address;
  if (wallet.is_escrow()) {
    auto descriptor = wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);
    address = CoreUtils::getInstance().DeriveAddress(descriptor, index);
    sync->LookAhead(chain_, wallet_id, address, index, false);
  } else {
    // scan internal address
    index = from_start
                ? 0
                : storage_->GetCurrentAddressIndex(chain_, wallet_id, true);
    if (index < 0) index = 0;
    address = GetUnusedAddress(wallet, index, true);
    storage_->AddAddress(chain_, wallet_id, address, index, true);
    // scan external address
    index = from_start
                ? 0
                : storage_->GetCurrentAddressIndex(chain_, wallet_id, false);
    if (index < 0) index = 0;
    address = GetUnusedAddress(wallet, index, false);
  }

  // auto create an unused external address
  storage_->AddAddress(chain_, wallet_id, address, index, false);
}

std::string NunchukImpl::GetUnusedAddress(const Wallet& wallet, int& index,
                                          bool internal) {
  const std::string wallet_id = wallet.get_id();
  auto* sync = SyncForLiquid(wallet.get_wallet_type() == WalletType::LIQUID);
  std::string descriptor;
  std::shared_ptr<wally::WallySigner> signer;
  std::string path;
  if (wallet.get_wallet_type() != WalletType::LIQUID) {
    descriptor = wallet.get_descriptor(internal ? DescriptorPath::INTERNAL_ALL
                                                : DescriptorPath::EXTERNAL_ALL);
  } else {
    signer = storage_->GetWallySignerForWallet(chain_, wallet_id);
    path = wallet.get_signers()[0].get_derivation_path();
  }

  if (sync->SupportBatchLookAhead()) {
    int lastUsedIndex = index - 1;
    while (true) {
      std::vector<std::string> addresses;
      std::vector<int> indexes;
      for (int i = index; i < index + wallet.get_gap_limit(); i++) {
        addresses.push_back(
            DeriveAddress(descriptor, signer, path, i, internal));
        indexes.push_back(i);
      }
      int last =
          sync->BatchLookAhead(chain_, wallet_id, addresses, indexes, internal);
      if (last == -1) {
        index = lastUsedIndex + 1;
        return DeriveAddress(descriptor, signer, path, index, internal);
      }
      lastUsedIndex = index + last;
      index = index + wallet.get_gap_limit();
    }
  }

  int consecutive_unused = 0;
  std::vector<std::string> unused_addresses;
  std::map<std::string, int> addresses_index;
  while (true) {
    auto address = DeriveAddress(descriptor, signer, path, index, internal);
    addresses_index[address] = index;
    if (sync->LookAhead(chain_, wallet_id, address, index, internal)) {
      for (auto&& a : unused_addresses) {
        storage_->AddAddress(chain_, wallet_id, a, addresses_index[a],
                             internal);
      }
      unused_addresses.clear();
      consecutive_unused = 0;
    } else {
      unused_addresses.push_back(address);
      consecutive_unused++;
    }
    index++;
    if (consecutive_unused == wallet.get_gap_limit()) {
      index = index - wallet.get_gap_limit();
      return unused_addresses[0];
    }
  }
}

std::vector<Device> NunchukImpl::GetDevices() { return hwi_.Enumerate(); }

void NunchukImpl::PromtPinOnDevice(const Device& device) {
  hwi_.PromptPin(device);
}

void NunchukImpl::SendPinToDevice(const Device& device,
                                  const std::string& pin) {
  hwi_.SendPin(device, pin);
}

void NunchukImpl::SendPassphraseToDevice(const Device& device,
                                         const std::string& passphrase) {
  hwi_.SendPassphrase(device, passphrase);
}

void NunchukImpl::KillHwiProcess() { hwi_.KillHwiProcess(); }

void NunchukImpl::VerifySingleSigner(const Device& device,
                                     const SingleSigner& signer) {
  auto xpub = hwi_.GetXpubAtPath(device, signer.get_derivation_path());
  if (xpub != signer.get_xpub() ||
      signer.get_master_fingerprint() != device.get_master_fingerprint()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "This signer does not match the connected device.");
  }
}

MasterSigner NunchukImpl::CreateMasterSigner(
    const std::string& raw_name, const Device& device,
    std::function<bool(int)> progress) {
  std::string name = trim_copy(raw_name);
  Device signer_device = device;
  if (signer_device.get_master_fingerprint().empty()) {
    signer_device = Device(
        device.get_type(), device.get_path(), device.get_model(),
        hwi_.GetMasterFingerprint(device), device.needs_pass_phrase_sent(),
        device.needs_pin_sent(), device.initialized());
  }
  std::string id = storage_->CreateMasterSigner(chain_, name, signer_device);
  const std::string deviceType = signer_device.get_type();
  std::vector<SignerTag> tags;
  if (deviceType == "ledger") {
    tags.push_back(SignerTag::LEDGER);
  } else if (deviceType == "trezor") {
    tags.push_back(SignerTag::TREZOR);
  } else if (deviceType == "keepkey") {
    tags.push_back(SignerTag::KEEPKEY);
  } else if (deviceType == "bitbox02") {
    tags.push_back(SignerTag::BITBOX);
  } else if (deviceType == "coldcard") {
    tags.push_back(SignerTag::COLDCARD);
  } else if (deviceType == "jade") {
    tags.push_back(SignerTag::JADE);
  }

  storage_->CacheMasterSignerXPub(
      chain_, id,
      [&](std::string path) { return hwi_.GetXpubAtPath(signer_device, path); },
      progress, true);
  storage_listener_();

  MasterSigner mastersigner{id, signer_device, std::time(0),
                            SignerType::HARDWARE};
  mastersigner.set_name(name);
  mastersigner.set_tags(tags);
  storage_->UpdateMasterSigner(chain_, mastersigner);
  return mastersigner;
}

MasterSigner NunchukImpl::CreateSoftwareSigner(
    const std::string& raw_name, const std::string& mnemonic,
    const std::string& passphrase, std::function<bool(int)> progress,
    bool is_primary, bool replace, std::string primary_decoy_pin) {
  if (!Utils::CheckMnemonic(mnemonic)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Invalid mnemonic");
  }
  SoftwareSigner signer{mnemonic, passphrase};
  std::string name = trim_copy(raw_name);
  std::string id = to_lower_copy(signer.GetMasterFingerprint());
  if (storage_->HasSigner(chain_, id) && !replace) {
    throw StorageException(StorageException::SIGNER_EXISTS,
                           strprintf("Signer already exists id = '%s'", id));
  }

  if (is_primary) {
    std::string address = signer.GetAddressAtPath(LOGIN_SIGNING_PATH);
    PrimaryKey key{name, id, account_, address};
    key.set_decoy_pin(primary_decoy_pin);
    if (!storage_->AddPrimaryKey(chain_, key)) {
      throw StorageException(StorageException::SQL_ERROR,
                             "Create primary key failed");
    }
  }

  Device device{"software", "nunchuk", id};
  storage_->CreateMasterSigner(chain_, name, device, mnemonic);
  storage_->CacheMasterSignerXPub(
      chain_, id, [&](std::string path) { return signer.GetXpubAtPath(path); },
      progress, true);
  storage_listener_();

  MasterSigner mastersigner{id, device, std::time(0), SignerType::SOFTWARE};
  mastersigner.set_name(name);
  return mastersigner;
}

MasterSigner NunchukImpl::CreateSoftwareSignerFromMasterXprv(
    const std::string& raw_name, const std::string& master_xprv,
    std::function<bool(int)> progress, bool is_primary, bool replace,
    std::string primary_decoy_pin) {
  SoftwareSigner signer{master_xprv};
  std::string name = trim_copy(raw_name);
  std::string id = to_lower_copy(signer.GetMasterFingerprint());
  if (storage_->HasSigner(chain_, id) && !replace) {
    throw StorageException(StorageException::SIGNER_EXISTS,
                           strprintf("Signer already exists id = '%s'", id));
  }

  if (is_primary) {
    std::string address = signer.GetAddressAtPath(LOGIN_SIGNING_PATH);
    PrimaryKey key{name, id, account_, address};
    key.set_decoy_pin(primary_decoy_pin);
    if (!storage_->AddPrimaryKey(chain_, key)) {
      throw StorageException(StorageException::SQL_ERROR,
                             "Create primary key failed");
    }
  }

  Device device{"software", "nunchuk", id};
  storage_->CreateMasterSignerFromMasterXprv(chain_, name, device, master_xprv);
  storage_->CacheMasterSignerXPub(
      chain_, id, [&](std::string path) { return signer.GetXpubAtPath(path); },
      progress, true);
  storage_listener_();

  MasterSigner mastersigner{id, device, std::time(0), SignerType::SOFTWARE};
  mastersigner.set_name(name);
  return mastersigner;
}

bool NunchukImpl::DeletePrimaryKey() {
  return storage_->RemovePrimaryKey(chain_, account_);
}

std::string NunchukImpl::SignLoginMessage(const std::string& mastersigner_id,
                                          const std::string& message) {
  auto signer = storage_->GetSoftwareSigner(chain_, mastersigner_id);
  return signer.SignMessage(message, LOGIN_SIGNING_PATH);
}

void NunchukImpl::SendSignerPassphrase(const std::string& mastersigner_id,
                                       const std::string& passphrase) {
  storage_->SendSignerPassphrase(chain_, mastersigner_id, passphrase);
}

void NunchukImpl::ClearSignerPassphrase(const std::string& mastersigner_id) {
  storage_->ClearSignerPassphrase(chain_, mastersigner_id);
}

bool NunchukImpl::IsValidSignerPassphrase(const std::string& mastersigner_id,
                                          const std::string& passphrase) {
  return storage_->IsValidSignerPassphrase(chain_, mastersigner_id, passphrase);
}

bool NunchukImpl::HasSignerMnemonic(const std::string& signer_id) {
  return storage_->HasSignerMnemonic(chain_, signer_id);
}

bool NunchukImpl::HasSignerMasterXprv(const std::string& signer_id) {
  return storage_->HasSignerMasterXprv(chain_, signer_id);
}

std::string NunchukImpl::GetSignerMnemonic(const std::string& signer_id,
                                           const std::string& passphrase) {
  return storage_->GetMnemonic(chain_, signer_id, passphrase);
}

std::string NunchukImpl::GetSignerMasterXprv(const std::string& signer_id) {
  return storage_->GetMasterXprv(chain_, signer_id);
}

SingleSigner NunchukImpl::GetSignerFromMasterSigner(
    const std::string& mastersigner_id, const WalletType& wallet_type,
    const AddressType& address_type, int index) {
  try {
    return storage_->GetSignerFromMasterSigner(
        chain_, mastersigner_id, wallet_type, address_type, index);
  } catch (NunchukException& ne) {
    if (ne.code() == NunchukException::RUN_OUT_OF_CACHED_XPUB) {
      auto master = GetMasterSigner(mastersigner_id);
      if (master.get_type() == SignerType::HARDWARE ||
          master.get_type() == SignerType::COLDCARD_NFC ||
          master.get_type() == SignerType::AIRGAP) {
        Device device{mastersigner_id};
        auto path = GetBip32Path(chain_, wallet_type, address_type, index);
        auto xpub = hwi_.GetXpubAtPath(device, path);
        auto signer = SingleSigner(
            master.get_name(), xpub, "", path, {0, 1}, mastersigner_id,
            master.get_last_health_check(), mastersigner_id, false,
            master.get_type(), master.get_tags(), master.is_visible());
        return storage_->AddSignerToMasterSigner(
            chain_, mastersigner_id, Utils::SanitizeSingleSigner(signer));
      }
    }
    throw;
  }
}

SingleSigner NunchukImpl::CreateSigner(
    const std::string& raw_name, const std::string& xpub,
    const std::string& public_key, const std::string& derivation_path,
    const std::string& master_fingerprint, SignerType signer_type,
    std::vector<SignerTag> tags, bool replace) {
  const SingleSigner signer = Utils::SanitizeSingleSigner(SingleSigner(
      raw_name, xpub, public_key, derivation_path, {0, 1}, master_fingerprint,
      std::time(nullptr), {}, false, signer_type, tags));
  auto rs = storage_->CreateSingleSigner(
      chain_, signer.get_name(), signer.get_xpub(), signer.get_public_key(),
      signer.get_derivation_path(), signer.get_master_fingerprint(),
      signer.get_type(), signer.get_tags(), replace);
  storage_listener_();
  return rs;
}

bool NunchukImpl::HasSigner(const SingleSigner& signer) {
  return storage_->HasSigner(chain_, signer);
}

SingleSigner NunchukImpl::GetSigner(const SingleSigner& signer) {
  return storage_->GetTrueSigner0(chain_, signer, false);
}

int NunchukImpl::GetCurrentIndexFromMasterSigner(
    const std::string& mastersigner_id, const WalletType& wallet_type,
    const AddressType& address_type) {
  return storage_->GetCurrentIndexFromMasterSigner(chain_, mastersigner_id,
                                                   wallet_type, address_type);
}

SingleSigner NunchukImpl::GetUnusedSignerFromMasterSigner(
    const std::string& mastersigner_id, const WalletType& wallet_type,
    const AddressType& address_type) {
  int index = GetCurrentIndexFromMasterSigner(mastersigner_id, wallet_type,
                                              address_type);
  auto mastersigner = GetMasterSigner(mastersigner_id);
  if (index < 0) {
    // Auto top up XPUBs for SOFTWARE signer
    if (mastersigner.get_type() == SignerType::SOFTWARE) {
      auto ss = storage_->GetSoftwareSigner(chain_, mastersigner_id);
      storage_->CacheMasterSignerXPub(
          chain_, mastersigner_id,
          [&](const std::string& path) { return ss.GetXpubAtPath(path); },
          [](int) { return true; }, false);
      index = GetCurrentIndexFromMasterSigner(mastersigner_id, wallet_type,
                                              address_type);
    }
  }
  if (index < 0) {
    throw NunchukException(
        NunchukException::RUN_OUT_OF_CACHED_XPUB,
        strprintf("[%s] has run out of XPUBs. Please top up.",
                  mastersigner.get_name()));
  }
  return GetSignerFromMasterSigner(mastersigner_id, wallet_type, address_type,
                                   index);
}

SingleSigner NunchukImpl::GetDefaultSignerFromMasterSigner(
    const std::string& mastersigner_id, const WalletType& wallet_type,
    const AddressType& address_type) {
  return GetSignerFromMasterSigner(mastersigner_id, wallet_type, address_type,
                                   0);
}

SingleSigner NunchukImpl::GetSigner(const std::string& xfp,
                                    const WalletType& wallet_type,
                                    const AddressType& address_type,
                                    int index) {
  auto path = GetBip32Path(chain_, wallet_type, address_type, index);
  try {
    return storage_->GetSignerFromMasterSigner(chain_, xfp, path);
  } catch (NunchukException& ne) {
    return storage_->GetRemoteSigner(chain_, xfp, path);
  }
}

int NunchukImpl::GetLastUsedSignerIndex(const std::string& xfp,
                                        const WalletType& wt,
                                        const AddressType& at) {
  int cur = storage_->GetLastUsedIndexFromMasterSigner(chain_, xfp, wt, at);
  auto remote = storage_->GetRemoteSigners(chain_, xfp);
  for (auto&& signer : remote) {
    if (!signer.is_used()) continue;
    int index = GetIndexFromPath(wt, at, signer.get_derivation_path());
    if (index > cur && FormalizePath(GetBip32Path(chain_, wt, at, index)) ==
                           FormalizePath(signer.get_derivation_path())) {
      cur = index;
    }
  }
  return cur;
}

static SingleSigner DeriveSigner(const SingleSigner& signer,
                                 const std::string& path, std::string suffix) {
  std::replace(suffix.begin(), suffix.end(), 'h', '\'');
  std::vector<uint32_t> keypath;
  if (!ParseHDKeypath("m" + suffix, keypath)) {
    throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                           strprintf("Invalid derivation path [%s].", path));
  }
  auto xpub = DecodeExtPubKey(signer.get_xpub());
  for (auto index : keypath) {
    if (!xpub.Derive(xpub, index)) {
      throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                             "Invalid derivation path");
    }
  }
  return SingleSigner(
      signer.get_name(), EncodeExtPubKey(xpub), signer.get_public_key(), path,
      signer.get_external_internal_index(), signer.get_master_fingerprint(),
      signer.get_last_health_check(), signer.get_master_signer_id(),
      signer.is_used(), signer.get_type(), signer.get_tags(),
      signer.is_visible());
}

SingleSigner NunchukImpl::GetSignerFromMasterSigner(
    const std::string& mastersigner_id, const std::string& path) {
  if (!Utils::IsValidDerivationPath(path)) {
    throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                           strprintf("Invalid derivation path [%s].", path));
  }
  try {
    return storage_->GetSignerFromMasterSigner(chain_, mastersigner_id, path);
  } catch (NunchukException& ne) {
    if (ne.code() == NunchukException::RUN_OUT_OF_CACHED_XPUB) {
      std::string signer_path = path;
      std::string suffix;
      const auto last_hardened = path.find_last_of("h'");
      if (last_hardened != std::string::npos &&
          last_hardened + 1 < path.size()) {
        signer_path = path.substr(0, last_hardened + 1);
        suffix = path.substr(last_hardened + 1);
        try {
          auto signer = GetSignerFromMasterSigner(mastersigner_id, signer_path);
          return DeriveSigner(signer, path, suffix);
        } catch (NunchukException& signer_error) {
          if (signer_error.code() != NunchukException::RUN_OUT_OF_CACHED_XPUB) {
            throw;
          }
        }
      }
      auto master = GetMasterSigner(mastersigner_id);
      if (master.get_type() == SignerType::HARDWARE) {
        Device device{mastersigner_id};
        auto xpub = hwi_.GetXpubAtPath(device, signer_path);
        auto signer = SingleSigner(
            master.get_name(), xpub, "", signer_path, {0, 1}, mastersigner_id,
            master.get_last_health_check(), mastersigner_id, false,
            master.get_type(), master.get_tags(), master.is_visible());
        return suffix.empty() ? signer : DeriveSigner(signer, path, suffix);
      }
    }
    throw;
  }
}

std::vector<SingleSigner> NunchukImpl::GetSignersFromMasterSigner(
    const std::string& mastersigner_id) {
  return storage_->GetSignersFromMasterSigner(chain_, mastersigner_id);
}

int NunchukImpl::GetNumberOfSignersFromMasterSigner(
    const std::string& mastersigner_id) {
  return GetSignersFromMasterSigner(mastersigner_id).size();
}

std::vector<MasterSigner> NunchukImpl::GetMasterSigners() {
  auto mastersigner_ids = storage_->ListMasterSigners(chain_);
  std::vector<MasterSigner> mastersigners;
  for (auto&& id : mastersigner_ids) {
    if (storage_->IsMasterSigner(chain_, id)) {
      mastersigners.push_back(GetMasterSigner(id));
    }
  }
  return mastersigners;
}

MasterSigner NunchukImpl::GetMasterSigner(const std::string& mastersigner_id) {
  return storage_->GetMasterSigner(chain_, mastersigner_id);
}

bool NunchukImpl::DeleteMasterSigner(const std::string& mastersigner_id) {
  bool rs = storage_->DeleteMasterSigner(chain_, mastersigner_id);
  storage_listener_();
  return rs;
}

bool NunchukImpl::UpdateMasterSigner(const MasterSigner& mastersigner) {
  bool rs = storage_->UpdateMasterSigner(chain_, mastersigner);
  storage_listener_();
  return rs;
}

std::vector<SingleSigner> NunchukImpl::GetRemoteSigners() {
  return storage_->GetRemoteSigners(chain_);
}

bool NunchukImpl::DeleteRemoteSigner(const std::string& master_fingerprint,
                                     const std::string& derivation_path) {
  bool rs =
      storage_->DeleteRemoteSigner(chain_, master_fingerprint, derivation_path);
  storage_listener_();
  return rs;
}

bool NunchukImpl::UpdateRemoteSigner(const SingleSigner& remotesigner) {
  bool rs = storage_->UpdateRemoteSigner(chain_, remotesigner);
  storage_listener_();
  return rs;
}

std::string NunchukImpl::GetHealthCheckPath() {
  return (chain_ == Chain::MAIN
              ? GetDerivationPathView(MAINNET_HEALTH_CHECK_PATH)
              : GetDerivationPathView(TESTNET_HEALTH_CHECK_PATH));
}

HealthStatus NunchukImpl::HealthCheckMasterSigner(
    const std::string& fingerprint, std::string& message,
    std::string& signature, std::string& path) {
  message = message.empty() ? Utils::GenerateHealthCheckMessage() : message;
  if (message.size() < MESSAGE_MIN_LEN) {
    throw NunchukException(NunchukException::MESSAGE_TOO_SHORT,
                           "Message too short!");
  }

  bool existed = true;
  SignerType signerType = SignerType::HARDWARE;
  std::string id = fingerprint;
  Device device{fingerprint};
  std::string deviceType;
  try {
    auto signer = GetMasterSigner(id);
    signerType = signer.get_type();
    device = signer.get_device();
    deviceType = device.get_type();
  } catch (StorageException& se) {
    if (se.code() == StorageException::MASTERSIGNER_NOT_FOUND) {
      existed = false;
    } else {
      throw;
    }
  }
  path = chain_ == Chain::MAIN ? MAINNET_HEALTH_CHECK_PATH
                               : TESTNET_HEALTH_CHECK_PATH;
  if (signerType == SignerType::SOFTWARE) {
    auto ss = storage_->GetSoftwareSigner(chain_, id);
    signature = ss.SignMessage(message, path);
    return HealthStatus::SUCCESS;
  } else if (signerType == SignerType::FOREIGN_SOFTWARE) {
    throw NunchukException(
        NunchukException::INVALID_SIGNER_TYPE,
        strprintf("Can not healthcheck foreign software id = '%s'", id));
  } else if (signerType == SignerType::NFC ||
             signerType == SignerType::SATOCHIP_NFC) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           strprintf("Must be healthcheck with NFC "
                                     "id = '%s'",
                                     id));
  }

  if (deviceType == "ledger") std::replace(path.begin(), path.end(), '\'', 'h');

  std::string xpub;

  auto get_native_segwit_xpub = [&]() {
    path = "m/84'/0'/0'/1/0";
    xpub = hwi_.GetXpubAtPath(device, "m/84'/0'/0'");
    CExtPubKey xkey = DecodeExtPubKey(xpub);
    if (!xkey.Derive(xkey, 1)) {
      throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                             "Invalid path");
    }
    if (!xkey.Derive(xkey, 0)) {
      throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                             "Invalid path");
    }
    xpub = EncodeExtPubKey(xkey);
  };

  if (deviceType == "trezor" || deviceType == "bitbox02") {
    // Workaround for Trezor: 'Forbidden key path'
    get_native_segwit_xpub();
  } else {
    try {
      xpub = hwi_.GetXpubAtPath(device, path);
    } catch (HWIException& he) {
      get_native_segwit_xpub();
    }
  }

  if (existed && signerType == SignerType::HARDWARE &&
      deviceType != "bitbox02" && deviceType != "ledger" &&
      deviceType != "trezor" && deviceType != "keepkey") {
    std::string master_xpub = hwi_.GetXpubAtPath(device, "m");
    std::string stored_master_xpub =
        storage_->GetMasterSignerXPub(chain_, id, "m");
    if (!stored_master_xpub.empty() && master_xpub != stored_master_xpub) {
      return HealthStatus::KEY_NOT_MATCHED;
    }

    std::string stored_xpub = storage_->GetMasterSignerXPub(chain_, id, path);
    if (!stored_xpub.empty() && xpub != stored_xpub) {
      return HealthStatus::KEY_NOT_MATCHED;
    }
  }

  std::string descriptor = GetPkhDescriptor(xpub);
  std::string address = CoreUtils::getInstance().DeriveAddress(descriptor);
  signature = hwi_.SignMessage(device, message, path);

  if (CoreUtils::getInstance().VerifyMessage(address, signature, message)) {
    if (existed && signerType == SignerType::HARDWARE) {
      storage_->SetHealthCheckSuccess(chain_, id);
    }
    return HealthStatus::SUCCESS;
  } else {
    return HealthStatus::SIGNATURE_INVALID;
  }
}

HealthStatus NunchukImpl::HealthCheckSingleSigner(
    const SingleSigner& signer, const std::string& message,
    const std::string& signature) {
  if (message.size() < MESSAGE_MIN_LEN) {
    throw NunchukException(NunchukException::MESSAGE_TOO_SHORT,
                           "Message too short!");
  }

  std::string pkh_address;
  if (signer.get_public_key().empty()) {
    std::string descriptor = GetPkhDescriptor(signer.get_xpub());
    pkh_address = CoreUtils::getInstance().DeriveAddress(descriptor);
  } else {
    CPubKey pubkey(ParseHex(signer.get_public_key()));
    pkh_address = EncodeDestination(PKHash(pubkey.GetID()));
  }

  std::vector<std::string> addresses{pkh_address};

  if (auto pubkey = DecodeExtPubKey(signer.get_xpub());
      pubkey.Derive(pubkey, 0) && pubkey.Derive(pubkey, 0)) {
    auto derived_signer = SingleSigner(
        signer.get_name(), EncodeExtPubKey(pubkey), signer.get_public_key(),
        signer.get_derivation_path() + "/0/0",
        signer.get_external_internal_index(), signer.get_master_fingerprint(),
        signer.get_last_health_check());
    auto descriptor = GetDescriptor(derived_signer, AddressType::LEGACY);
    addresses.push_back(CoreUtils::getInstance().DeriveAddress(descriptor));
  }

  for (auto&& address : addresses) {
    try {
      if (CoreUtils::getInstance().VerifyMessage(address, signature, message)) {
        storage_->SetHealthCheckSuccess(chain_, signer);
        return HealthStatus::SUCCESS;
      }
    } catch (...) {
      // ignored
    }
  }
  return HealthStatus::SIGNATURE_INVALID;
}

std::vector<Transaction> NunchukImpl::GetTransactionHistory(
    const std::string& wallet_id, int count, int skip) {
  auto txs = storage_->GetTransactions(chain_, wallet_id, count, skip);
  auto removed_iter =
      std::remove_if(txs.begin(), txs.end(), [](const Transaction& tx) -> bool {
        return tx.get_status() == TransactionStatus::REPLACED;
      });
  txs.erase(removed_iter, txs.end());
  return txs;
}

bool NunchukImpl::ExportTransactionHistory(const std::string& wallet_id,
                                           const std::string& file_path,
                                           ExportFormat format) {
  if (format != ExportFormat::CSV) return false;
  std::stringstream value;
  auto txs = GetTransactionHistory(wallet_id, 10000, 0);
  std::sort(txs.begin(), txs.end(),
            [](const Transaction& lhs, const Transaction& rhs) {
              return std::make_pair(lhs.get_status(), lhs.get_height()) <
                     std::make_pair(rhs.get_status(), rhs.get_height());
            });
  value << "txid,fee,amount,height,memo" << std::endl;
  for (auto&& tx : txs) {
    value << tx.get_txid() << "," << tx.get_fee() << ","
          << ((tx.is_receive() ? 1 : -1) * tx.get_sub_amount()) << ","
          << tx.get_height() << "," << quoted(tx.get_memo()) << std::endl;
  }
  return storage_->WriteFile(file_path, value.str());
}

std::vector<std::string> NunchukImpl::GetAddresses(const std::string& wallet_id,
                                                   bool used, bool internal) {
  return storage_->GetAddresses(chain_, wallet_id, used, internal);
}

std::string NunchukImpl::NewAddress(const std::string& wallet_id,
                                    bool internal) {
  bool liquid = storage_->IsSupportLiquid(chain_, wallet_id);
  return SyncForLiquid(liquid)->NewAddress(chain_, wallet_id, internal);
}

Amount NunchukImpl::GetAddressBalance(const std::string& wallet_id,
                                      const std::string& address) {
  return storage_->GetAddressBalance(chain_, wallet_id, address);
}

bool NunchukImpl::MarkAddressAsUsed(const std::string& wallet_id,
                                    const std::string& address) {
  return storage_->MarkAddressAsUsed(chain_, wallet_id, address);
}

std::vector<UnspentOutput> NunchukImpl::GetUnspentOutputs(
    const std::string& wallet_id) {
  return storage_->GetUtxos(chain_, wallet_id);
}

std::map<std::string, std::pair<std::vector<UnspentOutput>, bool>>
NunchukImpl::GetReusedAddresses(const std::string& wallet_id, bool include_empty) {
  auto wallet = storage_->GetWallet(chain_, wallet_id, false, false, true);
  if (wallet.get_wallet_type() == WalletType::LIQUID) return {};

  std::map<std::string, std::pair<std::vector<UnspentOutput>, bool>> grouped{};
  auto utxos = storage_->GetUtxos(chain_, wallet_id, true);
  for (auto& utxo : utxos) {
    auto& group = grouped[utxo.get_address()];
    if (utxo.get_status() == CoinStatus::SPENT) {
      group.second = true;
    } else {
      group.first.push_back(std::move(utxo));
    }
  }
  for (auto it = grouped.begin(); it != grouped.end();) {
    const auto unspent = it->second.first.size();
    const bool has_spent = it->second.second;
    if ((has_spent && (include_empty || unspent >= 1)) || unspent > 1) {
      ++it;
    } else {
      it = grouped.erase(it);
    }  
  }
  return grouped;
}

std::vector<UnspentOutput> NunchukImpl::GetUnspentOutputsFromTxInputs(
    const std::string& wallet_id, const std::vector<TxInput>& txInputs) {
  auto utxos = storage_->GetUtxos(chain_, wallet_id);
  auto check = [&](const UnspentOutput& coin) {
    for (auto&& input : txInputs) {
      if (input.txid == coin.get_txid() && input.vout == coin.get_vout())
        return false;
    }
    return true;
  };
  utxos.erase(std::remove_if(utxos.begin(), utxos.end(), check), utxos.end());
  return utxos;
}

std::vector<UnspentOutput> NunchukImpl::GetCoins(const std::string& wallet_id) {
  return storage_->GetUtxos(chain_, wallet_id, true);
}

std::vector<UnspentOutput> NunchukImpl::GetCoinsFromTxInputs(
    const std::string& wallet_id, const std::vector<TxInput>& txInputs) {
  auto coins = storage_->GetUtxos(chain_, wallet_id, true);
  std::vector<UnspentOutput> rs{};
  for (auto&& input : txInputs) {
    auto coin =
        std::find_if(coins.begin(), coins.end(), [&](const UnspentOutput& e) {
          return e.get_txid() == input.txid && e.get_vout() == input.vout;
        });
    if (coin != coins.end()) rs.push_back(*coin);
  }
  return rs;
}

bool NunchukImpl::ExportUnspentOutputs(const std::string& wallet_id,
                                       const std::string& file_path,
                                       ExportFormat format) {
  if (format != ExportFormat::CSV) return false;
  std::stringstream value;
  auto utxos = GetUnspentOutputs(wallet_id);
  value << "txid,vout,amount,height,memo" << std::endl;
  for (auto utxo : utxos) {
    value << utxo.get_txid() << "," << utxo.get_vout() << ","
          << utxo.get_amount() << "," << utxo.get_height() << ","
          << quoted(utxo.get_memo()) << std::endl;
  }
  return storage_->WriteFile(file_path, value.str());
}

Transaction NunchukImpl::CreateTransaction(
    const std::string& wallet_id, const std::map<std::string, Amount>& outputs,
    const std::string& memo, const std::vector<UnspentOutput>& inputs,
    Amount fee_rate, bool subtract_fee_from_amount,
    const std::string& replace_txid, bool anti_fee_sniping,
    bool use_script_path, const SigningPath& signing_path) {
  Amount origin_fee{0};
  if (!replace_txid.empty()) {
    auto origin_tx = storage_->GetTransaction(chain_, wallet_id, replace_txid);
    if (origin_tx.get_status() != TransactionStatus::PENDING_CONFIRMATION) {
      throw NunchukException(NunchukException::INVALID_RBF,
                             "Origin tx is not pending confirmation!");
    }
    if (fee_rate <= origin_tx.get_fee_rate()) {
      throw NunchukException(
          NunchukException::INVALID_FEE_RATE,
          strprintf("Invalid new fee rate wallet_id = '%s' tx_id = '%s'",
                    wallet_id, replace_txid));
    }
    bool include_origin_input = false;
    for (auto&& input : origin_tx.get_inputs()) {
      if (std::find_if(inputs.begin(), inputs.end(),
                       [&](const UnspentOutput& utxo) {
                         return utxo.get_txid() == input.txid &&
                                utxo.get_vout() == input.vout;
                       }) != inputs.end()) {
        include_origin_input = true;
        break;
      }
    }
    if (!include_origin_input) {
      throw NunchukException(NunchukException::INVALID_RBF,
                             "New transaction does not include any input of "
                             "the original transaction!");
    }
    origin_fee = origin_tx.get_fee();
  }

  Amount fee = 0;
  int vsize = 0;
  int change_pos = -1;
  if (fee_rate <= 0) fee_rate = EstimateFee();
  auto psbt = CreatePsbt(wallet_id, outputs, inputs, fee_rate,
                         subtract_fee_from_amount, true, fee, vsize, change_pos,
                         anti_fee_sniping, use_script_path, signing_path);
  if (!replace_txid.empty() &&
      fee <= origin_fee + (synchronizer_->RelayFee() * vsize / 1000)) {
    throw NunchukException(
        NunchukException::INSUFFICIENT_FEE,
        strprintf("New fee (%d sat) must be higher than old fee (%d sat) plus "
                  "relay fee. Please increase the fee rate.",
                  fee, origin_fee));
  }
  auto rs = storage_->CreatePsbt(chain_, wallet_id, psbt, fee, memo, change_pos,
                                 outputs, fee_rate, subtract_fee_from_amount,
                                 replace_txid);
  rs.set_vsize(vsize);
  storage_listener_();
  if (group_wallet_enable_ && group_service_.HasWallet(wallet_id)) {
    group_service_.UpdateTransaction(wallet_id, rs.get_txid(), psbt);
  }
  return rs;
}

bool NunchukImpl::ExportTransaction(const std::string& wallet_id,
                                    const std::string& tx_id,
                                    const std::string& file_path) {
  auto [value, is_hex_tx] = storage_->GetPsbtOrRawTx(chain_, wallet_id, tx_id);
  if (value.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  return storage_->WriteFile(file_path, value);
}

Transaction NunchukImpl::ImportPsbt(const std::string& wallet_id,
                                    const std::string& base64_psbt,
                                    bool throw_if_unchanged,
                                    bool send_group_event) {
  constexpr auto is_hex_tx = [](const std::string& str) {
    return boost::starts_with(str, "01000000") ||
           boost::starts_with(str, "02000000");
  };

  constexpr auto is_hex_psbt_tx = [](const std::string& str) {
    return boost::starts_with(str, "70736274");
  };

  std::string psbt = boost::trim_copy(base64_psbt);
  if (is_hex_tx(psbt)) {
    auto tx = ImportRawTransaction(wallet_id, psbt);
    if (group_wallet_enable_ && group_service_.HasWallet(wallet_id) &&
        send_group_event) {
      group_service_.UpdateTransaction(wallet_id, tx.get_txid(), psbt);
    }
    return tx;
  }

  if (is_hex_psbt_tx(psbt)) {
    psbt = EncodeBase64(ParseHex(psbt));
  }

  std::string tx_id = GetTxIdFromPsbt(psbt);
  try {
    auto tx = storage_->GetTransaction(chain_, wallet_id, tx_id);
    if (tx.get_status() != TransactionStatus::PENDING_SIGNATURES) return tx;
    std::string existed_psbt = tx.get_psbt();
    std::string combined_psbt =
        CoreUtils::getInstance().CombinePsbt({psbt, existed_psbt});
    if (throw_if_unchanged &&
        (existed_psbt == psbt || existed_psbt == combined_psbt)) {
      throw NunchukException(
          NunchukException::INVALID_PSBT,
          "The imported file does not contain any new signature.");
    }
    storage_->UpdatePsbt(chain_, wallet_id, combined_psbt);
    storage_listener_();
    if (group_wallet_enable_ && group_service_.HasWallet(wallet_id) &&
        send_group_event) {
      group_service_.UpdateTransaction(wallet_id, tx_id, combined_psbt);
    }
    return GetTransaction(wallet_id, tx_id);
  } catch (StorageException& se) {
    if (se.code() != StorageException::TX_NOT_FOUND) throw;
    auto rs = storage_->CreatePsbt(chain_, wallet_id, psbt);
    storage_listener_();
    if (group_wallet_enable_ && group_service_.HasWallet(wallet_id) &&
        send_group_event) {
      group_service_.UpdateTransaction(wallet_id, tx_id, psbt);
    }
    return rs;
  }
}

Transaction NunchukImpl::ImportTransaction(const std::string& wallet_id,
                                           const std::string& file_path) {
  std::string psbt = boost::trim_copy(storage_->LoadFile(file_path));
  if (boost::starts_with(psbt, "psbt")) {
    psbt = EncodeBase64(MakeUCharSpan(psbt));
  }
  return ImportPsbt(wallet_id, psbt);
}

void NunchukImpl::SetPreferScriptPath(const Wallet& wallet,
                                      const std::string& tx_id, bool value) {
  storage_->GetLocalDb(chain_).SetPreferScriptPath(tx_id, value);
}

bool NunchukImpl::IsPreferScriptPath(const Wallet& wallet,
                                     const std::string& tx_id) {
  return storage_->GetLocalDb(chain_).IsPreferScriptPath(tx_id);
}

Transaction NunchukImpl::SignTransaction(const std::string& wallet_id,
                                         const std::string& tx_id,
                                         const Device& device) {
  std::string psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  DLOG_F(INFO, "NunchukImpl::SignTransaction(), psbt='%s'", psbt.c_str());
  auto mastersigner_id = device.get_master_fingerprint();
  std::string signed_psbt;
  auto mastersigner = GetMasterSigner(mastersigner_id);
  auto wallet = GetWallet(wallet_id);

  switch (mastersigner.get_type()) {
    case SignerType::FOREIGN_SOFTWARE:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          strprintf(
              "Can not sign with foreign software "
              "signer wallet_id = '%s' tx_id = '%s' mastersigner_id = '%s'",
              wallet_id, tx_id, mastersigner_id));
    case SignerType::SOFTWARE: {
      auto software_signer =
          storage_->GetSoftwareSigner(chain_, mastersigner_id);
      if (wallet.get_address_type() == AddressType::TAPROOT ||
          wallet.get_wallet_type() == WalletType::MINISCRIPT) {
        signed_psbt = software_signer.SignTaprootTx(
            storage_->GetLocalDb(chain_), psbt, wallet,
            storage_->GetCurrentAddressIndex(chain_, wallet_id, false),
            storage_->GetCurrentAddressIndex(chain_, wallet_id, true));
      } else {
        signed_psbt = software_signer.SignTx(psbt);
      }
      storage_->ClearSignerPassphrase(chain_, mastersigner_id);
      break;
    }
    case SignerType::HARDWARE:
      signed_psbt = hwi_.SignTx(wallet, device, psbt);
      break;
    case SignerType::COLDCARD_NFC:
      signed_psbt = hwi_.SignTx(wallet, device, psbt);
      break;
    case SignerType::NFC:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          strprintf("Transaction must be sign with NFC "
                    "wallet_id = '%s' tx_id = '%s' mastersigner_id = '%s'",
                    wallet_id, tx_id, mastersigner_id));
    case SignerType::UNKNOWN:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Can not sign with unknown key type"
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::AIRGAP:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Transaction must be sign with Airgap "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::SERVER:
    case SignerType::PLATFORM:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Can not sign with server key "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::PORTAL_NFC:
    case SignerType::SATOCHIP_NFC:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          strprintf("Transaction must be sign with NFC "
                    "wallet_id = '%s' tx_id = '%s' mastersigner_id = '%s'",
                    wallet_id, tx_id, mastersigner_id));
  }

  DLOG_F(INFO, "NunchukImpl::SignTransaction(), signed_psbt='%s'",
         signed_psbt.c_str());
  return ImportPsbt(wallet_id, signed_psbt);
}

Transaction NunchukImpl::SignTransaction(const Wallet& wallet,
                                         const Transaction& tx,
                                         const Device& device) {
  std::string psbt = tx.get_psbt();
  if (psbt.empty()) {
    throw NunchukException(NunchukException::INVALID_PSBT, "Invalid psbt");
  }
  DLOG_F(INFO, "NunchukImpl::SignTransaction(), psbt='%s'", psbt.c_str());
  auto mastersigner_id = device.get_master_fingerprint();
  std::string signed_psbt;
  auto mastersigner = GetMasterSigner(mastersigner_id);
  switch (mastersigner.get_type()) {
    case SignerType::SOFTWARE: {
      auto software_signer =
          storage_->GetSoftwareSigner(chain_, mastersigner_id);
      if (wallet.get_address_type() == AddressType::TAPROOT ||
          wallet.get_wallet_type() == WalletType::MINISCRIPT) {
        signed_psbt = software_signer.SignTaprootTx(
            storage_->GetLocalDb(chain_), psbt, wallet,
            storage_->GetCurrentAddressIndex(chain_, wallet.get_id(), false),
            storage_->GetCurrentAddressIndex(chain_, wallet.get_id(), true));
      } else {
        signed_psbt = software_signer.SignTx(psbt);
      }
      storage_->ClearSignerPassphrase(chain_, mastersigner_id);
      break;
    }
    case SignerType::HARDWARE:
      signed_psbt = hwi_.SignTx(wallet, device, psbt);
      break;
    case SignerType::COLDCARD_NFC:
      signed_psbt = hwi_.SignTx(wallet, device, psbt);
      break;
    case SignerType::FOREIGN_SOFTWARE:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Can not sign with foreign software "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::NFC:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Transaction must be sign with NFC "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::UNKNOWN:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Can not sign with unknown key type"
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::AIRGAP:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Transaction must be sign with Airgap "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::SERVER:
    case SignerType::PLATFORM:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Can not sign with server key "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
    case SignerType::PORTAL_NFC:
    case SignerType::SATOCHIP_NFC:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             strprintf("Transaction must be sign with NFC "
                                       "mastersigner_id = '%s'",
                                       mastersigner_id));
  }

  DLOG_F(INFO, "NunchukImpl::SignTransaction(), signed_psbt='%s'",
         signed_psbt.c_str());
  Transaction signed_tx = tx;
  signed_tx.set_psbt(signed_psbt);
  if (group_wallet_enable_ && group_service_.HasWallet(wallet.get_id())) {
    group_service_.UpdateTransaction(wallet.get_id(), signed_tx.get_txid(),
                                     signed_psbt);
  }
  return signed_tx;
}

std::string NunchukImpl::SignMessage(const SingleSigner& signer,
                                     const std::string& message) {
  switch (signer.get_type()) {
    case SignerType::SOFTWARE: {
      auto ss =
          storage_->GetSoftwareSigner(chain_, signer.get_master_signer_id());
      return ss.SignMessage(message, signer.get_derivation_path());
    }
    case SignerType::UNKNOWN:
    case SignerType::AIRGAP:
    case SignerType::COLDCARD_NFC:
    case SignerType::HARDWARE: {
      auto path = signer.get_derivation_path();
      const auto& tags = signer.get_tags();
      if (std::find(tags.begin(), tags.end(), SignerTag::TREZOR) != tags.end()) {
        // Workaround: Trezor requires a child path for message signing.
        path = Utils::TrezorGetSignMessagePath(signer);
      }
      Device device{signer.get_master_fingerprint()};
      return hwi_.SignMessage(device, message, path);
    }
    case SignerType::FOREIGN_SOFTWARE:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          "Recover this software key on this device before signing a message.");
    case SignerType::NFC:
    case SignerType::PORTAL_NFC:
    case SignerType::SATOCHIP_NFC:
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             "Please use NFC to sign a message with this key.");
    case SignerType::SERVER:
    case SignerType::PLATFORM:
      break;
  }
  throw NunchukException(
      NunchukException::INVALID_SIGNER_TYPE,
      "Message signing is not supported for this key.");
}

std::string NunchukImpl::GetSignerAddress(const SingleSigner& signer,
                                          AddressType address_type) {
  if (signer.get_public_key().empty()) {
    std::string descriptor = GetDescriptor(signer, address_type);
    return CoreUtils::getInstance().DeriveAddress(descriptor);
  } else {
    if (address_type == AddressType::LEGACY) {
      CPubKey pubkey(ParseHex(signer.get_public_key()));
      return EncodeDestination(PKHash(pubkey.GetID()));
    }
  }
  throw NunchukException(NunchukException::INVALID_ADDRESS_TYPE,
                         "Invalid address type");
}

Transaction NunchukImpl::BroadcastTransaction(const std::string& wallet_id,
                                              const std::string& tx_id) {
  std::string raw_tx = GetRawTransaction(wallet_id, tx_id);
  std::string reject_msg{};

  auto wallet = GetWallet(wallet_id);
  if (wallet.get_wallet_type() == WalletType::LIQUID) {
    if (!wally::WallySigner::IsTxSigned(raw_tx)) {
      throw NunchukException(NunchukException::INVALID_PARAMETER,
                             "Transaction is not signed");
    }
    try {
      liquid_synchronizer_->BroadcastLiquidTransaction(raw_tx);
      storage_->UpdateTransaction(chain_, wallet_id, raw_tx, 0, 0);
      liquid_synchronizer_->NotifyBalancesUpdate(chain_, wallet_id);
    } catch (NunchukException& ne) {
      if (ne.code() != NunchukException::NETWORK_REJECTED) throw;
      storage_->UpdateTransaction(chain_, wallet_id, raw_tx, -2, std::time(0),
                                  ne.what());
    }
    return GetTransaction(wallet_id, tx_id);
  }

  auto tx = DecodeRawTransaction(raw_tx);
  std::string new_txid = tx.GetHash().GetHex();

  if (GetTransactionWeight(CTransaction(tx)) > MAX_STANDARD_TX_WEIGHT) {
    reject_msg = "Tx-size";
  } else {
    try {
      synchronizer_->Broadcast(raw_tx);
      if (group_wallet_enable_ && group_service_.HasWallet(wallet_id)) {
        group_service_.DeleteTransaction(wallet_id, tx_id);
      }
    } catch (NunchukException& ne) {
      if (ne.code() != NunchukException::NETWORK_REJECTED) throw;
      reject_msg = ne.what();
      if (to_lower_copy(reject_msg).find("non-final") != std::string::npos) {
        throw NunchukException(
            NunchukException::NETWORK_REJECTED,
            "Network rejected. Please wait for ~6-11 more blocks before "
            "retrying. The network's median time must pass the timelock for "
            "the transaction to be valid.");
      }
    }
  }
  return UpdateTransaction(wallet_id, tx_id, new_txid, raw_tx, reject_msg);
}

std::string NunchukImpl::BroadcastRawTransaction(const std::string& txhex,
                                                 bool liquid) {
  if (liquid) {
    SyncForLiquid(true)->BroadcastLiquidTransaction(txhex);
    return wally::WallyUtils::GetTxid(txhex);
  }
  synchronizer_->Broadcast(txhex);
  return DecodeRawTransaction(txhex).GetHash().GetHex();
}

Transaction NunchukImpl::UpdateTransaction(const std::string& wallet_id,
                                           const std::string& tx_id,
                                           const std::string& new_txid,
                                           const std::string& raw_tx,
                                           const std::string& reject_msg) {
  if (tx_id.empty() || storage_->GetPsbt(chain_, wallet_id, tx_id).empty()) {
    storage_->InsertTransaction(chain_, wallet_id, raw_tx, 0, 0);
  } else if (!new_txid.empty() && tx_id != new_txid) {
    // finalizepsbt will change the txid for legacy and nested-segwit
    // transactions. We need to update our PSBT record in the DB
    storage_->UpdatePsbtTxId(chain_, wallet_id, tx_id, new_txid);
  }
  if (reject_msg.empty()) {
    storage_->UpdateTransaction(chain_, wallet_id, raw_tx, 0, 0);
  } else {
    time_t t = std::time(0);
    storage_->UpdateTransaction(chain_, wallet_id, raw_tx, -2, t, reject_msg);
  }
  return GetTransaction(wallet_id, new_txid);
}

Transaction NunchukImpl::GetTransaction(const std::string& wallet_id,
                                        const std::string& tx_id) {
  return storage_->GetTransaction(chain_, wallet_id, tx_id);
}

std::string NunchukImpl::GetRawTransaction(const std::string& wallet_id,
                                           const std::string& tx_id) {
  auto [tx_value, is_hex_tx] =
      storage_->GetPsbtOrRawTx(chain_, wallet_id, tx_id);
  if (tx_value.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  return is_hex_tx ? std::move(tx_value)
                   : CoreUtils::getInstance().FinalizePsbt(tx_value);
}

bool NunchukImpl::DeleteTransaction(const std::string& wallet_id,
                                    const std::string& tx_id,
                                    bool send_group_event) {
  auto rs = storage_->DeleteTransaction(chain_, wallet_id, tx_id);
  storage_listener_();
  if (group_wallet_enable_ && group_service_.HasWallet(wallet_id) &&
      send_group_event) {
    group_service_.UpdateTransaction(wallet_id, tx_id, {});
  }
  return rs;
}

AppSettings NunchukImpl::GetAppSettings() { return app_settings_; }

AppSettings NunchukImpl::UpdateAppSettings(const AppSettings& settings) {
  app_settings_ = settings;
  chain_ = app_settings_.get_chain();
  hwi_.SetPath(app_settings_.get_hwi_path());
  hwi_.SetChain(chain_);
  hwi_tapsigner_->SetChain(NunchukChain2TapsignerChain(chain_));
  CoreUtils::getInstance().SetChain(chain_);
  if (synchronizer_->NeedRecreate(settings)) {
    std::fill(estimate_fee_cached_time_,
              estimate_fee_cached_time_ + ESTIMATE_FEE_CACHE_SIZE, 0);
    std::fill(estimate_fee_cached_value_,
              estimate_fee_cached_value_ + ESTIMATE_FEE_CACHE_SIZE, 0);
    synchronizer_ = MakeSynchronizer(app_settings_, account_);
    synchronizer_->Run();
  }
  if (liquid_synchronizer_ && liquid_synchronizer_->NeedRecreate(settings)) {
    liquid_synchronizer_ = MakeLiquidSynchronizer(app_settings_, account_);
    liquid_synchronizer_->Run();
  }
  return settings;
}

Transaction NunchukImpl::DraftTransaction(
    const std::string& wallet_id, const std::map<std::string, Amount>& outputs,
    const std::vector<UnspentOutput>& inputs, Amount fee_rate,
    bool subtract_fee_from_amount, const std::string& replace_txid,
    bool use_script_path, const SigningPath& signing_path) {
  std::map<std::string, Amount> m_outputs(outputs);
  Amount origin_fee{0};
  if (!replace_txid.empty()) {
    auto origin_tx = storage_->GetTransaction(chain_, wallet_id, replace_txid);
    if (origin_tx.get_status() != TransactionStatus::PENDING_CONFIRMATION) {
      throw NunchukException(NunchukException::INVALID_RBF,
                             "Origin tx is not pending confirmation!");
    }
    if (fee_rate <= origin_tx.get_fee_rate()) {
      throw NunchukException(
          NunchukException::INVALID_FEE_RATE,
          strprintf("Invalid new fee rate wallet_id = '%s' tx_id = '%s'",
                    wallet_id, replace_txid));
    }
    bool include_origin_input = false;
    for (auto&& input : origin_tx.get_inputs()) {
      if (std::find_if(inputs.begin(), inputs.end(),
                       [&](const UnspentOutput& utxo) {
                         return utxo.get_txid() == input.txid &&
                                utxo.get_vout() == input.vout;
                       }) != inputs.end()) {
        include_origin_input = true;
        break;
      }
    }
    if (!include_origin_input) {
      throw NunchukException(NunchukException::INVALID_RBF,
                             "The new transaction must include at least one "
                             "input from the original transaction.");
    }

    if (m_outputs.empty()) {
      const auto& origin_outputs = origin_tx.get_outputs();
      const bool has_user_amount =
          std::any_of(origin_outputs.begin(), origin_outputs.end(),
                      [](const TxOutput& o) { return o.userAmount != 0; });
      if (!has_user_amount) {
        subtract_fee_from_amount = false;
        for (const auto& output : origin_outputs) {
          if (output.isChange) continue;
          m_outputs[output.address] = output.amount;
        }
      } else {
        for (const auto& output : origin_outputs) {
          if (output.userAmount != 0) {
            m_outputs[output.address] = output.userAmount;
          }
        }
      }
    }
    origin_fee = origin_tx.get_fee();
  }

  Amount fee = 0;
  int vsize = 0;
  int change_pos = -1;
  if (fee_rate <= 0) fee_rate = EstimateFee();
  auto psbt = CreatePsbt(wallet_id, m_outputs, inputs, fee_rate,
                         subtract_fee_from_amount, false, fee, vsize,
                         change_pos, false, use_script_path, signing_path);
  if (!replace_txid.empty() &&
      fee <= origin_fee + (synchronizer_->RelayFee() * vsize / 1000)) {
    throw NunchukException(
        NunchukException::INSUFFICIENT_FEE,
        strprintf("New fee (%d sat) must be higher than old fee (%d sat) plus "
                  "relay fee. Please increase the fee rate.",
                  fee, origin_fee));
  }

  Wallet wallet = GetWallet(wallet_id);
  auto tx =
      GetTransactionFromPartiallySignedTransaction(DecodePsbt(psbt), wallet);

  if (change_pos >= 0 &&
      static_cast<size_t>(change_pos) < tx.mutable_outputs().size()) {
    tx.mutable_outputs()[change_pos].isChange = true;
  }

  Amount sub_amount{0};
  for (const auto& out : tx.get_outputs()) {
    if (out.isChange) continue;
    sub_amount += out.amount;
  }
  for (auto& out : tx.mutable_outputs()) {
    auto it = m_outputs.find(out.address);
    if (it == m_outputs.end()) {
      const auto dest = DecodeDestination(out.address);
      it = std::find_if(m_outputs.begin(), m_outputs.end(),
                        [&](const auto& entry) {
                          return DecodeDestination(entry.first) == dest;
                        });
    }
    if (it != m_outputs.end()) out.userAmount = it->second;
  }

  tx.set_m(wallet.get_m());
  tx.set_fee(fee);
  tx.set_receive(false);
  tx.set_sub_amount(sub_amount);
  tx.set_fee_rate(fee_rate);
  tx.set_subtract_fee_from_amount(subtract_fee_from_amount);
  tx.set_vsize(vsize);
  tx.set_psbt(psbt);
  return tx;
}

std::vector<std::pair<SigningPath, Amount>>
NunchukImpl::EstimateFeeForSigningPaths(
    const std::string& wallet_id, const std::map<std::string, Amount>& outputs,
    const std::vector<UnspentOutput>& inputs, Amount fee_rate,
    bool subtract_fee_from_amount, const std::string& replace_txid) {
  auto wallet = GetWallet(wallet_id);
  if (wallet.get_wallet_type() != WalletType::MINISCRIPT) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Wallet is not a miniscript wallet!");
  }
  auto paths = Utils::GetAllSigningPaths(wallet.get_miniscript());
  std::vector<std::pair<SigningPath, Amount>> rs;
  for (auto&& path : paths) {
    auto tx =
        DraftTransaction(wallet_id, outputs, inputs, fee_rate,
                         subtract_fee_from_amount, replace_txid, true, path);
    rs.push_back({path, tx.get_fee()});
  }
  return rs;
}

std::pair<int64_t, Timelock::Based> NunchukImpl::GetTimelockedUntil(
    const std::string& wallet_id, const std::string& tx_id) {
  auto tx = storage_->GetTransaction(chain_, wallet_id, tx_id);
  if (tx.get_status() == TransactionStatus::CONFIRMED) {
    return {0, Timelock::Based::NONE};
  }
  Timelock timelock = Timelock::FromK(true, tx.get_lock_time());
  int64_t max_value = timelock.value();
  Timelock::Based based = timelock.based();
  uint32_t sequence = tx.get_inputs()[0].nSequence;
  if (sequence != 0 && sequence == Timelock::FromK(false, sequence).k()) {
    auto utxos = GetCoinsFromTxInputs(wallet_id, tx.get_inputs());
    based = utxos[0].get_lock_based();
    if (based != Timelock::Based::NONE) {
      int64_t lock_value = Timelock::FromK(false, sequence).value();
      bool is_height_lock = based == Timelock::Based::HEIGHT_LOCK;
      for (auto&& utxo : utxos) {
        // UNDETERMINED_TIMELOCK_VALUE is used for unconfirmed utxo
        if (utxo.get_height() <= 0) {
          return {UNDETERMINED_TIMELOCK_VALUE, based};
        }
        auto value = is_height_lock ? utxo.get_height() : utxo.get_blocktime();
        max_value = std::max(max_value, lock_value + value);
      }
    }
  }
  return {max_value, based};
}

Transaction NunchukImpl::ReplaceTransaction(const std::string& wallet_id,
                                            const std::string& tx_id,
                                            Amount new_fee_rate,
                                            bool anti_fee_sniping,
                                            bool use_script_path,
                                            const SigningPath& signing_path) {
  auto tx = storage_->GetTransaction(chain_, wallet_id, tx_id);
  if (new_fee_rate < tx.get_fee_rate()) {
    throw NunchukException(
        NunchukException::INVALID_FEE_RATE,
        strprintf("Invalid new fee rate wallet_id = '%s' tx_id = '%s'",
                  wallet_id, tx_id));
  }

  std::map<std::string, Amount> outputs;
  const auto& tx_outputs = tx.get_outputs();
  const bool has_user_amount =
      std::any_of(tx_outputs.begin(), tx_outputs.end(),
                  [](const TxOutput& o) { return o.userAmount != 0; });
  if (!has_user_amount) {
    tx.set_subtract_fee_from_amount(false);
    for (const auto& output : tx_outputs) {
      if (output.isChange) continue;
      outputs[output.address] = output.amount;
    }
  } else {
    for (const auto& output : tx_outputs) {
      if (output.userAmount != 0) outputs[output.address] = output.userAmount;
    }
  }
  auto inputs = GetUnspentOutputsFromTxInputs(wallet_id, tx.get_inputs());

  Amount fee = 0;
  int vsize = 0;
  int change_pos = -1;
  auto psbt =
      CreatePsbt(wallet_id, outputs, inputs, new_fee_rate,
                 tx.subtract_fee_from_amount(), true, fee, vsize, change_pos,
                 anti_fee_sniping, use_script_path, signing_path);
  auto rs = storage_->CreatePsbt(chain_, wallet_id, psbt, fee, tx.get_memo(),
                                 change_pos, outputs, new_fee_rate,
                                 tx.subtract_fee_from_amount(), tx.get_txid());
  rs.set_vsize(vsize);
  storage_listener_();
  return rs;
}

bool NunchukImpl::ReplaceTransactionId(const std::string& wallet_id,
                                       const std::string& txid,
                                       const std::string& replace_txid) {
  return storage_->ReplaceTxId(chain_, wallet_id, txid, replace_txid);
}

bool NunchukImpl::UpdateTransactionMemo(const std::string& wallet_id,
                                        const std::string& tx_id,
                                        const std::string& new_memo) {
  return storage_->UpdateTransactionMemo(chain_, wallet_id, tx_id, new_memo);
}

bool NunchukImpl::UpdateTransactionSchedule(const std::string& wallet_id,
                                            const std::string& tx_id,
                                            time_t ts) {
  return storage_->UpdateTransactionSchedule(chain_, wallet_id, tx_id, ts);
}

void NunchukImpl::CacheMasterSignerXPub(const std::string& mastersigner_id,
                                        std::function<bool(int)> progress) {
  auto mastersigner = GetMasterSigner(mastersigner_id);
  switch (mastersigner.get_type()) {
    case SignerType::FOREIGN_SOFTWARE:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          strprintf("Can not cache xpub with foreign software "
                    "signer mastersigner_id = '%s'",
                    mastersigner_id));
    case SignerType::SOFTWARE: {
      auto software_signer =
          storage_->GetSoftwareSigner(chain_, mastersigner_id);
      storage_->CacheMasterSignerXPub(
          chain_, mastersigner_id,
          [&](const std::string& path) {
            return software_signer.GetXpubAtPath(path);
          },
          progress, false);
      storage_listener_();
      break;
    }
    case SignerType::HARDWARE: {
      Device device{mastersigner_id};
      storage_->CacheMasterSignerXPub(
          chain_, mastersigner_id,
          [&](const std::string& path) {
            return hwi_.GetXpubAtPath(device, path);
          },
          progress, false);
      storage_listener_();
      break;
    }
    case SignerType::NFC:
    case SignerType::AIRGAP:
    case SignerType::COLDCARD_NFC:
    case SignerType::PORTAL_NFC:
    case SignerType::SATOCHIP_NFC:
    case SignerType::UNKNOWN:
    case SignerType::SERVER:
    case SignerType::PLATFORM:
      throw NunchukException(
          NunchukException::INVALID_SIGNER_TYPE,
          strprintf("Can not cache xpub for this signer mastersigner_id = '%s'",
                    mastersigner_id));
  }
}

bool NunchukImpl::ExportHealthCheckMessage(const std::string& message,
                                           const std::string& file_path) {
  return storage_->WriteFile(file_path, message);
}

std::string NunchukImpl::ImportHealthCheckSignature(
    const std::string& file_path) {
  return boost::trim_copy(storage_->LoadFile(file_path));
}

Amount NunchukImpl::EstimateFee(int conf_target, bool use_mempool) {
  auto current_time = std::time(0);
  int cached_index = -1;
  if (use_mempool && chain_ == Chain::MAIN) {
    if (conf_target <= CONF_TARGET_PRIORITY)
      cached_index = 3;
    else if (conf_target <= CONF_TARGET_STANDARD)
      cached_index = 4;
    else
      cached_index = 5;
  } else {
    if (conf_target == CONF_TARGET_PRIORITY)
      cached_index = 0;
    else if (conf_target == CONF_TARGET_STANDARD)
      cached_index = 1;
    else if (conf_target == CONF_TARGET_ECONOMICAL)
      cached_index = 2;
  }
  if (cached_index >= 0 && cached_index < ESTIMATE_FEE_CACHE_SIZE &&
      current_time - estimate_fee_cached_time_[cached_index] <= CACHE_SECOND) {
    return estimate_fee_cached_value_[cached_index];
  } else if (use_mempool && chain_ == Chain::MAIN) {
    httplib::Client cli("https://api.nunchuk.io");
    auto res = cli.Get("/v1.1/fees/recommended");
    if (res) {
      json recommended = json::parse(res->body);
      estimate_fee_cached_time_[3] = current_time;
      estimate_fee_cached_time_[4] = current_time;
      estimate_fee_cached_time_[5] = current_time;
      estimate_fee_cached_value_[3] = recommended["fastestFee"];
      estimate_fee_cached_value_[4] = recommended["hourFee"];
      estimate_fee_cached_value_[5] = recommended["minimumFee"];
      return estimate_fee_cached_value_[cached_index];
    }
  }
  Amount rs = synchronizer_->EstimateFee(conf_target);
  if (cached_index >= 0) {
    estimate_fee_cached_value_[cached_index] = rs;
    estimate_fee_cached_time_[cached_index] = current_time;
  }
  return rs;
}

int NunchukImpl::GetChainTip(bool liquid) {
  return SyncForLiquid(liquid)->GetChainTip();
}

time_t NunchukImpl::GetMedianTimePast(bool liquid) {
  return SyncForLiquid(liquid)->GetMedianTimePast();
}

Amount NunchukImpl::GetTotalAmount(const std::string& wallet_id,
                                   const std::vector<TxInput>& inputs) {
  Amount total = 0;
  for (auto&& input : inputs) {
    auto tx = GetTransaction(wallet_id, input.txid);
    const auto& outputs = tx.get_outputs();
    if (static_cast<size_t>(input.vout) >= outputs.size()) {
      throw NunchukException(
          NunchukException::INVALID_PSBT,
          "PSBT input does not refer to an existing output");
    }
    total += outputs[input.vout].amount;
  }
  return total;
}

std::string NunchukImpl::GetSelectedWallet() {
  return storage_->GetSelectedWallet(chain_);
}

bool NunchukImpl::SetSelectedWallet(const std::string& wallet_id) {
  storage_->SetSelectedWallet(chain_, wallet_id);
  auto wallet = GetWallet(wallet_id);
  wallet.set_last_used(std::time(nullptr));
  return storage_->UpdateWallet(chain_, wallet);
}

void NunchukImpl::DisplayAddressOnDevice(
    const std::string& wallet_id, const std::string& address,
    const std::string& device_fingerprint) {
  Wallet wallet = GetWallet(wallet_id);
  auto devices = GetDevices();
  std::string desc;
  int idx = -1;
  bool internal = false;
  if (!wallet.is_escrow()) {
    auto address_index = storage_->GetAddressIndex(chain_, wallet_id, address);
    idx = address_index.first;
    internal = address_index.second;
  }
  for (auto&& device : devices) {
    if (!device_fingerprint.empty() &&
        device_fingerprint != device.get_master_fingerprint()) {
      continue;
    }
    for (auto&& signer : wallet.get_signers()) {
      if (signer.get_master_fingerprint() == device.get_master_fingerprint()) {
        if (device.get_type() == "bitbox02") {
          desc = wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);
        } else if (device.get_type() == "ledger" ||
                   device.get_type() == "jade") {
          desc = wallet.get_descriptor(DescriptorPath::EXTERNAL_XPUB, idx);
        } else {
          desc = wallet.get_descriptor(DescriptorPath::EXTERNAL_PUBKEY, idx);
        }
        hwi_.DisplayAddress(wallet, device, desc, idx, internal);
      }
    }
  }
}

SingleSigner NunchukImpl::CreateCoboSigner(const std::string& name,
                                           const std::string& json_info) {
  json info = json::parse(json_info);
  std::string xfp, xpub, path;
  if (info["xfp"] == nullptr) {
    xfp = info["MasterFingerprint"];
    xpub = info["ExtPubKey"];
    path = "m/" + info["AccountKeyPath"].get<std::string>();
  } else {
    xfp = info["xfp"];
    xpub = info["xpub"];
    path = info["path"];
  }
  return CreateSigner(name, xpub, {}, path, xfp);
}

std::vector<std::string> NunchukImpl::ExportCoboWallet(
    const std::string& wallet_id) {
  auto content = storage_->GetMultisigConfig(chain_, wallet_id);
  std::vector<uint8_t> data(content.begin(), content.end());
  return nunchuk::bcr::EncodeUniformResource(data);
}

std::vector<std::string> NunchukImpl::ExportCoboTransaction(
    const std::string& wallet_id, const std::string& tx_id) {
  std::string base64_psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (base64_psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  auto psbt = DecodeBase64(base64_psbt.c_str());
  if (!psbt) {
    throw NunchukException(
        NunchukException::INVALID_PSBT,
        strprintf("Invalid base64 wallet_id = '%s' tx_id = '%s'", wallet_id,
                  tx_id));
  }
  return nunchuk::bcr::EncodeUniformResource(*psbt);
}

Transaction NunchukImpl::ImportCoboTransaction(
    const std::string& wallet_id, const std::vector<std::string>& qr_data) {
  auto psbt = nunchuk::bcr::DecodeUniformResource(qr_data);
  return ImportPsbt(wallet_id, EncodeBase64(MakeUCharSpan(psbt)));
}

Wallet NunchukImpl::ImportCoboWallet(const std::vector<std::string>& qr_data,
                                     const std::string& description) {
  auto config = nunchuk::bcr::DecodeUniformResource(qr_data);
  std::string config_str(config.begin(), config.end());
  return ImportWalletFromConfig(config_str, description);
}

SingleSigner NunchukImpl::ParseKeystoneSigner(const std::string& qr_data) {
  auto decoded = ur::URDecoder::decode(qr_data);
  if (decoded.type() != "crypto-account") {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }
  auto i = decoded.cbor().begin();
  auto end = decoded.cbor().end();
  CryptoAccount account{};
  decodeCryptoAccount(i, end, account);
  if (account.outputDescriptors.empty()) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }
  CryptoHDKey key = account.outputDescriptors[0];

  auto signer = SingleSigner("Keystone", key.get_xpub(), {}, key.get_path(),
                             {0, 1}, account.get_master_fingerprint(), 0);
  signer.set_type(SignerType::AIRGAP);
  return signer;
}

std::vector<std::string> NunchukImpl::ExportKeystoneWallet(
    const std::string& wallet_id, int fragment_len) {
  return Utils::ExportKeystoneWallet(GetWallet(wallet_id), fragment_len);
}

std::vector<std::string> NunchukImpl::ExportKeystoneTransaction(
    const std::string& wallet_id, const std::string& tx_id, int fragment_len) {
  std::string base64_psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (base64_psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  return Utils::ExportKeystoneTransaction(base64_psbt, fragment_len);
}

Transaction NunchukImpl::ImportKeystoneTransaction(
    const std::string& wallet_id, const std::vector<std::string>& qr_data) {
  auto base64_psbt = Utils::ParseKeystoneTransaction(qr_data);
  return ImportPsbt(wallet_id, base64_psbt);
}

Wallet NunchukImpl::ImportKeystoneWallet(
    const std::vector<std::string>& qr_data, const std::string& description) {
  auto wallet = Utils::ParseKeystoneWallet(chain_, qr_data);
  wallet.set_description(description);
  wallet.set_create_date(std::time(0));
  return CreateWallet(wallet, true);
}

std::vector<SingleSigner> NunchukImpl::ParsePassportSigners(
    const std::vector<std::string>& qr_data) {
  return Utils::ParsePassportSigners(chain_, qr_data);
}

std::vector<std::string> NunchukImpl::ExportPassportWallet(
    const std::string& wallet_id, int fragment_len) {
  auto content = storage_->GetMultisigConfig(chain_, wallet_id);
  std::vector<uint8_t> data(content.begin(), content.end());
  ur::ByteVector cbor;
  encodeBytes(cbor, data);
  auto encoder = ur::UREncoder(ur::UR("bytes", cbor), fragment_len);
  std::vector<std::string> parts;
  do {
    parts.push_back(to_upper_copy(encoder.next_part()));
  } while (encoder.seq_num() <= 2 * encoder.seq_len());
  return parts;
}

std::vector<std::string> NunchukImpl::ExportPassportTransaction(
    const std::string& wallet_id, const std::string& tx_id, int fragment_len) {
  std::string base64_psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (base64_psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  return Utils::ExportPassportTransaction(base64_psbt, fragment_len);
}

Transaction NunchukImpl::ImportPassportTransaction(
    const std::string& wallet_id, const std::vector<std::string>& qr_data) {
  auto base64_psbt = Utils::ParsePassportTransaction(qr_data);
  return ImportPsbt(wallet_id, base64_psbt);
}

std::vector<SingleSigner> NunchukImpl::ParseSeedSigners(
    const std::vector<std::string>& qr_data) {
  if (qr_data.empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "QR data is empty");
  }
  auto decoder = ur::URDecoder();
  for (auto&& part : qr_data) {
    decoder.receive_part(part);
  }

  if (!decoder.is_complete() || !decoder.is_success()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Invalid BC-UR2 input");
  }
  auto type = decoder.result_ur().type();
  auto cbor = decoder.result_ur().cbor();
  if (type == "jade-pin") {
    throw JadeException(JadeException::QR_PIN_UNLOCK,
                        "Please unlock the device first.");
  }
  if (type != "crypto-account") {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }
  auto i = cbor.begin();
  auto end = cbor.end();
  CryptoAccount account{};
  decodeCryptoAccount(i, end, account);

  std::vector<SingleSigner> signers;

  const std::string xfp = account.get_master_fingerprint();

  for (auto&& key : account.outputDescriptors) {
    const std::string path = key.get_path();
    signers.emplace_back(SingleSigner(
        GetSignerNameFromDerivationPath(path, "SeedSigner-"), key.get_xpub(),
        {}, path, {0, 1}, xfp, 0, {}, false, SignerType::AIRGAP));
  }

  if (signers.empty()) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }

  return signers;
}

std::vector<SingleSigner> NunchukImpl::ParseQRSigners(
    const std::vector<std::string>& qr_data) {
  if (qr_data.empty()) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }
  const auto parse_signer_string = [&]() -> std::vector<SingleSigner> {
    return {ParseSignerString(qr_data[0])};
  };

  const auto parse_keystone_signer = [&]() -> std::vector<SingleSigner> {
    return {ParseKeystoneSigner(qr_data[0])};
  };

  const auto parse_coldcard_q_signer = [&]() -> std::vector<SingleSigner> {
    auto join_result = bbqr::join_qrs<std::string>(qr_data);
    if (join_result.is_complete) {
      return ParseJSONSigners(join_result.raw, SignerType::AIRGAP);
    }
    throw NunchukException(NunchukException::INVALID_PARAMETER, "Invalid data");
  };

  auto ret = RunThrowOne(
      parse_signer_string, parse_keystone_signer, parse_coldcard_q_signer,
      std::bind(onekey::ParseSigners, qr_data),
      std::bind(&Nunchuk::ParseSeedSigners, this, qr_data),
      std::bind(&Nunchuk::ParsePassportSigners, this, qr_data));
  for (SingleSigner& signer : ret) {
    signer = Utils::SanitizeSingleSigner(signer);
  }
  return ret;
}

std::vector<std::string> NunchukImpl::ExportBCR2020010Wallet(
    const std::string& wallet_id, int fragment_len) {
  return Utils::ExportBCR2020010Wallet(GetWallet(wallet_id), fragment_len);
}

std::string NunchukImpl::ExportBackup() { return storage_->ExportBackup(); }

bool NunchukImpl::SyncWithBackup(const std::string& data,
                                 std::function<bool(int)> progress) {
  auto rs = storage_->SyncWithBackup(data, progress);
  if (rs) {
    auto wallet_ids = storage_->ListWallets(chain_);
    for (auto&& id : wallet_ids) ScanWalletAddress(id);
  }
  return rs;
}

std::vector<SingleSigner> NunchukImpl::ParseJSONSigners(
    const std::string& json_str, SignerType signer_type) {
  std::vector<SingleSigner> signers;
  if (ParsePassportSignerConfig(chain_, json_str, signers)) {
    for (auto&& signer : signers) {
      signer.set_type(signer_type);
    }
    return signers;
  } else {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid data format");
  }
}

std::vector<Wallet> NunchukImpl::ParseJSONWallets(const std::string& json_str) {
  return Utils::ParseJSONWallets(json_str, SignerType::COLDCARD_NFC);
}

Transaction NunchukImpl::ImportRawTransaction(const std::string& wallet_id,
                                              const std::string& raw_tx,
                                              const std::string& tx_id) {
  // TODO: liquid import raw transaction
  CMutableTransaction mtx = DecodeRawTransaction(raw_tx);
  std::string new_txid = mtx.GetHash().GetHex();

  try {
    auto tx = storage_->GetTransaction(chain_, wallet_id, new_txid);
    if (tx.get_status() != TransactionStatus::PENDING_SIGNATURES) return tx;
  } catch (StorageException& se) {
    if (se.code() != StorageException::TX_NOT_FOUND) throw;
  }

  if (!tx_id.empty() && new_txid != tx_id) {
    // finalizepsbt will change the txid for legacy and nested-segwit
    // transactions. We need to update our PSBT record in the DB
    storage_->UpdatePsbtTxId(chain_, wallet_id, tx_id, new_txid);
  }

  storage_->UpdateTransaction(chain_, wallet_id, raw_tx, -1, 0);
  storage_listener_();
  return GetTransaction(wallet_id, new_txid);
}

std::string NunchukImpl::GetWalletExportData(const std::string& wallet_id,
                                             ExportFormat format) {
  return storage_->GetWalletExportData(chain_, wallet_id, format);
}

std::string NunchukImpl::GetWalletExportData(const Wallet& wallet,
                                             ExportFormat format) {
  switch (format) {
    case ExportFormat::COLDCARD:
      return ::GetMultisigConfig(wallet);
    case ExportFormat::DESCRIPTOR:
      return wallet.get_descriptor(DefaultDescriptorPath(wallet.get_signers()));
    case ExportFormat::BSMS:
      return GetDescriptorRecord(wallet);
    case ExportFormat::DB:
      return {};
    case ExportFormat::COBO:
      return {};
    case ExportFormat::CSV:
      return {};
    case ExportFormat::DESCRIPTOR_EXTERNAL_ALL:
      return wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);
    case ExportFormat::DESCRIPTOR_EXTERNAL_INTERNAL:
      return wallet.get_descriptor(DescriptorPath::EXTERNAL_INTERNAL);
  }
  return {};
}

void NunchukImpl::VerifyColdcardBackup(const std::vector<unsigned char>& data,
                                       const std::string& backup_key,
                                       const std::string& xfp) {
  auto decrypted = ExtractColdcardBackup(data, backup_key);
  const std::string master_xprv = ConvertXprvChain(decrypted.xprv, chain_);
  SoftwareSigner signer{master_xprv};
  const std::string id = to_lower_copy(signer.GetMasterFingerprint());
  if (!xfp.empty() && id != to_lower_copy(xfp)) {
    throw NunchukException(TapProtocolException::INVALID_DEVICE,
                           strprintf("Invalid device: key fingerprint "
                                     "does not match. Expected '%s'",
                                     id));
  }
}

MasterSigner NunchukImpl::ImportColdcardBackup(
    const std::vector<unsigned char>& data, const std::string& backup_key,
    const std::string& raw_name, std::function<bool(int)> progress,
    bool is_primary) {
  auto decrypted = ExtractColdcardBackup(data, backup_key);
  const std::string& master_xprv = ConvertXprvChain(decrypted.xprv, chain_);
  SoftwareSigner signer{master_xprv};
  const std::string name = trim_copy(raw_name);
  const std::string id = to_lower_copy(signer.GetMasterFingerprint());

  if (is_primary) {
    const std::string address = signer.GetAddressAtPath(LOGIN_SIGNING_PATH);
    PrimaryKey key{name, id, account_, address};
    if (!storage_->AddPrimaryKey(chain_, key)) {
      throw StorageException(StorageException::SQL_ERROR,
                             "Create primary key failed");
    }
  }

  Device device{"software", "nunchuk", id};
  storage_->CreateMasterSignerFromMasterXprv(chain_, name, device, master_xprv);
  storage_->CacheMasterSignerXPub(
      chain_, id, [&](std::string path) { return signer.GetXpubAtPath(path); },
      progress, true);
  storage_listener_();
  MasterSigner mastersigner{id, device, std::time(0), SignerType::SOFTWARE};
  mastersigner.set_name(name);
  return mastersigner;
}

void NunchukImpl::VerifyKruxBackup(
    const std::vector<unsigned char>& data, const std::string& backup_key,
    const std::string& xfp, const std::string& mnemonic_id,
    const std::string& passphrase) {
  SoftwareSigner signer{ExtractKruxBackup(data, backup_key, mnemonic_id),
                        passphrase};
  const std::string id = to_lower_copy(signer.GetMasterFingerprint());
  if (!xfp.empty() && id != to_lower_copy(xfp)) {
    throw NunchukException(TapProtocolException::INVALID_DEVICE,
                           strprintf("Invalid device: key fingerprint "
                                     "does not match. Expected '%s'",
                                     xfp));
  }
}

MasterSigner NunchukImpl::ImportKruxBackup(
    const std::vector<unsigned char>& data, const std::string& backup_key,
    const std::string& name, std::function<bool(int)> progress, bool is_primary,
    const std::string& mnemonic_id, const std::string& passphrase) {
  return CreateSoftwareSigner(name,
                              ExtractKruxBackup(data, backup_key, mnemonic_id),
                              passphrase, progress, is_primary);
}

MasterSigner NunchukImpl::ImportBackupKey(
    const std::vector<unsigned char>& data, const std::string& backup_key,
    const std::string& name, std::function<bool(int)> progress,
    bool is_primary) {
  const auto import_tapsigner = [&]() {
    return ImportTapsignerMasterSigner(data, backup_key, name, progress,
                                       is_primary);
  };

  const auto import_coldcard = [&]() {
    return ImportColdcardBackup(data, backup_key, name, progress, is_primary);
  };

  const auto import_krux = [&]() {
    return ImportKruxBackup(data, backup_key, name, progress, is_primary);
  };

  if (data.size() < 200) {
    return RunThrowOne(import_tapsigner, import_coldcard, import_krux);
  }
  return RunThrowOne(import_coldcard, import_tapsigner, import_krux);
}

void NunchukImpl::RescanBlockchain(int start_height, int stop_height) {
  synchronizer_->RescanBlockchain(start_height, stop_height);
}

void NunchukImpl::AddBalancesListener(
    std::function<void(std::string, Amount, Amount,
                       const std::map<AssetId, Amount>&)>
        listener) {
  synchronizer_->AddBalancesListener(listener);
  if (liquid_synchronizer_) {
    liquid_synchronizer_->AddBalancesListener(listener);
  }
}

void NunchukImpl::AddBlockListener(
    std::function<void(int, std::string, bool)> listener) {
  synchronizer_->AddBlockListener(listener);
  if (liquid_synchronizer_) {
    liquid_synchronizer_->AddBlockListener(listener);
  }
}

void NunchukImpl::AddTransactionListener(
    std::function<void(std::string, TransactionStatus, std::string)> listener) {
  synchronizer_->AddTransactionListener(listener);
  if (liquid_synchronizer_) {
    liquid_synchronizer_->AddTransactionListener(listener);
  }
}

void NunchukImpl::AddInvalidTransactionListener(
    std::function<void(std::string, std::string)> listener) {
  synchronizer_->AddInvalidTransactionListener(listener);
  if (liquid_synchronizer_) {
    liquid_synchronizer_->AddInvalidTransactionListener(listener);
  }
}

void NunchukImpl::AddDeviceListener(
    std::function<void(std::string, bool)> listener) {
  device_listener_.connect(MakeSafeSlot(listener));
}

void NunchukImpl::AddBlockchainConnectionListener(
    std::function<void(ConnectionStatus, int, bool)> listener) {
  synchronizer_->AddBlockchainConnectionListener(listener);
  if (liquid_synchronizer_) {
    liquid_synchronizer_->AddBlockchainConnectionListener(listener);
  }
}

void NunchukImpl::AddStorageUpdateListener(std::function<void()> listener) {
  storage_listener_.connect(MakeSafeSlot(listener));
}

std::string NunchukImpl::CreatePsbt(
    const std::string& wallet_id, const std::map<std::string, Amount>& outputs,
    const std::vector<UnspentOutput>& inputs, Amount fee_rate,
    bool subtract_fee_from_amount, bool utxo_update_psbt, Amount& fee,
    int& vsize, int& change_pos, bool anti_fee_sniping, bool use_script_path,
    const SigningPath& signing_path) {
  Wallet wallet = GetWallet(wallet_id);
  if (wallet.get_wallet_type() == WalletType::LIQUID) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Liquid wallet is not supported");
  }
  if (wallet.get_address_type() != AddressType::TAPROOT ||
      wallet.get_wallet_template() == WalletTemplate::DISABLE_KEY_PATH) {
    use_script_path = true;
  }
  bool is_taproot = wallet.get_address_type() == AddressType::TAPROOT;

  std::vector<UnspentOutput> utxos = inputs;
  if (utxos.empty()) {
    utxos = GetUnspentOutputs(wallet_id);
    auto check = [&](const UnspentOutput& coin) {
      if (coin.is_locked()) return true;
      if (coin.get_schedule_time() > 0) return true;
      if (coin.get_status() == CoinStatus::OUTGOING_PENDING_CONFIRMATION)
        return true;
      return false;
    };
    utxos.erase(std::remove_if(utxos.begin(), utxos.end(), check), utxos.end());
  }

  // Handle Silent Payment addresses
  std::map<std::string, Amount> processed_outputs;
  std::map<std::string, std::string> temp_outputs;

  // Resolve derived taproot addresses back to their original SP addresses
  // using the stored mapping, so that SP outputs are re-derived correctly
  // when the input set changes (e.g. during RBF).
  std::map<std::string, Amount> original_outputs;
  for (const auto& output : outputs) {
    std::string sp_addr =
        storage_->GetSilentPaymentAddress(chain_, wallet_id, output.first);
    if (!sp_addr.empty()) {
      original_outputs[sp_addr] = output.second;
    } else {
      original_outputs[output.first] = output.second;
    }
  }

  // Check if any outputs are Silent Payment addresses
  bool has_silent_payment = false;
  for (const auto& [addr, _] : original_outputs) {
    if (IsSilentPaymentAddress(addr, chain_)) {
      has_silent_payment = true;
      break;
    }
  }

  if (has_silent_payment) {
    if (wallet.get_wallet_type() != WalletType::SINGLE_SIG) {
      throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                             "Silent Payment requires a single sig wallet");
    }
    std::string signer_id = wallet.get_signers()[0].get_master_fingerprint();
    std::string signer_path = wallet.get_signers()[0].get_derivation_path();
    auto mastersigner = GetMasterSigner(signer_id);
    if (mastersigner.get_type() != SignerType::SOFTWARE) {
      throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                             "Silent Payment requires a software signer");
    }
    auto software_signer = storage_->GetSoftwareSigner(chain_, signer_id);
    std::vector<UnspentOutput> sp_inputs = {utxos[0]};
    std::vector<bool> is_taproot_inputs{};
    std::vector<CKey> input_privkeys{};

    for (const auto& input : sp_inputs) {
      auto [index, internal] =
          storage_->GetAddressIndex(chain_, wallet_id, input.get_address());
      is_taproot_inputs.push_back(is_taproot);
      CExtKey key = software_signer.GetExtKeyAtPath(
          signer_path + "/" + std::to_string(internal ? 1 : 0) + "/" +
          std::to_string(index));
      input_privkeys.push_back(is_taproot ? CalculateTweakedKey(key.key)
                                          : key.key);
    }

    const auto derived_initial =
        silentpayment::DeriveSilentPaymentTaprootAddresses(
            original_outputs, chain_, sp_inputs, input_privkeys,
            is_taproot_inputs);

    for (const auto& output : original_outputs) {
      if (IsSilentPaymentAddress(output.first, chain_)) {
        if (!derived_initial.count(output.first)) {
          throw NunchukException(NunchukException::INVALID_ADDRESS,
                                 "Failed to derive Silent Payment output");
        }
        const std::string& taproot_addr = derived_initial.at(output.first);
        processed_outputs[taproot_addr] = output.second;
        temp_outputs[taproot_addr] = output.first;
      } else {
        processed_outputs[output.first] = output.second;
      }
    }
  } else {
    for (const auto& output : original_outputs) {
      processed_outputs[output.first] = output.second;
    }
  }

  std::vector<TxOutput> selector_outputs;
  for (const auto& output : processed_outputs) {
    selector_outputs.push_back({output.first, output.second});
  }

  std::string change_address;
  if (wallet.is_escrow()) {
    // Use the only address as change_address to pass in selector
    change_address = storage_->GetAllAddresses(chain_, wallet_id)[0];
  } else {
    auto unused = GetAddresses(wallet_id, false, true);
    change_address = unused.empty() ? NewAddress(wallet_id, true) : unused[0];
  }

  // Calculate locktime and sequence for the transaction
  uint32_t locktime = 0, sequence = 0;
  if (wallet.get_wallet_type() == WalletType::MINISCRIPT && use_script_path) {
    std::vector<std::string> keypath;
    auto script_node = Utils::GetScriptNode(wallet.get_miniscript(), keypath);
    std::function<void(const ScriptNode&)> getTimelock =
        [&](const ScriptNode& node) -> void {
      bool enable_path = std::find(signing_path.begin(), signing_path.end(),
                                   node.get_id()) != signing_path.end();
      if (enable_path) {
        if (node.get_type() == ScriptNode::Type::AFTER) {
          if (locktime < node.get_k()) locktime = node.get_k();
        } else if (node.get_type() == ScriptNode::Type::OLDER) {
          if (sequence < node.get_k()) sequence = node.get_k();
        }
      }
      for (int i = 0; i < node.get_subs().size(); i++) {
        getTimelock(node.get_subs()[i]);
      }
    };
    getTimelock(script_node);
    if (locktime == 0 && anti_fee_sniping) {
      locktime = GetChainTip();
    }
  } else if (anti_fee_sniping) {
    locktime = GetChainTip();
    sequence = MAX_BIP125_RBF_SEQUENCE;
  }

  auto res = wallet::CreateTransaction(
      utxos, wallet.is_escrow() ? utxos : inputs, selector_outputs,
      subtract_fee_from_amount,
      {wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL)},
      wallet.get_miniscript(), change_address, fee_rate, change_pos, vsize,
      use_script_path, sequence);
  if (!res) {
    std::string error = util::ErrorString(res).original;
    throw NunchukException(NunchukException::COIN_SELECTION_ERROR,
                           error + strprintf(" wallet_id = '%s'", wallet_id));
  }
  fee = res->fee;
  const auto& txr = *res;
  CTransactionRef tx_new = txr.tx;

  std::vector<TxInput> vin;
  for (const CTxIn& txin : tx_new->vin) {
    vin.push_back({txin.prevout.hash.GetHex(), txin.prevout.n, sequence});
  }
  std::vector<TxOutput> vout;
  if (has_silent_payment) {
    std::string signer_id = wallet.get_signers()[0].get_master_fingerprint();
    std::string signer_path = wallet.get_signers()[0].get_derivation_path();
    auto software_signer = storage_->GetSoftwareSigner(chain_, signer_id);
    std::vector<UnspentOutput> sp_inputs = GetCoinsFromTxInputs(wallet_id, vin);
    std::vector<bool> is_taproot_inputs{};
    std::vector<CKey> input_privkeys{};

    for (const auto& input : sp_inputs) {
      auto [index, internal] =
          storage_->GetAddressIndex(chain_, wallet_id, input.get_address());
      is_taproot_inputs.push_back(is_taproot);
      CExtKey key = software_signer.GetExtKeyAtPath(
          signer_path + "/" + std::to_string(internal ? 1 : 0) + "/" +
          std::to_string(index));
      input_privkeys.push_back(is_taproot ? CalculateTweakedKey(key.key)
                                          : key.key);
    }

    const auto derived_final =
        silentpayment::DeriveSilentPaymentTaprootAddresses(
            original_outputs, chain_, sp_inputs, input_privkeys,
            is_taproot_inputs);

    for (const CTxOut& txout : tx_new->vout) {
      CTxDestination address;
      ExtractDestination(txout.scriptPubKey, address);
      std::string addr = EncodeDestination(address);
      if (temp_outputs.count(addr)) {
        const std::string& original_sp = temp_outputs[addr];
        if (!derived_final.count(original_sp)) {
          throw NunchukException(NunchukException::INVALID_ADDRESS,
                                 "Failed to derive Silent Payment output");
        }
        const std::string& taproot_addr = derived_final.at(original_sp);
        vout.push_back({taproot_addr, txout.nValue});
        storage_->SaveSilentPaymentMapping(chain_, wallet_id, taproot_addr,
                                           original_sp);
      } else {
        vout.push_back({addr, txout.nValue});
      }
    }
  } else {
    for (const CTxOut& txout : tx_new->vout) {
      CTxDestination address;
      ExtractDestination(txout.scriptPubKey, address);
      vout.push_back({EncodeDestination(address), txout.nValue});
    }
  }

  auto psbt = CoreUtils::getInstance().CreatePsbt(vin, vout, locktime);
  if (!utxo_update_psbt) return psbt;
  return storage_->FillPsbt(chain_, wallet_id, psbt);
}

Wallet NunchukImpl::RequireHealthCheckDummyWallet(
    const std::string& fingerprint, const std::string& psbt) {
  for (const auto& wallet_id : storage_->ListWallets(chain_)) {
    Wallet wallet;
    try {
      wallet = storage_->GetWallet(chain_, wallet_id, false, true, true);
    } catch (const std::exception&) {
      continue;
    }
    const bool member = std::any_of(
        wallet.get_signers().begin(), wallet.get_signers().end(),
        [&](const SingleSigner& signer) {
          return signer.get_master_fingerprint() == fingerprint;
        });
    if (member && Utils::IsHealthCheckDummyPsbt(wallet, psbt)) return wallet;
  }
  throw NunchukException(NunchukException::INVALID_PSBT,
                         "Health check only signs its dummy transaction");
}

std::string NunchukImpl::SignHealthCheckMessage(const SingleSigner& signer,
                                                const std::string& message) {
  SignerType signerType = signer.get_type();
  std::string id = signer.get_master_fingerprint();

  bool isPsbt = message.size() != 64;
  if (isPsbt) RequireHealthCheckDummyWallet(id, message);
  if (signerType == SignerType::SOFTWARE) {
    auto ss = storage_->GetSoftwareSigner(chain_, id);
    if (isPsbt) return GetPartialSignature(ss.SignTx(message), id);
    return ss.SignMessage(message, signer.get_derivation_path());
  } else if (signerType == SignerType::HARDWARE ||
             signerType == SignerType::COLDCARD_NFC) {
    Device device{id};
    if (isPsbt) return GetPartialSignature(hwi_.SignTx(device, message), id);
    return hwi_.SignMessage(device, message, signer.get_derivation_path());
  } else if (signerType == SignerType::FOREIGN_SOFTWARE) {
    throw NunchukException(
        NunchukException::INVALID_SIGNER_TYPE,
        strprintf("Can not sign with foreign software id = '%s'", id));
  } else if (signerType == SignerType::NFC ||
             signerType == SignerType::PORTAL_NFC ||
             signerType == SignerType::SATOCHIP_NFC) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           strprintf("Must be sign with NFC id = '%s'", id));
  } else if (signerType == SignerType::AIRGAP) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           strprintf("Must be sign with Airgap id = '%s'", id));
  }
  throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                         "Invalid signer type");
}

std::string NunchukImpl::SignHealthCheckMessage(const Wallet& wallet,
                                                const Device& device,
                                                const SingleSigner& signer,
                                                const std::string& message) {
  SignerType signerType = signer.get_type();
  std::string id = signer.get_master_fingerprint();

  bool isPsbt = message.size() != 64;
  if (isPsbt && !Utils::IsHealthCheckDummyPsbt(wallet, message)) {
    throw NunchukException(NunchukException::INVALID_PSBT,
                           "Health check only signs its dummy transaction");
  }
  if (signerType == SignerType::SOFTWARE) {
    auto ss = storage_->GetSoftwareSigner(chain_, id);
    if (isPsbt) return GetPartialSignature(ss.SignTx(message), id);
    return ss.SignMessage(message, signer.get_derivation_path());
  } else if (signerType == SignerType::HARDWARE ||
             signerType == SignerType::COLDCARD_NFC) {
    if (isPsbt)
      return GetPartialSignature(hwi_.SignTx(wallet, device, message), id);
    return hwi_.SignMessage(device, message, signer.get_derivation_path());
  } else if (signerType == SignerType::FOREIGN_SOFTWARE) {
    throw NunchukException(
        NunchukException::INVALID_SIGNER_TYPE,
        strprintf("Can not sign with foreign software id = '%s'", id));
  } else if (signerType == SignerType::NFC ||
             signerType == SignerType::PORTAL_NFC ||
             signerType == SignerType::SATOCHIP_NFC) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           strprintf("Must be sign with NFC id = '%s'", id));
  } else if (signerType == SignerType::AIRGAP) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           strprintf("Must be sign with Airgap id = '%s'", id));
  }
  throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                         "Invalid signer type");
}

bool NunchukImpl::UpdateCoinMemo(const std::string& wallet_id,
                                 const std::string& tx_id, int vout,
                                 const std::string& memo) {
  return storage_->UpdateCoinMemo(chain_, wallet_id, tx_id, vout, memo);
}

bool NunchukImpl::LockCoin(const std::string& wallet_id,
                           const std::string& tx_id, int vout) {
  return storage_->LockCoin(chain_, wallet_id, tx_id, vout);
}

bool NunchukImpl::UnlockCoin(const std::string& wallet_id,
                             const std::string& tx_id, int vout) {
  return storage_->UnlockCoin(chain_, wallet_id, tx_id, vout);
}

CoinTag NunchukImpl::CreateCoinTag(const std::string& wallet_id,
                                   const std::string& name,
                                   const std::string& color) {
  return storage_->CreateCoinTag(chain_, wallet_id, name, color);
}

std::vector<CoinTag> NunchukImpl::GetCoinTags(const std::string& wallet_id) {
  return storage_->GetCoinTags(chain_, wallet_id);
}

bool NunchukImpl::UpdateCoinTag(const std::string& wallet_id,
                                const CoinTag& tag) {
  return storage_->UpdateCoinTag(chain_, wallet_id, tag);
}

bool NunchukImpl::DeleteCoinTag(const std::string& wallet_id, int tag_id) {
  return storage_->DeleteCoinTag(chain_, wallet_id, tag_id);
}

bool NunchukImpl::AddToCoinTag(const std::string& wallet_id, int tag_id,
                               const std::string& tx_id, int vout) {
  return storage_->AddToCoinTag(chain_, wallet_id, tag_id, tx_id, vout);
}

bool NunchukImpl::RemoveFromCoinTag(const std::string& wallet_id, int tag_id,
                                    const std::string& tx_id, int vout) {
  return storage_->RemoveFromCoinTag(chain_, wallet_id, tag_id, tx_id, vout);
}

std::vector<UnspentOutput> NunchukImpl::GetCoinByTag(
    const std::string& wallet_id, int tag_id) {
  return storage_->GetCoinByTag(chain_, wallet_id, tag_id);
}

CoinCollection NunchukImpl::CreateCoinCollection(const std::string& wallet_id,
                                                 const std::string& name) {
  return storage_->CreateCoinCollection(chain_, wallet_id, name);
}

std::vector<CoinCollection> NunchukImpl::GetCoinCollections(
    const std::string& wallet_id) {
  return storage_->GetCoinCollections(chain_, wallet_id);
}

bool NunchukImpl::UpdateCoinCollection(const std::string& wallet_id,
                                       const CoinCollection& collection,
                                       bool apply_to_existing_coins) {
  return storage_->UpdateCoinCollection(chain_, wallet_id, collection,
                                        apply_to_existing_coins);
}

bool NunchukImpl::DeleteCoinCollection(const std::string& wallet_id,
                                       int collection_id) {
  return storage_->DeleteCoinCollection(chain_, wallet_id, collection_id);
}

bool NunchukImpl::AddToCoinCollection(const std::string& wallet_id,
                                      int collection_id,
                                      const std::string& tx_id, int vout) {
  return storage_->AddToCoinCollection(chain_, wallet_id, collection_id, tx_id,
                                       vout);
}

bool NunchukImpl::RemoveFromCoinCollection(const std::string& wallet_id,
                                           int collection_id,
                                           const std::string& tx_id, int vout) {
  return storage_->RemoveFromCoinCollection(chain_, wallet_id, collection_id,
                                            tx_id, vout);
}

std::vector<UnspentOutput> NunchukImpl::GetCoinInCollection(
    const std::string& wallet_id, int collection_id) {
  return storage_->GetCoinInCollection(chain_, wallet_id, collection_id);
}

std::string NunchukImpl::ExportCoinControlData(const std::string& wallet_id) {
  return storage_->ExportCoinControlData(chain_, wallet_id);
}

bool NunchukImpl::ImportCoinControlData(const std::string& wallet_id,
                                        const std::string& data, bool force) {
  return storage_->ImportCoinControlData(chain_, wallet_id, data, force, false);
}

std::string NunchukImpl::ExportBIP329(const std::string& wallet_id) {
  return storage_->ExportBIP329(chain_, wallet_id);
}

void NunchukImpl::ImportBIP329(const std::string& wallet_id,
                               const std::string& data) {
  storage_->ImportBIP329(chain_, wallet_id, data);
}

std::vector<std::vector<UnspentOutput>> NunchukImpl::GetCoinAncestry(
    const std::string& wallet_id, const std::string& tx_id, int vout) {
  return storage_->GetAncestry(chain_, wallet_id, tx_id, vout);
}

bool NunchukImpl::IsMyAddress(const std::string& wallet_id,
                              const std::string& address) {
  return storage_->IsMyAddress(chain_, wallet_id, address);
}

std::string NunchukImpl::GetAddressPath(const std::string& wallet_id,
                                        const std::string& address) {
  return storage_->GetAddressPath(chain_, wallet_id, address);
}

std::string NunchukImpl::GetAddressPath(const std::string& wallet_id,
                                        const std::string& address,
                                        const SingleSigner& signer) {
  return storage_->GetAddressPath(chain_, wallet_id, address, signer);
}

int NunchukImpl::GetAddressIndex(const std::string& wallet_id,
                                 const std::string& address) {
  return storage_->GetAddressIndex(chain_, wallet_id, address).first;
}

bool NunchukImpl::IsCPFP(const std::string& wallet_id, const Transaction& tx,
                         Amount& package_fee_rate) {
  bool rs = false;
  Amount package_fee = tx.get_fee();
  int64_t package_size = tx.get_vsize();
  std::vector<UnspentOutput> utxos = GetUnspentOutputs(wallet_id);
  for (auto&& input : tx.get_inputs()) {
    for (auto&& coin : utxos) {
      if (coin.get_txid() == input.txid && coin.get_vout() == input.vout) {
        if (coin.get_height() == 0) {
          rs = true;
          auto prev_tx = GetTransaction(wallet_id, input.txid);
          auto mtx = DecodeRawTransaction(prev_tx.get_raw());
          package_size += GetVirtualTransactionSize(CTransaction(mtx));

          Amount prev_input_amount = 0;
          for (auto&& input : prev_tx.get_inputs()) {
            auto txin_raw = synchronizer_->GetRawTx(input.txid);
            auto txin = DecodeRawTransaction(txin_raw);
            prev_input_amount += txin.vout[input.vout].nValue;
          }
          Amount prev_output_amount = std::accumulate(
              std::begin(prev_tx.get_outputs()),
              std::end(prev_tx.get_outputs()), Amount(0),
              [](Amount acc, const TxOutput& out) { return acc + out.amount; });
          package_fee += prev_input_amount - prev_output_amount;
        }
        break;
      }
    }
  }
  package_fee_rate = std::floor(1000.0 * package_fee / package_size);
  return rs;
}

Amount NunchukImpl::GetScriptPathFeeRate(const std::string& wallet_id,
                                         const Transaction& tx) {
  Wallet wallet = GetWallet(wallet_id);
  if (wallet.get_wallet_type() != WalletType::MULTI_SIG) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Invalid wallet type");
  }
  if (wallet.get_address_type() != AddressType::TAPROOT) {
    throw NunchukException(NunchukException::INVALID_ADDRESS_TYPE,
                           "Invalid address type");
  }

  try {
    auto psbtx = DecodePsbt(tx.get_psbt());
    auto vsize = wallet::EstimateScriptPathVSize(
        {wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL)},
        CTransaction(*psbtx.tx));
    if (vsize > 0) return std::floor(1000.0 * tx.get_fee() / vsize);
  } catch (...) {
  }
  return tx.get_fee_rate();
}

std::pair<std::string, Transaction> NunchukImpl::ImportDummyTx(
    const std::string& dummy_transaction) {
  json info = json::parse(dummy_transaction);
  std::string wallet_id = info["wallet_local_id"];
  std::string id = info["id"];
  std::string body = info["request_body"];
  std::vector<std::string> tokens{};
  if (info["signatures"] != nullptr) {
    json signatures = info["signatures"];
    for (auto&& item : signatures) {
      tokens.push_back(item["signature"]);
    }
  }
  return {id, storage_->ImportDummyTx(chain_, wallet_id, id, body, tokens)};
}

std::pair<std::string, Transaction> NunchukImpl::ImportDummyTx(
    const GroupDummyTransaction& dummy_transaction) {
  if (dummy_transaction.get_type() !=
      GroupDummyTransactionType::UPDATE_PLATFORM_KEY_POLICIES) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Unsupported group dummy transaction type");
  }
  std::vector<std::string> tokens{};
  for (auto&& item : dummy_transaction.get_signatures()) {
    if (!item.get_signature().empty()) {
      tokens.push_back(item.get_signature());
    }
  }
  if (dummy_transaction.get_wallet_id().empty() ||
      dummy_transaction.get_id().empty() ||
      dummy_transaction.get_request_body().empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Invalid dummy transaction");
  }
  return {
      dummy_transaction.get_id(),
      storage_->ImportDummyTx(chain_, dummy_transaction.get_wallet_id(),
                              dummy_transaction.get_id(),
                              dummy_transaction.get_request_body(), tokens)};
}

RequestTokens NunchukImpl::SaveDummyTxRequestToken(const std::string& wallet_id,
                                                   const std::string& id,
                                                   const std::string& token) {
  return storage_->SaveDummyTxRequestToken(chain_, wallet_id, id, token);
}

bool NunchukImpl::DeleteDummyTx(const std::string& wallet_id,
                                const std::string& id) {
  return storage_->DeleteDummyTx(chain_, wallet_id, id);
}

RequestTokens NunchukImpl::GetDummyTxRequestToken(const std::string& wallet_id,
                                                  const std::string& id) {
  return storage_->GetDummyTxRequestToken(chain_, wallet_id, id);
}

std::map<std::string, Transaction> NunchukImpl::GetDummyTxs(
    const std::string& wallet_id) {
  return storage_->GetDummyTxs(chain_, wallet_id);
}

Transaction NunchukImpl::GetDummyTx(const std::string& wallet_id,
                                    const std::string& id) {
  return storage_->GetDummyTx(chain_, wallet_id, id);
}

std::map<std::pair<std::set<int>, std::set<int>>, std::vector<UnspentOutput>>
groupUtxos(const std::vector<UnspentOutput>& utxos, const std::set<int>& tags,
           const std::set<int>& collections) {
  std::map<std::pair<std::set<int>, std::set<int>>, std::vector<UnspentOutput>>
      utxoGroups{};
  for (auto&& utxo : utxos) {
    std::set<int> utxoTags;
    for (auto&& tag : utxo.get_tags()) {
      if (tags.count(tag)) utxoTags.insert(tag);
    }
    std::set<int> utxoCollections;
    for (auto&& col : utxo.get_collections()) {
      if (collections.count(col)) utxoCollections.insert(col);
    }
    utxoGroups[{utxoTags, utxoCollections}].push_back(utxo);
  }
  return utxoGroups;
}

int NunchukImpl::EstimateRollOverTransactionCount(
    const std::string& wallet_id, const std::set<int>& tags,
    const std::set<int>& collections) {
  auto utxos = storage_->GetUtxos(chain_, wallet_id);
  if (tags.empty() && collections.empty()) return 1;
  return groupUtxos(utxos, tags, collections).size();
}

int NunchukImpl::EstimateRollOver11TransactionCount(
    const std::string& wallet_id) {
  auto utxos = storage_->GetUtxos(chain_, wallet_id);
  return utxos.size();
}

std::vector<std::pair<SigningPath, Amount>>
NunchukImpl::EstimateRollOverFeeForSigningPaths(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    const std::set<int>& tags, const std::set<int>& collections,
    Amount fee_rate) {
  auto wallet = GetWallet(old_wallet_id);
  if (wallet.get_wallet_type() != WalletType::MINISCRIPT) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Wallet is not a miniscript wallet!");
  }
  auto paths = Utils::GetAllSigningPaths(wallet.get_miniscript());
  std::vector<std::pair<SigningPath, Amount>> rs;
  for (auto&& path : paths) {
    auto estimate = EstimateRollOverAmount(old_wallet_id, new_wallet_id, tags,
                                           collections, fee_rate, true, path);
    rs.push_back({path, estimate.second});
  }
  return rs;
}

std::vector<std::pair<SigningPath, Amount>>
NunchukImpl::EstimateRollOver11FeeForSigningPaths(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    Amount fee_rate) {
  auto wallet = GetWallet(old_wallet_id);
  if (wallet.get_wallet_type() != WalletType::MINISCRIPT) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Wallet is not a miniscript wallet!");
  }
  auto paths = Utils::GetAllSigningPaths(wallet.get_miniscript());
  std::vector<std::pair<SigningPath, Amount>> rs;
  for (auto&& path : paths) {
    auto estimate = EstimateRollOver11Amount(old_wallet_id, new_wallet_id,
                                             fee_rate, true, path);
    rs.push_back({path, estimate.second});
  }
  return rs;
}

std::pair<Amount, Amount> NunchukImpl::EstimateRollOverAmount(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    const std::set<int>& tags, const std::set<int>& collections,
    Amount fee_rate, bool use_script_path, const SigningPath& signing_path) {
  auto txs =
      DraftRollOverTransactions(old_wallet_id, new_wallet_id, tags, collections,
                                fee_rate, use_script_path, signing_path);
  Amount total{0};
  Amount fee{0};
  for (auto&& tx : txs) {
    total += tx.second.get_sub_amount();
    fee += tx.second.get_fee();
  }
  return {total, fee};
}

std::pair<Amount, Amount> NunchukImpl::EstimateRollOver11Amount(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    Amount fee_rate, bool use_script_path, const SigningPath& signing_path) {
  auto txs = DraftRollOver11Transactions(old_wallet_id, new_wallet_id, fee_rate,
                                         use_script_path, signing_path);
  Amount total{0};
  Amount fee{0};
  for (auto&& tx : txs) {
    total += tx.get_sub_amount();
    fee += tx.get_fee();
  }
  return {total, fee};
}

std::map<std::pair<std::set<int>, std::set<int>>, Transaction>
NunchukImpl::DraftRollOverTransactions(const std::string& old_wallet_id,
                                       const std::string& new_wallet_id,
                                       const std::set<int>& tags,
                                       const std::set<int>& collections,
                                       Amount fee_rate, bool use_script_path,
                                       const SigningPath& signing_path) {
  auto utxos = storage_->GetUtxos(chain_, old_wallet_id);
  auto utxoGroups = groupUtxos(utxos, tags, collections);

  std::map<std::pair<std::set<int>, std::set<int>>, Transaction> rs{};
  auto newWallet = GetWallet(new_wallet_id);
  std::string desc = newWallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);

  int index = 0;
  for (auto&& groups : utxoGroups) {
    Amount amount{0};
    for (auto&& utxo : groups.second) amount += utxo.get_amount();
    std::string address = CoreUtils::getInstance().DeriveAddress(desc, index++);
    try {
      rs[groups.first] =
          DraftTransaction(old_wallet_id, {{address, amount}}, groups.second,
                           fee_rate, true, {}, use_script_path, signing_path);
    } catch (...) {
    }
  }
  return rs;
}

std::vector<Transaction> NunchukImpl::DraftRollOver11Transactions(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    Amount fee_rate, bool use_script_path, const SigningPath& signing_path) {
  auto utxos = storage_->GetUtxos(chain_, old_wallet_id);
  std::vector<Transaction> rs{};
  auto newWallet = GetWallet(new_wallet_id);
  std::string desc = newWallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);

  int index = 0;
  for (auto&& utxo : utxos) {
    std::string address = CoreUtils::getInstance().DeriveAddress(desc, index++);
    try {
      rs.push_back(DraftTransaction(
          old_wallet_id, {{address, utxo.get_amount()}}, {utxo}, fee_rate, true,
          {}, use_script_path, signing_path));
    } catch (...) {
    }
  }
  return rs;
}

std::vector<Transaction> NunchukImpl::CreateRollOverTransactions(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    const std::set<int>& tags, const std::set<int>& collections,
    Amount fee_rate, bool anti_fee_sniping, bool use_script_path,
    const SigningPath& signing_path) {
  auto utxos = storage_->GetUtxos(chain_, old_wallet_id);
  auto utxoGroups = groupUtxos(utxos, tags, collections);

  std::vector<Transaction> rs{};
  auto newWallet = GetWallet(new_wallet_id);
  std::string desc = newWallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);

  int index = 0;
  std::map<int, std::vector<std::string>> coinTags{};
  std::map<int, std::vector<std::string>> coinCollections{};
  for (auto&& groups : utxoGroups) {
    Amount amount{0};
    for (auto&& utxo : groups.second) amount += utxo.get_amount();
    std::string address = CoreUtils::getInstance().DeriveAddress(desc, index++);
    try {
      auto tx = CreateTransaction(
          old_wallet_id, {{address, amount}}, {}, groups.second, fee_rate, true,
          {}, anti_fee_sniping, use_script_path, signing_path);
      rs.push_back(tx);
      std::string coin = strprintf("%s:%d", tx.get_txid(), 0);
      for (auto tag : groups.first.first) coinTags[tag].push_back(coin);
      for (auto col : groups.first.second) coinCollections[col].push_back(coin);
    } catch (...) {
    }
  }

  // create export data
  json data;
  data["export_ts"] = std::time(0);
  data["last_modified_ts"] = std::time(0);
  data["tags"] = json::array();
  auto oldTags = storage_->GetCoinTags(chain_, old_wallet_id);
  std::map<int, std::string> tagName{};
  for (auto&& i : oldTags) {
    if (!tags.count(i.get_id())) continue;
    tagName[i.get_id()] = i.get_name();
    json tag = {{"name", i.get_name()}, {"color", i.get_color()}};
    tag["coins"] = json::array();
    for (auto&& coin : coinTags[i.get_id()]) {
      tag["coins"].push_back(coin);
    }
    data["tags"].push_back(tag);
  }
  data["collections"] = json::array();
  auto oldCollections = storage_->GetCoinCollections(chain_, old_wallet_id);
  for (auto&& i : oldCollections) {
    if (!collections.count(i.get_id())) continue;
    std::vector<std::string> add_tagged;
    for (auto&& t : i.get_add_coins_with_tag()) {
      if (tagName.count(t)) add_tagged.push_back(tagName[t]);
    }
    json collection = {{"name", i.get_name()},
                       {"add_new_coin", i.is_add_new_coin()},
                       {"auto_lock", i.is_auto_lock()},
                       {"add_tagged", add_tagged}};
    collection["coins"] = json::array();
    for (auto&& coin : coinCollections[i.get_id()]) {
      collection["coins"].push_back(coin);
    }
    data["collections"].push_back(collection);
  }
  storage_->ImportCoinControlData(chain_, new_wallet_id, data.dump(), true,
                                  true);

  return rs;
}

std::vector<Transaction> NunchukImpl::CreateRollOver11Transactions(
    const std::string& old_wallet_id, const std::string& new_wallet_id,
    Amount fee_rate, bool anti_fee_sniping, bool use_script_path,
    const SigningPath& signing_path) {
  auto utxos = storage_->GetUtxos(chain_, old_wallet_id);
  std::vector<Transaction> rs{};
  auto newWallet = GetWallet(new_wallet_id);
  std::string desc = newWallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);

  int index = 0;
  std::map<int, std::vector<std::string>> coinTags{};
  std::map<int, std::vector<std::string>> coinCollections{};
  for (auto&& utxo : utxos) {
    std::string address = CoreUtils::getInstance().DeriveAddress(desc, index++);
    try {
      auto tx = CreateTransaction(
          old_wallet_id, {{address, utxo.get_amount()}}, {}, {utxo}, fee_rate,
          true, {}, anti_fee_sniping, use_script_path, signing_path);
      rs.push_back(tx);
      std::string coin = strprintf("%s:%d", tx.get_txid(), 0);
      for (auto tag : utxo.get_tags()) coinTags[tag].push_back(coin);
      for (auto col : utxo.get_collections())
        coinCollections[col].push_back(coin);
    } catch (...) {
    }
  }

  // create export data
  json data;
  data["export_ts"] = std::time(0);
  data["last_modified_ts"] = std::time(0);
  data["tags"] = json::array();
  auto oldTags = storage_->GetCoinTags(chain_, old_wallet_id);
  std::map<int, std::string> tagName{};
  for (auto&& i : oldTags) {
    tagName[i.get_id()] = i.get_name();
    json tag = {{"name", i.get_name()}, {"color", i.get_color()}};
    tag["coins"] = json::array();
    for (auto&& coin : coinTags[i.get_id()]) {
      tag["coins"].push_back(coin);
    }
    data["tags"].push_back(tag);
  }
  data["collections"] = json::array();
  auto oldCollections = storage_->GetCoinCollections(chain_, old_wallet_id);
  for (auto&& i : oldCollections) {
    std::vector<std::string> add_tagged;
    for (auto&& t : i.get_add_coins_with_tag()) {
      if (tagName.count(t)) add_tagged.push_back(tagName[t]);
    }
    json collection = {{"name", i.get_name()},
                       {"add_new_coin", i.is_add_new_coin()},
                       {"auto_lock", i.is_auto_lock()},
                       {"add_tagged", add_tagged}};
    collection["coins"] = json::array();
    for (auto&& coin : coinCollections[i.get_id()]) {
      collection["coins"].push_back(coin);
    }
    data["collections"].push_back(collection);
  }
  storage_->ImportCoinControlData(chain_, new_wallet_id, data.dump(), true,
                                  true);

  return rs;
}

std::vector<NunchukImpl::ConsolidateBatchItem> NunchukImpl::PrepareConsolidate(
    const std::string& wallet_id, bool seperate_address, bool persist) {
  auto wallet = storage_->GetWallet(chain_, wallet_id, false, false, true);
  if (wallet.is_escrow()) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Escrow wallet has a single address");
  }
  auto reused = GetReusedAddresses(wallet_id, true);
  if (reused.empty()) return {};

  std::set<std::string> used_addresses;
  std::vector<std::vector<UnspentOutput>> inputs;
  for (auto& group : reused) {
    used_addresses.insert(group.first);
    if (group.second.first.empty()) continue;
    inputs.push_back(std::move(group.second.first));
  }
  if (inputs.empty()) return {};

  std::string desc = wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL);
  const int count = seperate_address ? static_cast<int>(inputs.size()) : 1;
  std::vector<ConsolidateBatchItem> batches(count);
  int index = storage_->GetCurrentAddressIndex(chain_, wallet_id, false) + 1;
  if (index < 0) index = 0;
  for (int i = 0; i < count; ++i) {
    while (true) {
      auto address = CoreUtils::getInstance().DeriveAddress(desc, index++);
      if (used_addresses.count(address)) continue;
      batches[i].address = std::move(address);
      batches[i].index = index - 1;
      break;
    }
  }

  if (!seperate_address) {
    for (auto& coins : inputs) {
      for (auto& coin : coins) {
        batches[0].amount += coin.get_amount();
        batches[0].inputs.push_back(std::move(coin));
      }
    }
  } else {
    for (int i = 0; i < count; ++i) {
      for (auto& coin : inputs[i]) {
        batches[i].amount += coin.get_amount();
        batches[i].inputs.push_back(std::move(coin));
      }
    }
  }

  if (persist) {
    for (const auto& batch : batches) {
      storage_->AddAddress(chain_, wallet_id, batch.address, batch.index,
                           false);
    }
  }
  return batches;
}

std::vector<std::pair<SigningPath, Amount>>
NunchukImpl::EstimateConsolidateFeeForSigningPaths(
    const std::string& wallet_id, Amount fee_rate, bool seperate_address) {
  auto wallet = storage_->GetWallet(chain_, wallet_id, false, false, true);
  if (wallet.get_wallet_type() != WalletType::MINISCRIPT) {
    throw NunchukException(NunchukException::INVALID_WALLET_TYPE,
                           "Wallet is not a miniscript wallet!");
  }
  auto paths = Utils::GetAllSigningPaths(wallet.get_miniscript());
  std::vector<std::pair<SigningPath, Amount>> rs;
  for (auto&& path : paths) {
    auto txs = DraftConsolidateTransactions(wallet_id, fee_rate,
                                            seperate_address, true, path);
    Amount fee{0};
    for (auto&& tx : txs) fee += tx.get_fee();
    rs.push_back({path, fee});
  }
  return rs;
}

std::vector<Transaction> NunchukImpl::DraftConsolidateTransactions(
    const std::string& wallet_id, Amount fee_rate, bool seperate_address,
    bool use_script_path, const SigningPath& signing_path) {
  auto batches = PrepareConsolidate(wallet_id, seperate_address, false);
  std::vector<Transaction> rs;
  for (auto&& batch : batches) {
    try {
      rs.push_back(DraftTransaction(wallet_id, {{batch.address, batch.amount}},
                                    batch.inputs, fee_rate, true, {},
                                    use_script_path, signing_path));
    } catch (...) {
    }
  }
  return rs;
}

std::vector<Transaction> NunchukImpl::CreateConsolidateTransactions(
    const std::string& wallet_id, Amount fee_rate, bool seperate_address,
    bool use_script_path, const SigningPath& signing_path) {
  auto batches = PrepareConsolidate(wallet_id, seperate_address, true);
  std::vector<Transaction> rs;
  for (auto&& batch : batches) {
    try {
      rs.push_back(CreateTransaction(
          wallet_id, {{batch.address, batch.amount}}, {}, batch.inputs,
          fee_rate, true, {}, false, use_script_path, signing_path));
    } catch (...) {
    }
  }
  return rs;
}

Wallet NunchukImpl::CreateMiniscriptWallet(
    const std::string& name, const std::string& tmpl,
    const std::map<std::string, SingleSigner>& signers,
    AddressType address_type, const std::string& description,
    bool allow_used_signer, const std::string& decoy_pin) {
  std::string script;
  std::string error;
  bool is_taproot = address_type == AddressType::TAPROOT;
  std::vector<SingleSigner> used_signers{};
  std::map<std::string, SingleSigner> sanitized_signers{};
  for (auto&& signer : signers) {
    sanitized_signers[signer.first] =
        Utils::SanitizeSingleSigner(signer.second);
  }

  int keypath_m = 0;
  if (Utils::IsValidMiniscriptTemplate(tmpl, address_type)) {
    script = Utils::MiniscriptTemplateToMiniscript(tmpl, sanitized_signers);
  } else if (Utils::IsValidPolicy(tmpl)) {
    script = Utils::PolicyToMiniscript(tmpl, sanitized_signers, address_type);
  } else if (is_taproot && Utils::IsValidTapscriptTemplate(tmpl, error)) {
    std::vector<std::string> keypath;
    script =
        Utils::TapscriptTemplateToTapscript(tmpl, sanitized_signers, keypath);
    for (auto&& key : keypath) {
      if (!sanitized_signers.count(key)) {
        throw NunchukException(NunchukException::INVALID_PARAMETER,
                               "Invalid keypath");
      }
      used_signers.push_back(sanitized_signers.at(key));
      used_signers.back().set_name(key);
    }
    keypath_m = keypath.size();
  } else {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Invalid miniscript " + error);
  }

  for (auto&& key : sanitized_signers) {
    auto desc = key.second.get_descriptor();
    if (std::find_if(used_signers.begin(), used_signers.end(),
                     [&](const SingleSigner& signer) {
                       return signer.get_descriptor() == desc;
                     }) == used_signers.end()) {
      used_signers.push_back(key.second);
      used_signers.back().set_name(key.first);
    }
  }

  std::sort(used_signers.begin() + keypath_m, used_signers.end(),
            [](const SingleSigner& a, const SingleSigner& b) {
              return a.get_name() < b.get_name();
            });

  Wallet wallet(script, used_signers, address_type, keypath_m);
  wallet.set_name(name);
  wallet.set_description(description);
  wallet.set_create_date(std::time(0));
  return CreateWallet(wallet, allow_used_signer, decoy_pin);
}

bool NunchukImpl::RevealPreimage(const std::string& wallet_id,
                                 const std::string& tx_id,
                                 const std::vector<uint8_t>& hash,
                                 const std::vector<uint8_t>& preimage) {
  std::string psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  DLOG_F(INFO, "NunchukImpl::RevealPreimage(), psbt='%s'", psbt.c_str());
  std::string signed_psbt;
  // maybe we should get wallet miniscript and check hash type
  for (auto&& hashType :
       {PreimageHashType::SHA256, PreimageHashType::HASH256,
        PreimageHashType::HASH160, PreimageHashType::RIPEMD160}) {
    if (hash == Utils::HashPreimage(preimage, hashType)) {
      signed_psbt = Utils::RevealPreimage(psbt, hashType, hash, preimage);
      break;
    }
  }
  if (signed_psbt.empty()) return false;

  DLOG_F(INFO, "NunchukImpl::RevealPreimage(), signed_psbt='%s'",
         signed_psbt.c_str());
  storage_->UpdatePsbt(chain_, wallet_id, signed_psbt);
  storage_listener_();
  if (group_wallet_enable_ && group_service_.HasWallet(wallet_id)) {
    group_service_.UpdateTransaction(wallet_id, tx_id, signed_psbt);
  }
  return true;
}

std::vector<SingleSigner> NunchukImpl::GetTransactionSigners(
    const std::string& wallet_id, const std::string& tx_id) {
  auto wallet = GetWallet(wallet_id);
  auto tx = GetTransaction(wallet_id, tx_id);
  if (wallet.get_wallet_type() == WalletType::LIQUID) return tx.get_signed();
  if (!tx.get_psbt().empty()) return tx.get_signed();
  auto utxos = GetCoinsFromTxInputs(wallet_id, tx.get_inputs());
  return GetRawTxSigners(tx.get_raw(), utxos, wallet);
}

// Liquid wallet
Wallet NunchukImpl::CreateLiquidWallet(const std::string& mnemonic,
                                       const std::string& passphrase,
                                       bool need_backup, bool replace) {
  std::string seed = mnemonic.empty() ? Utils::GenerateMnemonic() : mnemonic;
  auto id = storage_->GetLiquidWalletId();
  auto key_name = GetDefaultName("USDT key", id);
  auto ss = CreateSoftwareSigner(
      key_name, seed, passphrase, [](int) { return true; }, false, replace);
  auto wallet_name = GetDefaultName("USDT wallet", id);
  WalletType wt = WalletType::LIQUID;
  AddressType at = AddressType::NATIVE_SEGWIT;
  auto signer = GetDefaultSignerFromMasterSigner(ss.get_id(), wt, at);
  auto wallet = CreateWallet(wallet_name, 1, 1, {signer}, at, wt);
  if (need_backup) {
    wallet.set_need_backup(true);
    storage_->UpdateWallet(chain_, wallet);
  }
  storage_->SetLiquidWalletId(id + 1);
  return wallet;
}

Wallet NunchukImpl::CreateLiquidWallet(const SingleSigner& signer) {
  if (signer.get_type() != SignerType::SOFTWARE) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Signer type not supported");
  }
  auto id = storage_->GetLiquidWalletId();
  auto wallet_name = GetDefaultName("USDT wallet", id);
  WalletType wt = WalletType::LIQUID;
  AddressType at = AddressType::NATIVE_SEGWIT;
  auto wallet = CreateWallet(wallet_name, 1, 1, {signer}, at, wt);
  storage_->SetLiquidWalletId(id + 1);
  return wallet;
}

std::map<AssetId, Amount> NunchukImpl::GetAddressAssets(
    const std::string& wallet_id, const std::string& address) {
  return storage_->GetAddressAssets(chain_, wallet_id, address);
}

Transaction NunchukImpl::CreateLiquidTransaction(
    const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, const std::string& memo, bool subtract_fee_from_amount) {
  if (fee_rate <= 0) fee_rate = EstimateFee();
  return storage_->CreateLiquidTransaction(chain_, wallet_id, outputs, fee_rate,
                                           memo, subtract_fee_from_amount);
}

Transaction NunchukImpl::DraftLiquidTransaction(
    const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, bool subtract_fee_from_amount) {
  if (fee_rate <= 0) fee_rate = EstimateFee();
  return storage_->DraftLiquidTransaction(chain_, wallet_id, outputs, fee_rate,
                                          subtract_fee_from_amount);
}

Amount NunchukImpl::EstimateFeeForLiquidTransaction(
    const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, bool subtract_fee_from_amount) {
  if (fee_rate <= 0) fee_rate = EstimateFee();
  return storage_->EstimateFeeForLiquidTransaction(
      chain_, wallet_id, outputs, fee_rate, subtract_fee_from_amount);
}

Transaction NunchukImpl::SignLiquidTransaction(const std::string& wallet_id,
                                               const std::string& tx_id,
                                               const Device& /*device*/) {
  // Liquid wallets are software-only; the SOFTWARE signer is already wired
  // via WallySigner inside the WalletDb, so `device` is unused.
  return storage_->SignLiquidTransaction(chain_, wallet_id, tx_id);
}

void NunchukImpl::AddSatochip(const std::string& xfp,
                              const std::string& raw_name) {
  if (!Utils::IsValidFingerPrint(xfp)) {
    throw NunchukException(
        NunchukException::INVALID_PARAMETER,
        "Key fingerprint must be exactly 8 hexadecimal characters.");
  }
  const auto id = to_lower_copy(xfp);
  const auto name = trim_copy(raw_name);
  storage_->CreateSatochipMasterSigner(chain_, name.empty() ? id : name,
                                       Device{"satochip", "satochip", id}, {},
                                       {});
  storage_listener_();
}

MasterSigner NunchukImpl::CreateSatochipMasterSigner(
    const CardBip32GetExtendedKeyFn& cardBip32GetExtendedKeyFn,
    const std::string& raw_name, std::function<bool(int)> progress,
    bool supports_taproot, bool supports_taproot_multisig) {
  const auto id = SatochipGetMasterFingerprint(cardBip32GetExtendedKeyFn);
  const auto name = trim_copy(raw_name);
  storage_->CreateSatochipMasterSigner(
      chain_, name.empty() ? id : name, Device{"satochip", "satochip", id},
      [&](const std::string& path) {
        return SatochipGetXpub(cardBip32GetExtendedKeyFn, path,
                               chain_ != Chain::MAIN, supports_taproot,
                               supports_taproot_multisig);
      },
      progress ? progress : [](int) { return true; },
      supports_taproot, supports_taproot_multisig);
  storage_listener_();
  return storage_->GetMasterSigner(chain_, id);
}

void NunchukImpl::CacheSatochipMasterSignerXPub(
    const CardBip32GetExtendedKeyFn& cardBip32GetExtendedKeyFn,
    const std::string& master_signer_id, std::function<bool(int)> progress,
    bool supports_taproot, bool supports_taproot_multisig) {
  const auto id = to_lower_copy(master_signer_id);
  if (storage_->GetMasterSigner(chain_, id).get_type() !=
      SignerType::SATOCHIP_NFC) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           "Expected a Satochip master signer.");
  }
  storage_->CacheMasterSignerXPub(
      chain_, id,
      [&](const std::string& path) {
        return SatochipGetXpub(cardBip32GetExtendedKeyFn, path,
                               chain_ != Chain::MAIN, supports_taproot,
                               supports_taproot_multisig);
      },
      progress ? progress : [](int) { return true; }, false,
      supports_taproot, supports_taproot_multisig);
  storage_listener_();
}

SingleSigner NunchukImpl::GetSignerFromSatochipMasterSigner(
    const CardBip32GetExtendedKeyFn& cardBip32GetExtendedKeyFn,
    const std::string& master_signer_id, const WalletType& wallet_type,
    const AddressType& address_type, int index,
    bool supports_taproot, bool supports_taproot_multisig) {
  return GetSignerFromSatochipMasterSigner(
      cardBip32GetExtendedKeyFn, master_signer_id,
      GetBip32Path(chain_, wallet_type, address_type, index), supports_taproot,
      supports_taproot_multisig);
}

SingleSigner NunchukImpl::GetSignerFromSatochipMasterSigner(
    const CardBip32GetExtendedKeyFn& cardBip32GetExtendedKeyFn,
    const std::string& master_signer_id, const std::string& path,
    bool supports_taproot, bool supports_taproot_multisig) {
  if (!Utils::IsValidDerivationPath(path)) {
    throw NunchukException(NunchukException::INVALID_BIP32_PATH,
                           strprintf("Invalid derivation path [%s].", path));
  }
  SatochipCheckXpubPath(path, supports_taproot, supports_taproot_multisig);
  const auto id = to_lower_copy(master_signer_id);
  if (storage_->GetMasterSigner(chain_, id).get_type() !=
      SignerType::SATOCHIP_NFC) {
    throw NunchukException(NunchukException::INVALID_SIGNER_TYPE,
                           "Expected a Satochip master signer.");
  }
  try {
    return storage_->GetSignerFromMasterSigner(chain_, id, path);
  } catch (NunchukException& ex) {
    if (ex.code() != NunchukException::RUN_OUT_OF_CACHED_XPUB) {
      throw;
    }
  }
  if (SatochipGetMasterFingerprint(cardBip32GetExtendedKeyFn) != id) {
    throw NunchukException(
        NunchukException::INVALID_PARAMETER,
        "Wrong Satochip card. Use the card for the selected key.");
  }
  auto xpub = SatochipGetXpub(cardBip32GetExtendedKeyFn, path,
                              chain_ != Chain::MAIN, supports_taproot,
                              supports_taproot_multisig);
  auto signer = storage_->AddSignerToMasterSigner(
      chain_, id,
      Utils::SanitizeSingleSigner(
          SingleSigner({}, xpub, {}, path, {0, 1}, id, std::time(nullptr))));
  storage_listener_();
  return signer;
}

std::string NunchukImpl::SignSatochipMessage(
    const CardBip32GetExtendedKeyFn& cardBip32GetExtendedKeyFn,
    const CardSignTransactionHashFn& cardSignTransactionHashFn,
    const SingleSigner& signer, const std::string& message) {
  return SatochipSignMessage(cardBip32GetExtendedKeyFn,
                             cardSignTransactionHashFn, signer, message);
}

std::string NunchukImpl::SignSatochipTransaction(
    const SatochipSignPsbtParams& params, const Wallet& wallet,
    const std::string& psbt) {
  std::string master_fingerprint =
      SatochipGetMasterFingerprint(params.cardBip32GetExtendedKeyFn);
  if (std::none_of(wallet.get_signers().begin(), wallet.get_signers().end(),
                   [&](const SingleSigner& signer) {
                     return master_fingerprint ==
                            signer.get_master_fingerprint();
                   })) {
    throw NunchukException(
        NunchukException::INVALID_PARAMETER,
        "Wrong Satochip card. Use a card associated with this wallet.");
  }
  auto local_db = storage_->GetLocalDb(chain_);
  auto save_sec_nonce = [&](const std::string& session_id,
                            const std::vector<unsigned char>& secnonce) {
    local_db.SetMuSig2SecNonce(*uint256::FromHex(session_id), HexStr(secnonce));
  };
  auto consume_sec_nonce = [&](const std::string& session_id)
      -> std::optional<std::vector<unsigned char>> {
    try {
      return ParseHex(
          local_db.GetMuSig2SecNonce(*uint256::FromHex(session_id)));
    } catch (StorageException& se) {
      if (se.code() == StorageException::NONCE_NOT_FOUND) {
        return std::nullopt;
      }
      throw;
    }
  };
  return SatochipSignPsbt(params, master_fingerprint, psbt, save_sec_nonce,
                          consume_sec_nonce, wallet);
}

Transaction NunchukImpl::SignSatochipTransaction(
    const SatochipSignPsbtParams& params, const std::string& wallet_id,
    const std::string& tx_id) {
  std::string psbt = storage_->GetPsbt(chain_, wallet_id, tx_id);
  if (psbt.empty()) {
    throw StorageException(StorageException::TX_NOT_FOUND, "Tx not found!");
  }
  auto wallet = GetWallet(wallet_id);
  std::string signed_psbt = SignSatochipTransaction(params, wallet, psbt);
  return ImportPsbt(wallet_id, signed_psbt);
}

std::unique_ptr<Nunchuk> MakeNunchuk(const AppSettings& appsettings,
                                     const std::string& passphrase) {
  return std::unique_ptr<NunchukImpl>(
      new NunchukImpl(appsettings, passphrase, ""));
}

std::unique_ptr<Nunchuk> MakeNunchukForAccount(const AppSettings& appsettings,
                                               const std::string& passphrase,
                                               const std::string& account) {
  return std::unique_ptr<NunchukImpl>(
      new NunchukImpl(appsettings, passphrase, account));
}

std::unique_ptr<Nunchuk> MakeNunchukForDecoyPin(const AppSettings& appsettings,
                                                const std::string& pin) {
  if (!Utils::IsExistingDecoyPin(appsettings.get_storage_path(), pin)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Decoy pin not found");
  }
  return std::unique_ptr<NunchukImpl>(
      new NunchukImpl(appsettings, "", "decoy-" + pin));
}

}  // namespace nunchuk
