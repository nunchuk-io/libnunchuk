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

#ifndef NUNCHUK_STORAGE_H
#define NUNCHUK_STORAGE_H

#include "primarydb.h"
#include "walletdb.h"
#include "signerdb.h"
#include "appstatedb.h"
#include "roomdb.h"
#include "tapprotocoldb.h"
#include "localdb.h"
#include "groupdb.h"

#include <filesystem>
#include <shared_mutex>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace nunchuk {

struct WalletBalances {
  Amount balance{0};
  Amount unconfirmed_balance{0};
  std::map<AssetId, Amount> asset_balances;
};

class NunchukStorage {
 public:
  static std::shared_ptr<NunchukStorage> get(const std::string &account);

  NunchukStorage(const std::string &account);
  void Init(const std::string &datadir, const std::string &passphrase = "");
  // Move guest wallets, signers, and chain databases into `account`.
  // primary and local stay in the base directory. An account with no
  // wallet or signer yet is replaced. `keep` copies the files and leaves
  // the guest copies in place. A journal resumes an interrupted migration
  // on the next Init or call, in the mode it started with.
  void MigrateGuestToAccount(const std::string &account, bool keep = false);
  void MaybeMigrate(Chain chain);
  bool WriteFile(const std::string &file_path, const std::string &value);
  std::string LoadFile(const std::string &file_path);
  bool ExportWallet(Chain chain, const std::string &wallet_id,
                    const std::string &file_path, ExportFormat format);
  std::string GetWalletExportData(Chain chain, const std::string &wallet_id,
                                  ExportFormat format);
  std::string ImportWalletDb(Chain chain, const std::string &file_path);
  void SetPassphrase(Chain chain, const std::string &new_passphrase);
  void SetInternalEncryptKey(const std::vector<uint8_t> &key);
  void SetRecoveryMode(bool value);
  Wallet CreateWallet(Chain chain, const Wallet &wallet);
  std::string CreateMasterSigner(Chain chain, const std::string &name,
                                 const Device &device,
                                 const std::string &mnemonic = {});
  std::string CreateSatochipMasterSigner(
      Chain chain, const std::string &name, const Device &device,
      std::function<std::string(std::string)> getxpub,
      std::function<bool(int)> progress,
      bool supports_taproot = false, bool supports_taproot_multisig = false);
  std::string CreateMasterSignerFromMasterXprv(
      Chain chain, const std::string &name, const Device &device,
      const std::string &master_xprv = {});
  SingleSigner CreateSingleSigner(Chain chain, const std::string &name,
                                  const std::string &xpub,
                                  const std::string &public_key,
                                  const std::string &derivation_path,
                                  const std::string &master_fingerprint,
                                  SignerType signer_type = SignerType::AIRGAP,
                                  std::vector<SignerTag> tags = {},
                                  bool replace = false);
  SingleSigner GetSignerFromMasterSigner(Chain chain,
                                         const std::string &mastersigner_id,
                                         const WalletType &wallet_type,
                                         const AddressType &address_type,
                                         int index);
  SingleSigner GetSignerFromMasterSigner(Chain chain,
                                         const std::string &mastersigner_id,
                                         const std::string &path);
  SingleSigner AddSignerToMasterSigner(Chain chain,
                                       const std::string &mastersigner_id,
                                       const SingleSigner &signer);

  std::vector<std::string> ListWallets(Chain chain);
  // When liquid is true, returns Liquid wallets only; otherwise Bitcoin wallets.
  std::vector<std::string> ListRecentlyUsedWallets(Chain chain, bool liquid);
  std::vector<std::string> ListMasterSigners(Chain chain);

  Wallet GetWallet(Chain chain, const std::string &id,
                   bool create_signers_if_not_exist = false,
                   bool fill_extra = true, bool skip_balance = false);
  bool IsSupportLiquid(Chain chain, const std::string &wallet_id);
  // Liquid only: shared WallySigner injected when opening the wallet DB
  // (mnemonic from the wallet's primary software signer). Null if not Liquid,
  // signer unavailable, or injection failed.
  std::shared_ptr<wally::WallySigner> GetWallySignerForWallet(
      Chain chain, const std::string &wallet_id);
  bool HasWallet(Chain chain, const std::string &wallet_id);
  MasterSigner GetMasterSigner(Chain chain, const std::string &id);
  SoftwareSigner GetSoftwareSigner(Chain chain, const std::string &id);
  std::string GetMnemonic(Chain chain, const std::string &id,
                          const std::string passphrase);
  std::string GetMasterXprv(Chain chain, const std::string &id);
  int GetHotWalletId();
  bool SetHotWalletId(int value);
  int GetLiquidWalletId();
  bool SetLiquidWalletId(int value);
  bool HasSigner(Chain chain, const std::string &signer_id);
  bool HasSigner(Chain chain, const SingleSigner &signer);

  bool UpdateWallet(Chain chain, const Wallet &wallet);
  std::string GetLedgerWalletHmac(Chain chain,
                                  const std::string &wallet_id);
  bool SetLedgerWalletHmac(Chain chain, const std::string &wallet_id,
                           const std::string &hmac);
  bool UpdateMasterSigner(Chain chain, const MasterSigner &mastersigner);

  bool DeleteWallet(Chain chain, const std::string &id);
  bool DeleteMasterSigner(Chain chain, const std::string &id);

  std::vector<SingleSigner> GetSignersFromMasterSigner(
      Chain chain, const std::string &mastersigner_id);
  std::vector<SingleSigner> GetSignerXpubs(Chain chain,
                                           const std::string &signer_id);
  void CacheMasterSignerXPub(Chain chain, const std::string &mastersigner_id,
                             std::function<std::string(std::string)> getxpub,
                             std::function<bool(int)> progress, bool first,
                             bool satochip_supports_taproot = false,
                             bool satochip_supports_taproot_multisig = false);
  bool CacheDefaultMasterSignerXpub(
      Chain chain, const std::string &mastersigner_id,
      std::function<std::string(std::string)> getxpub,
      std::function<bool(int)> progress);

  int GetCurrentIndexFromMasterSigner(Chain chain,
                                      const std::string &mastersigner_id,
                                      const WalletType &wallet_type,
                                      const AddressType &address_type);
  int GetLastUsedIndexFromMasterSigner(Chain chain,
                                       const std::string &mastersigner_id,
                                       const WalletType &wallet_type,
                                       const AddressType &address_type);
  int GetCachedIndexFromMasterSigner(Chain chain,
                                     const std::string &mastersigner_id,
                                     const WalletType &wallet_type,
                                     const AddressType &address_type);
  std::string GetMasterSignerXPub(Chain chain,
                                  const std::string &mastersigner_id,
                                  const std::string &path);
  bool SetHealthCheckSuccess(Chain chain, const std::string &mastersigner_id);
  bool SetHealthCheckSuccess(Chain chain, const SingleSigner &signer);
  bool AddAddress(Chain chain, const std::string &wallet_id,
                  const std::string &address, int index, bool internal);
  std::vector<std::string> GetAddresses(Chain chain,
                                        const std::string &wallet_id, bool used,
                                        bool internal);
  std::vector<std::string> GetAllAddresses(Chain chain,
                                           const std::string &wallet_id);
  int GetCurrentAddressIndex(Chain chain, const std::string &wallet_id,
                             bool internal);
  Transaction InsertTransaction(Chain chain, const std::string &wallet_id,
                                const std::string &raw_tx, int height,
                                time_t blocktime, Amount fee = 0,
                                const std::string &memo = {},
                                int change_pos = -1);
  std::vector<Transaction> GetTransactions(Chain chain,
                                           const std::string &wallet_id,
                                           int count, int skip);
  std::vector<Transaction> GetTransactions(Chain chain,
                                           const std::string &wallet_id,
                                           TransactionStatus status,
                                           bool is_receive);
  std::vector<UnspentOutput> GetUtxos(Chain chain, const std::string &wallet_id,
                                      bool include_spent = false);
  Transaction GetTransaction(Chain chain, const std::string &wallet_id,
                             const std::string &tx_id);
  bool UpdateTransaction(Chain chain, const std::string &wallet_id,
                         const std::string &raw_tx, int height,
                         time_t blocktime, const std::string &reject_msg = {});
  bool UpdateTransactionMemo(Chain chain, const std::string &wallet_id,
                             const std::string &tx_id, const std::string &memo);
  bool UpdateTransactionSchedule(Chain chain, const std::string &wallet_id,
                                 const std::string &tx_id, time_t value);
  bool DeleteTransaction(Chain chain, const std::string &wallet_id,
                         const std::string &tx_id);
  Transaction CreatePsbt(Chain chain, const std::string &wallet_id,
                         const std::string &psbt, Amount fee = 0,
                         const std::string &memo = {}, int change_pos = -1,
                         const std::map<std::string, Amount> &outputs = {},
                         Amount fee_rate = -1,
                         bool subtract_fee_from_amount = false,
                         const std::string &replace_tx = {});
  Transaction CreateLiquidTransaction(
      Chain chain, const std::string &wallet_id,
      const std::map<AssetId, std::map<std::string, Amount>> &outputs,
      Amount fee_rate, const std::string &memo,
      bool subtract_fee_from_amount = false);
  Transaction DraftLiquidTransaction(
      Chain chain, const std::string &wallet_id,
      const std::map<AssetId, std::map<std::string, Amount>> &outputs,
      Amount fee_rate, bool subtract_fee_from_amount = false);
  Amount EstimateFeeForLiquidTransaction(
      Chain chain, const std::string &wallet_id,
      const std::map<AssetId, std::map<std::string, Amount>> &outputs,
      Amount fee_rate, bool subtract_fee_from_amount = false);
  Transaction SignLiquidTransaction(Chain chain, const std::string &wallet_id,
                                    const std::string &tx_id);
  bool UpdatePsbt(Chain chain, const std::string &wallet_id,
                  const std::string &psbt);
  bool UpdatePsbtTxId(Chain chain, const std::string &wallet_id,
                      const std::string &old_id, const std::string &new_id);
  bool ReplaceTxId(Chain chain, const std::string &wallet_id,
                   const std::string &old_id, const std::string &new_id);
  std::string GetPsbt(Chain chain, const std::string &wallet_id,
                      const std::string &tx_id);
  std::pair<std::string, bool> GetPsbtOrRawTx(Chain chain,
                                              const std::string &wallet_id,
                                              const std::string &tx_id);
  void SaveSilentPaymentMapping(Chain chain, const std::string &wallet_id,
                                const std::string &derived_addr,
                                const std::string &sp_addr);
  std::string GetSilentPaymentAddress(Chain chain,
                                      const std::string &wallet_id,
                                      const std::string &derived_addr);
  bool SetUtxos(Chain chain, const std::string &wallet_id,
                const std::string &address, const std::string &utxo);
  WalletBalances GetBalances(Chain chain, const std::string &wallet_id);
  std::string FillPsbt(Chain chain, const std::string &wallet_id,
                       const std::string &psbt);

  int GetChainTip(Chain chain, bool liquid);
  bool SetChainTip(Chain chain, int height, bool liquid);
  std::string GetSelectedWallet(Chain chain);
  bool SetSelectedWallet(Chain chain, const std::string &wallet_id);
  std::string GetBitBoxPairingData(Chain chain);
  bool SetBitBoxPairingData(Chain chain, const std::string &value);

  SingleSigner GetRemoteSigner(Chain chain, const std::string &xfp,
                               const std::string &path);
  std::vector<SingleSigner> GetRemoteSigners(Chain chain,
                                             const std::string &xfp);
  std::vector<SingleSigner> GetRemoteSigners(Chain chain);
  bool UpdateRemoteSignerType(Chain chain, const SingleSigner &remotesigner,
                              SignerType signer_type);
  bool DeleteRemoteSigner(Chain chain, const std::string &master_fingerprint,
                          const std::string &derivation_path);
  bool UpdateRemoteSigner(Chain chain, const SingleSigner &remotesigner);
  bool IsMasterSigner(Chain chain, const std::string &id);
  std::pair<int, bool> GetAddressIndex(Chain chain,
                                       const std::string &wallet_id,
                                       const std::string &address);
  Amount GetAddressBalance(Chain chain, const std::string &wallet_id,
                           const std::string &address);
  std::map<AssetId, Amount> GetAddressAssets(Chain chain,
                                             const std::string &wallet_id,
                                             const std::string &address);
  bool MarkAddressAsUsed(Chain chain, const std::string &wallet_id,
                         const std::string &address);
  std::string GetAddressStatus(Chain chain, const std::string &wallet_id,
                               const std::string &address);
  std::string GetMultisigConfig(Chain chain, const std::string &wallet_id);
  void SendSignerPassphrase(Chain chain, const std::string &mastersigner_id,
                            const std::string &passphrase);
  void ClearSignerPassphrase(Chain chain, const std::string &mastersigner_id);
  bool IsValidSignerPassphrase(Chain chain, const std::string &mastersigner_id,
                               const std::string &passphrase);
  bool HasSignerMnemonic(Chain chain, const std::string &signer_id);
  bool HasSignerMasterXprv(Chain chain, const std::string &signer_id);
  NunchukRoomDb GetRoomDb(Chain chain);
  std::string ExportBackup();
  bool SyncWithBackup(const std::string &data,
                      std::function<bool(int)> progress);
  time_t GetLastSyncTs();
  time_t GetLastExportTs();

  std::vector<PrimaryKey> GetPrimaryKeys(Chain chain);
  bool AddPrimaryKey(Chain chain, const PrimaryKey &key);
  bool RemovePrimaryKey(Chain chain, const std::string &account);

  bool AddTapsigner(Chain chain, const TapsignerStatus &status);
  TapsignerStatus GetTapsignerStatusFromCardIdent(
      Chain chain, const std::string &card_ident);
  TapsignerStatus GetTapsignerStatusFromMasterSigner(
      Chain chain, const std::string &master_signer_id);
  bool DeleteTapsigner(Chain chain, const std::string &master_signer_id);
  void ForceRefresh(Chain chain, const std::string &wallet_id);

  // Coin control
  bool UpdateCoinMemo(Chain chain, const std::string &wallet_id,
                      const std::string &tx_id, int vout,
                      const std::string &memo);
  bool LockCoin(Chain chain, const std::string &wallet_id,
                const std::string &tx_id, int vout);
  bool UnlockCoin(Chain chain, const std::string &wallet_id,
                  const std::string &tx_id, int vout);

  CoinTag CreateCoinTag(Chain chain, const std::string &wallet_id,
                        const std::string &name, const std::string &color);
  std::vector<CoinTag> GetCoinTags(Chain chain, const std::string &wallet_id);
  bool UpdateCoinTag(Chain chain, const std::string &wallet_id,
                     const CoinTag &tag);
  bool DeleteCoinTag(Chain chain, const std::string &wallet_id, int tag_id);
  bool AddToCoinTag(Chain chain, const std::string &wallet_id, int tag_id,
                    const std::string &tx_id, int vout);
  bool RemoveFromCoinTag(Chain chain, const std::string &wallet_id, int tag_id,
                         const std::string &tx_id, int vout);
  std::vector<UnspentOutput> GetCoinByTag(Chain chain,
                                          const std::string &wallet_id,
                                          int tag_id);

  CoinCollection CreateCoinCollection(Chain chain, const std::string &wallet_id,
                                      const std::string &name);
  std::vector<CoinCollection> GetCoinCollections(Chain chain,
                                                 const std::string &wallet_id);
  bool UpdateCoinCollection(Chain chain, const std::string &wallet_id,
                            const CoinCollection &collection,
                            bool apply_to_existing_coins);
  bool DeleteCoinCollection(Chain chain, const std::string &wallet_id,
                            int collection_id);
  bool AddToCoinCollection(Chain chain, const std::string &wallet_id,
                           int collection_id, const std::string &tx_id,
                           int vout);
  bool RemoveFromCoinCollection(Chain chain, const std::string &wallet_id,
                                int collection_id, const std::string &tx_id,
                                int vout);
  std::vector<UnspentOutput> GetCoinInCollection(Chain chain,
                                                 const std::string &wallet_id,
                                                 int collection_id);
  std::string ExportCoinControlData(Chain chain, const std::string &wallet_id);
  bool ImportCoinControlData(Chain chain, const std::string &wallet_id,
                             const std::string &data, bool force, bool merge);
  std::string ExportBIP329(Chain chain, const std::string &wallet_id);
  void ImportBIP329(Chain chain, const std::string &wallet_id,
                    const std::string &data);

  bool IsMyAddress(Chain chain, const std::string &wallet_id,
                   const std::string &address);
  std::string GetAddressPath(Chain chain, const std::string &wallet_id,
                             const std::string &address);
  std::string GetAddressPath(Chain chain, const std::string &wallet_id,
                             const std::string &address,
                             const SingleSigner &signer);
  std::vector<std::vector<UnspentOutput>> GetAncestry(
      Chain chain, const std::string &wallet_id, const std::string &tx_id,
      int vout);

  Transaction ImportDummyTx(Chain chain, const std::string &wallet_id,
                            const std::string &id, const std::string &body,
                            const std::vector<std::string> &tokens);
  RequestTokens SaveDummyTxRequestToken(Chain chain,
                                        const std::string &wallet_id,
                                        const std::string &id,
                                        const std::string &token);
  bool DeleteDummyTx(Chain chain, const std::string &wallet_id,
                     const std::string &id);
  RequestTokens GetDummyTxRequestToken(Chain chain,
                                       const std::string &wallet_id,
                                       const std::string &id);
  std::map<std::string, Transaction> GetDummyTxs(Chain chain,
                                                 const std::string &wallet_id);
  Transaction GetDummyTx(Chain chain, const std::string &wallet_id,
                         const std::string &id);
  NunchukLocalDb GetLocalDb(Chain chain);

  bool NewDecoyPin(const std::string &pin);
  bool IsExistingDecoyPin(const std::string &pin);
  bool ChangeDecoyPin(const std::string &old_pin, const std::string &new_pin);
  std::vector<std::string> ListDecoyPin();
  Wallet CreateDecoyWallet(Chain chain, const Wallet &wallet,
                           const std::string &pin);

  std::pair<std::string, std::string> GetGroupDeviceInfo(Chain chain);
  bool SetGroupDeviceInfo(Chain chain, const std::string &token,
                          const std::string &uid);
  std::pair<std::string, std::string> GetGroupEphemeralKey(Chain chain);
  bool SetGroupEphemeralKey(Chain chain, const std::string &pub,
                            const std::string &priv);
  std::vector<std::string> GetGroupSandboxIds(Chain chain);
  std::vector<std::string> AddGroupSandboxId(Chain chain,
                                             const std::string &id);
  std::vector<std::string> RemoveGroupSandboxId(Chain chain,
                                                const std::string &id);
  std::vector<std::string> GetGroupWalletIds(Chain chain);
  std::vector<std::string> AddGroupWalletId(Chain chain, const std::string &id);
  std::vector<std::string> RemoveGroupWalletId(Chain chain,
                                               const std::string &id);
  std::vector<std::string> GetDeprecatedGroupWalletIds(Chain chain);
  std::vector<std::string> AddDeprecatedGroupWalletId(Chain chain,
                                                      const std::string &id);
  std::vector<std::string> RemoveDeprecatedGroupWalletId(Chain chain,
                                                         const std::string &id);
  std::string GetLastEvent(Chain chain, const std::string &wallet_id);
  void SetReadEvent(Chain chain, const std::string &wallet_id,
                    const std::string &event_id);
  std::map<std::string, int> GetGroupReplaceStatus(Chain chain);
  bool SetGroupReplaceStatus(Chain chain, const std::string &group_id,
                             bool status);

  SingleSigner GetTrueSigner0(Chain chain, const SingleSigner &signer,
                              bool create_if_not_exist) const;

 private:
  static std::map<std::string, std::shared_ptr<NunchukStorage>> instances_;
  static std::shared_mutex access_;

  NunchukWalletDb GetWalletDb(Chain chain, const std::string &id);
  // Return WalletDb with WallySigner injected if WalletType is LIQUID
  NunchukWalletDb GetLiquidSupportedWalletDb(Chain chain,
                                             const std::string &id);
  NunchukSignerDb GetSignerDb(Chain chain, const std::string &id);
  void CacheMasterSignerXPub0(Chain chain, NunchukSignerDb &signer_db,
                              std::function<std::string(std::string)> getxpub,
                              std::function<bool(int)> progress, bool first,
                              bool satochip_supports_taproot = false,
                              bool satochip_supports_taproot_multisig = false);
  NunchukAppStateDb GetAppStateDb(Chain chain);
  NunchukPrimaryDb GetPrimaryDb(Chain chain);
  NunchukGroupDb GetGroupDb(Chain chain);
  NunchukTapprotocolDb GetTaprotocolDb(Chain chain,
                                       const std::filesystem::path &dir = {});
  std::filesystem::path ChainStr(Chain chain) const;
  std::filesystem::path GetWalletDir(Chain chain, std::string id) const;
  std::filesystem::path GetSignerDir(Chain chain, std::string id) const;
  std::filesystem::path GetAppStateDir(Chain chain) const;
  std::filesystem::path GetPrimaryDir(Chain chain) const;
  std::filesystem::path GetLocalDir(Chain chain) const;
  std::filesystem::path GetRoomDir(Chain chain) const;
  std::filesystem::path GetGroupDir(Chain chain) const;
  std::filesystem::path GetTapprotocolDir(
      Chain chain, const std::filesystem::path &dir = {}) const;
  std::filesystem::path GetDefaultDataDir() const;
  Wallet CreateWallet0(Chain chain, const Wallet &wallet);
  std::vector<std::string> ListWallets0(Chain chain);
  std::vector<std::string> ListMasterSigners0(Chain chain);
  SoftwareSigner GetSoftwareSigner0(Chain chain, const std::string &id);
  std::vector<UnspentOutput> GetUtxos0(Chain chain,
                                       const std::string &wallet_id,
                                       bool include_spent = false);
  void InitDataDir(const std::filesystem::path &dir);
  // Caller holds the unique storage lock.
  void ResumeGuestMigration();
  void RunGuestMigration(const std::string &hash, bool keep);
  std::filesystem::path GetDecoyPath(const std::string &pin) const;
  std::filesystem::path GetWalletDir0(const std::filesystem::path &dir,
                                      Chain chain, std::string id) const;
  std::filesystem::path GetSignerDir0(const std::filesystem::path &dir,
                                      Chain chain, std::string id) const;

  std::filesystem::path basedatadir_;
  std::filesystem::path datadir_;
  std::string passphrase_;
  std::vector<uint8_t> internal_encrypt_key_;
  bool recovery_mode_{false};
  std::string account_;
  std::map<std::string, std::string> signer_passphrase_;
};

}  // namespace nunchuk

#endif  // NUNCHUK_STORAGE_H
