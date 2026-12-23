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

#include "storage.h"

#include <descriptor.h>
#include <key_io.h>
#include <util/strencodings.h>
#include <exception>
#include <utility>
#include <utils/bip32.hpp>
#include <utils/txutils.hpp>
#include <utils/json.hpp>
#include <utils/loguru.hpp>
#include <utils/bsms.hpp>
#include <utils/multisigconfig.hpp>
#include <utils/enumconverter.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/format.hpp>
#include <fstream>
#include <filesystem>
#include <mutex>
#include <set>
#include <sstream>
#include <cstring>
#include <algorithm>
#include <cctype>

#include <univalue.h>
#include <rpc/util.h>
#include <policy/policy.h>
#include <crypto/sha256.h>

#include <miniscript/timeline.h>

#ifdef _WIN32
#include <shlobj.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

using json = nlohmann::json;
namespace bfs = std::filesystem;
namespace ba = boost::algorithm;

namespace nunchuk {

std::map<std::string, std::shared_ptr<NunchukStorage>>
    NunchukStorage::instances_;
std::shared_mutex NunchukStorage::access_;

std::shared_ptr<NunchukStorage> NunchukStorage::get(const std::string& acc) {
  if (const auto it = instances_.find(acc); it != instances_.end()) {
    return it->second;
  }
  return instances_[acc] = std::make_shared<NunchukStorage>(acc);
}

bfs::path NunchukStorage::GetDefaultDataDir() const {
  // Windows: C:\Users\Username\AppData\Roaming\Nunchuk
  // Mac: ~/Library/Application Support/Nunchuk
  // Unix: ~/.nunchuk
#ifdef _WIN32
  // Windows
  WCHAR pszPath[MAX_PATH] = L"";
  if (SHGetSpecialFolderPathW(nullptr, pszPath, CSIDL_APPDATA, true)) {
    return bfs::path(pszPath) / "Nunchuk";
  }
  return bfs::path("Nunchuk");
#else
  bfs::path pathRet;
  char* pszHome = getenv("HOME");
  if (pszHome == nullptr || std::strlen(pszHome) == 0)
    pathRet = bfs::path("/");
  else
    pathRet = bfs::path(pszHome);
#ifdef __APPLE__
  // Mac
  return pathRet / "Library/Application Support/Nunchuk";
#else
  // Unix
  return pathRet / ".nunchuk";
#endif
#endif
}

bool NunchukStorage::WriteFile(const std::string& file_path,
                               const std::string& value) {
  const auto path = bfs::absolute(file_path);
  std::ofstream file(path, std::ios_base::binary);

  if (!file.is_open()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Can not open file");
  }

  const std::size_t sz = value.size();
  if (BOOST_UNLIKELY(sz > static_cast<boost::uintmax_t>(
                              (std::numeric_limits<std::streamsize>::max)()))) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "String size exceeds max write size");
  }

  if (!file.write(value.c_str(), static_cast<std::streamsize>(sz))) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Can not write file");
  }

  if (file.bad()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Can not write file");
  }

  return true;
}

std::string NunchukStorage::LoadFile(const std::string& file_path) {
  const auto path = bfs::absolute(file_path);
  std::ifstream file(path, std::ios_base::binary);
  if (!file.is_open()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Can not open file");
  }

  const boost::uintmax_t sz = bfs::file_size(path);
  if (BOOST_UNLIKELY(sz > static_cast<boost::uintmax_t>(
                              (std::numeric_limits<std::streamsize>::max)()))) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "File size exceeds max read size");
  }

  std::string value(static_cast<std::size_t>(sz), '\0');
  if (sz > 0u) {
    if (!file.read(&value[0], static_cast<std::streamsize>(sz))) {
      throw NunchukException(NunchukException::INVALID_PARAMETER,
                             "Can not read file");
    }
  }
  if (file.bad()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Can not read file");
  }
  return value;
}

bool NunchukStorage::ExportWallet(Chain chain, const std::string& wallet_id,
                                  const std::string& file_path,
                                  ExportFormat format) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto wallet_db = GetWalletDb(chain, wallet_id);
  auto wallet = wallet_db.GetWallet(true, true);
  switch (format) {
    case ExportFormat::COLDCARD:
      return WriteFile(file_path, ::GetMultisigConfig(wallet));
    case ExportFormat::DESCRIPTOR:
      return WriteFile(
          file_path,
          wallet.get_descriptor(DefaultDescriptorPath(wallet.get_signers())));
    case ExportFormat::BSMS:
      return WriteFile(file_path, GetDescriptorRecord(wallet));
    case ExportFormat::DB:
      if (passphrase_.empty()) {
        bfs::copy_file(GetWalletDir(chain, wallet_id), file_path);
      } else {
        wallet_db.DecryptDb(file_path);
      }
      return true;
    case ExportFormat::DESCRIPTOR_EXTERNAL_ALL:
      return WriteFile(file_path,
                       wallet.get_descriptor(DescriptorPath::EXTERNAL_ALL));
    case ExportFormat::DESCRIPTOR_EXTERNAL_INTERNAL:
      return WriteFile(
          file_path, wallet.get_descriptor(DescriptorPath::EXTERNAL_INTERNAL));
    case ExportFormat::COBO:
    case ExportFormat::CSV:
      break;
  }
  return false;
}

std::string NunchukStorage::GetWalletExportData(Chain chain,
                                                const std::string& wallet_id,
                                                ExportFormat format) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto wallet_db = GetWalletDb(chain, wallet_id);
  auto wallet = wallet_db.GetWallet(true, true);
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
  }
  return {};
}

std::string NunchukStorage::ImportWalletDb(Chain chain,
                                           const std::string& file_path) {
  std::unique_lock<std::shared_mutex> lock(access_);
   // we don't have this db's encryption key, so we open it in recovery mode
  auto wallet_db = NunchukWalletDb{chain, "", file_path, "", {}, true};
  Wallet wallet = wallet_db.GetWallet(true, true);
  if (wallet.get_id() != wallet_db.GetId()) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Invalid wallet id");
  }
  std::string id = wallet.get_id();
  auto wallet_file = GetWalletDir(chain, id);
  if (bfs::exists(wallet_file)) {
    throw StorageException(StorageException::WALLET_EXISTED,
                           strprintf("Wallet already exists! id = '%s'", id));
  }
  wallet_db.EncryptDb(wallet_file.string(), passphrase_);
  return id;
}

NunchukStorage::NunchukStorage(const std::string& acc) : account_(acc) {}

static const char* kMigrateJournalName = "migrate.json";
static const char* kMigrateMarkerName = "guest-migrated.json";
static const char* kMigrateStagingSuffix = ".migrating";
static const char* kGuestChains[] = {"mainnet", "testnet", "signet", "regtest"};
static const char* kGuestEntries[] = {"wallets", "signers", "state",
                                      "room",    "group",   "tap-protocol"};
static const char* kDbSidecars[] = {"-journal", "-wal", "-shm"};

static std::string Sha256Hex(const std::string& value) {
  CSHA256 hasher;
  if (!value.empty()) {
    hasher.Write(reinterpret_cast<const unsigned char*>(value.data()),
                 value.size());
  }
  uint256 hash;
  hasher.Finalize(hash.begin());
  return hash.GetHex();
}

static bool IsAccountHash(const std::string& hash) {
  return hash.size() == 64 &&
         std::all_of(hash.begin(), hash.end(), [](unsigned char c) {
           return std::isxdigit(c) != 0;
         });
}

static void ThrowFs(const std::string& action, const bfs::path& path,
                    const std::error_code& ec) {
  throw NunchukException(NunchukException::INVALID_STATE,
                         action + " " + path.string() + ": " + ec.message());
}

static void FsyncPath(const bfs::path& path, bool directory) {
#ifdef _WIN32
  const DWORD flags = directory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL;
  HANDLE handle = ::CreateFileW(
      path.wstring().c_str(), GENERIC_READ | GENERIC_WRITE,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, flags, nullptr);
  if (handle == INVALID_HANDLE_VALUE || ::FlushFileBuffers(handle) == 0) {
    if (handle != INVALID_HANDLE_VALUE) ::CloseHandle(handle);
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Failed to flush " + path.string());
  }
  ::CloseHandle(handle);
#else
  const int flags = directory ? (O_RDONLY | O_DIRECTORY) : O_RDONLY;
  const int fd = ::open(path.string().c_str(), flags);
  if (fd < 0) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Failed to open " + path.string());
  }
  const int rc = ::fsync(fd);
  ::close(fd);
  if (rc != 0) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Failed to fsync " + path.string());
  }
#endif
}

static void WriteAtomicJson(const bfs::path& dir, const char* name,
                            const json& value) {
  const bfs::path final_path = dir / name;
  const bfs::path tmp_path = dir / (std::string(name) + ".tmp");
  {
    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out) {
      throw NunchukException(NunchukException::INVALID_STATE,
                             "Can not write " + tmp_path.string());
    }
    out << value.dump();
    out.flush();
    if (!out) {
      throw NunchukException(NunchukException::INVALID_STATE,
                             "Can not write " + tmp_path.string());
    }
  }
  FsyncPath(tmp_path, false);
  std::error_code ec;
  bfs::rename(tmp_path, final_path, ec);
  if (ec) ThrowFs("rename", final_path, ec);
  FsyncPath(dir, true);
}

static json ReadJsonFile(const bfs::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Can not open " + path.string());
  }
  try {
    json value;
    in >> value;
    return value;
  } catch (const json::exception& e) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           std::string("Invalid migration record: ") + e.what());
  }
}

struct GuestMigrationRecord {
  std::string hash;
  bool keep{false};
};

static GuestMigrationRecord ReadMigrationRecord(const bfs::path& path) {
  const json value = ReadJsonFile(path);
  if (!value.is_object() || !value.contains("hash") ||
      !value["hash"].is_string() ||
      (value.contains("account") && !value["account"].is_string()) ||
      (value.contains("keep") && !value["keep"].is_boolean())) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Migration record is invalid: " + path.string());
  }
  GuestMigrationRecord record;
  record.hash = value["hash"].get<std::string>();
  record.keep = value.value("keep", false);
  if (!IsAccountHash(record.hash)) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Migration record is invalid: " + path.string());
  }
  // Older records stored the account id. Check it matches the hash, then
  // drop it. New records store only the hash.
  if (value.contains("account")) {
    const std::string account = value["account"].get<std::string>();
    if (!account.empty() &&
        Sha256Hex(ba::to_lower_copy(account)) != record.hash) {
      throw NunchukException(NunchukException::INVALID_FORMAT,
                             "Migration journal does not match the account");
    }
  }
  return record;
}

static std::vector<bfs::path> GuestMigrationEntries() {
  std::vector<bfs::path> entries;
  for (const char* chain : kGuestChains) {
    for (const char* name : kGuestEntries) {
      entries.emplace_back(bfs::path(chain) / name);
      for (const char* suffix : kDbSidecars) {
        entries.emplace_back(bfs::path(chain) / (std::string(name) + suffix));
      }
    }
  }
  return entries;
}

static bool HasUserData(const bfs::path& path) {
  std::error_code ec;
  if (!bfs::exists(path, ec)) {
    if (ec) ThrowFs("stat", path, ec);
    return false;
  }
  if (!bfs::is_directory(path, ec)) {
    if (ec) ThrowFs("stat", path, ec);
    return true;
  }
  bfs::recursive_directory_iterator it(
      path, bfs::directory_options::skip_permission_denied, ec);
  if (ec) ThrowFs("read", path, ec);
  const bfs::recursive_directory_iterator end;
  for (; it != end; it.increment(ec)) {
    if (ec) ThrowFs("read", path, ec);
    if (!it->is_directory(ec)) {
      if (ec) ThrowFs("stat", it->path(), ec);
      return true;
    }
  }
  return false;
}

static bool GuestHasData(const bfs::path& root,
                         const std::vector<bfs::path>& entries) {
  for (const auto& rel : entries) {
    if (HasUserData(root / rel)) return true;
  }
  return false;
}

// A new account can already contain an empty scaffold and a state database
// created the first time it is opened. Wallets and signers are the data we
// refuse to overwrite.
static bool HasWalletOrSignerData(const bfs::path& root) {
  for (const char* chain : kGuestChains) {
    if (HasUserData(root / chain / "wallets")) return true;
    if (HasUserData(root / chain / "signers")) return true;
  }
  return false;
}

static void ThrowMigrationConflict(const bfs::path& path) {
  throw NunchukException(NunchukException::INVALID_STATE,
                         "Migration conflict at " + path.string());
}

// `keep` copies the entry and leaves `src` in place. Otherwise the entry is
// renamed. A copied file appears only after its temp file is renamed, so a
// crash resumes from a complete file. A directory rename stays one syscall.
static void TransferStorageEntry(const bfs::path& src, const bfs::path& dst,
                                 bool keep) {
  std::error_code ec;
  const bool src_exists = bfs::exists(src, ec);
  if (ec) ThrowFs("stat", src, ec);
  const bool dst_exists = bfs::exists(dst, ec);
  if (ec) ThrowFs("stat", dst, ec);
  if (!src_exists) return;

  const bool src_dir = bfs::is_directory(src, ec);
  if (ec) ThrowFs("stat", src, ec);
  if (src_dir && bfs::is_empty(src, ec)) {
    if (ec) ThrowFs("read", src, ec);
    if (!keep) {
      bfs::remove(src, ec);
      if (ec) ThrowFs("remove", src, ec);
      FsyncPath(src.parent_path(), true);
      return;
    }
    bfs::create_directories(dst, ec);
    if (ec) ThrowFs("create", dst, ec);
    FsyncPath(dst, true);
    return;
  }
  if (ec) ThrowFs("read", src, ec);

  if (src_dir && keep) {
    if (dst_exists && !bfs::is_directory(dst, ec)) {
      if (ec) ThrowFs("stat", dst, ec);
      ThrowMigrationConflict(dst);
    }
    if (ec) ThrowFs("stat", dst, ec);
    bfs::create_directories(dst, ec);
    if (ec) ThrowFs("create", dst, ec);
    bfs::directory_iterator it(src, ec);
    if (ec) ThrowFs("read", src, ec);
    const bfs::directory_iterator end;
    for (; it != end; it.increment(ec)) {
      if (ec) ThrowFs("read", src, ec);
      TransferStorageEntry(it->path(), dst / it->path().filename(), true);
    }
    if (ec) ThrowFs("read", src, ec);
    FsyncPath(dst, true);
    return;
  }

  if (dst_exists) {
    const bool dst_dir = bfs::is_directory(dst, ec);
    if (ec) ThrowFs("stat", dst, ec);
    if (keep && !dst_dir) return;
    ThrowMigrationConflict(dst);
  }

  bfs::create_directories(dst.parent_path(), ec);
  if (ec) ThrowFs("create", dst.parent_path(), ec);
  if (!keep) {
    bfs::rename(src, dst, ec);
    if (ec) ThrowFs("rename", src, ec);
    FsyncPath(dst.parent_path(), true);
    if (src.parent_path() != dst.parent_path()) {
      FsyncPath(src.parent_path(), true);
    }
    return;
  }

  bfs::path tmp = dst;
  tmp += ".copy.tmp";
  if (bfs::exists(tmp, ec)) {
    bfs::remove(tmp, ec);
    if (ec) ThrowFs("remove", tmp, ec);
  } else if (ec) {
    ThrowFs("stat", tmp, ec);
  }
  if (!bfs::copy_file(src, tmp, bfs::copy_options::overwrite_existing)) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Failed to copy " + src.string());
  }
  FsyncPath(tmp, false);
  bfs::rename(tmp, dst, ec);
  if (ec) ThrowFs("rename", tmp, ec);
  FsyncPath(dst.parent_path(), true);
}

void NunchukStorage::Init(const std::string& datadir,
                          const std::string& passphrase) {
  bfs::path root;
  if (!datadir.empty()) {
    root = bfs::absolute(datadir);
    if (!bfs::is_directory(root)) {
      throw StorageException(StorageException::INVALID_DATADIR,
                             "Datadir is not directory!");
    }
  } else {
    root = GetDefaultDataDir();
  }

  std::unique_lock<std::shared_mutex> lock(access_);
  passphrase_ = passphrase;
  basedatadir_ = root;
  datadir_ = root;
  if (!account_.empty()) {
    datadir_ = basedatadir_ / Sha256Hex(ba::to_lower_copy(account_));
  }
  ResumeGuestMigration();
  InitDataDir(datadir_);
}

void NunchukStorage::MigrateGuestToAccount(const std::string& account,
                                           bool keep) {
  std::unique_lock<std::shared_mutex> lock(access_);
  if (!account_.empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Only guest storage can be migrated");
  }
  if (basedatadir_.empty() || !bfs::is_directory(basedatadir_)) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Storage is not initialized");
  }
  if (account.empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Account is empty");
  }

  const bfs::path journal = basedatadir_ / kMigrateJournalName;
  std::error_code ec;
  if (bfs::exists(journal, ec)) {
    if (ec) ThrowFs("stat", journal, ec);
    const GuestMigrationRecord pending = ReadMigrationRecord(journal);
    const std::string requested = Sha256Hex(ba::to_lower_copy(account));
    RunGuestMigration(pending.hash, pending.keep);
    if (pending.hash != requested) {
      throw NunchukException(
          NunchukException::INVALID_STATE,
          "An interrupted migration to another account was completed");
    }
    if (pending.keep != keep) {
      throw NunchukException(
          NunchukException::INVALID_STATE,
          "An interrupted migration was completed in a different mode");
    }
    return;
  }
  if (ec) ThrowFs("stat", journal, ec);

  const auto entries = GuestMigrationEntries();
  const bool guest_has_data = GuestHasData(basedatadir_, entries);
  const bfs::path marker = basedatadir_ / kMigrateMarkerName;
  if (bfs::exists(marker, ec)) {
    if (ec) ThrowFs("stat", marker, ec);
    const GuestMigrationRecord migrated = ReadMigrationRecord(marker);
    const std::string requested = Sha256Hex(ba::to_lower_copy(account));
    if (migrated.hash == requested &&
        (!guest_has_data || (migrated.keep && keep))) {
      return;
    }
    if (!guest_has_data) {
      throw NunchukException(
          NunchukException::INVALID_STATE,
          "Guest data was already migrated to another account");
    }
  } else if (ec) {
    ThrowFs("stat", marker, ec);
  }

  const std::string hash = Sha256Hex(ba::to_lower_copy(account));
  const bfs::path dest = basedatadir_ / hash;
  const bfs::path staging = basedatadir_ / (hash + kMigrateStagingSuffix);
  if (bfs::exists(dest / "decoy", ec)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Refusing to migrate into a decoy directory");
  }
  if (ec) ThrowFs("stat", dest / "decoy", ec);
  if (HasWalletOrSignerData(dest) || HasUserData(staging)) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Account storage already has data");
  }

  json record;
  record["hash"] = hash;
  record["keep"] = keep;
  WriteAtomicJson(basedatadir_, kMigrateJournalName, record);
  RunGuestMigration(hash, keep);
}

void NunchukStorage::ResumeGuestMigration() {
  const bfs::path journal = basedatadir_ / kMigrateJournalName;
  std::error_code ec;
  if (basedatadir_.empty() || !bfs::exists(journal, ec)) {
    if (ec) ThrowFs("stat", journal, ec);
    return;
  }
  const GuestMigrationRecord pending = ReadMigrationRecord(journal);
  DLOG_F(INFO, "Resuming guest migration to %s", pending.hash.c_str());
  RunGuestMigration(pending.hash, pending.keep);
}

void NunchukStorage::RunGuestMigration(const std::string& hash, bool keep) {
  if (!IsAccountHash(hash)) {
    throw NunchukException(NunchukException::INVALID_FORMAT,
                           "Migration journal does not match the account");
  }

  const auto entries = GuestMigrationEntries();
  const bfs::path dest = basedatadir_ / hash;
  const bfs::path staging = basedatadir_ / (hash + kMigrateStagingSuffix);
  const bfs::path journal = basedatadir_ / kMigrateJournalName;
  std::error_code ec;

  if (bfs::exists(dest / "decoy", ec)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Refusing to migrate into a decoy directory");
  }
  if (ec) ThrowFs("stat", dest / "decoy", ec);

  const bool staging_exists = bfs::exists(staging, ec);
  if (ec) ThrowFs("stat", staging, ec);
  const bool dest_exists = bfs::exists(dest, ec);
  if (ec) ThrowFs("stat", dest, ec);
  const bool guest_has_data = GuestHasData(basedatadir_, entries);
  const bool dest_has_wallets = HasWalletOrSignerData(dest);

  auto finish = [&]() {
    if (!keep) {
      for (const char* chain : kGuestChains) {
        const bfs::path chain_dir = basedatadir_ / chain;
        ec.clear();
        if (!bfs::is_directory(chain_dir, ec)) continue;
        bfs::create_directories(chain_dir / "wallets", ec);
        if (ec) ThrowFs("create", chain_dir / "wallets", ec);
        bfs::create_directories(chain_dir / "signers", ec);
        if (ec) ThrowFs("create", chain_dir / "signers", ec);
      }
    }
    json record;
    record["hash"] = hash;
    record["keep"] = keep;
    WriteAtomicJson(basedatadir_, kMigrateMarkerName, record);
    ec.clear();
    if (bfs::exists(journal, ec)) {
      bfs::remove(journal, ec);
      if (ec) ThrowFs("remove", journal, ec);
    } else if (ec) {
      ThrowFs("stat", journal, ec);
    }
    FsyncPath(basedatadir_, true);
    NunchukDb::ClearCache();
  };

  // Commit already renamed staging onto the account directory. A copy
  // leaves the guest tree in place, so guest data still being present is
  // the committed state for keep=true.
  if (!staging_exists && dest_exists && (dest_has_wallets || !guest_has_data) &&
      (keep || !guest_has_data)) {
    finish();
    return;
  }
  if (dest_has_wallets) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Account storage already has data");
  }
  if (dest_exists) {
    bfs::remove_all(dest, ec);
    if (ec) ThrowFs("remove", dest, ec);
    FsyncPath(basedatadir_, true);
  }

  bfs::create_directories(staging, ec);
  if (ec) ThrowFs("create", staging, ec);
  for (const auto& rel : entries) {
    TransferStorageEntry(basedatadir_ / rel, staging / rel, keep);
  }

  if (bfs::exists(dest, ec)) {
    throw NunchukException(NunchukException::INVALID_STATE,
                           "Account directory appeared during migration");
  }
  if (ec) ThrowFs("stat", dest, ec);
  bfs::rename(staging, dest, ec);
  if (ec) ThrowFs("rename", staging, ec);
  FsyncPath(basedatadir_, true);
  DLOG_F(INFO, "Migrated guest storage to %s", hash.c_str());
  finish();
}

static bfs::path rename_file_with_retry(const bfs::path& path) {
  bfs::path temp = path;
  temp += ".rename.tmp";

  const int MAX_RETRIES = 100;
  const int SLEEP_MS = 100;
  std::error_code ec;
  for (int i = 0; i < MAX_RETRIES; ++i) {
    bfs::rename(path, temp, ec);
    if (!ec) {
      return temp;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(SLEEP_MS));
  }
  throw std::runtime_error("Failed to rename file: " + path.string() + " - " +
                           ec.message());
}

static void safe_copy_file(const bfs::path& source,
                           const bfs::path& destination) {
  bfs::path temp = destination;
  temp += ".copy.tmp";
  if (bfs::copy_file(source, temp, bfs::copy_options::overwrite_existing)) {
    bfs::rename(temp, destination);
  } else {
    throw std::runtime_error("Failed to copy file: " + source.string());
  }
}

void NunchukStorage::SetPassphrase(Chain chain, const std::string& value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  if (value == passphrase_) {
    throw NunchukException(NunchukException::PASSPHRASE_ALREADY_USED,
                           "Passphrase used");
  }
  auto rekey = [&](const bfs::path& old_file, const std::string& id) {
    auto new_file = datadir_ / "tmp" / id;
    if (bfs::exists(new_file)) {
      bfs::remove(new_file);
    }
    {
      NunchukDb db{chain,
                   id,
                   old_file.string(),
                   passphrase_,
                   internal_encrypt_key_,
                   recovery_mode_};
      if (value.empty()) {
        db.DecryptDb(new_file.string());
      } else if (passphrase_.empty()) {
        db.EncryptDb(new_file.string(), value);
      } else {
        return db.ReKey(value);
      }
    }
#ifdef _WIN32
    // Workaround https://github.com/msys2/MSYS2-packages/issues/1937
    bfs::path temp = rename_file_with_retry(old_file);
    try {
      safe_copy_file(new_file, old_file);
    } catch (...) {
      bfs::rename(temp, old_file);
      throw;
    }
    bfs::remove(new_file);
    bfs::remove(temp);
#else
    safe_copy_file(new_file, old_file);
    bfs::remove(new_file);
#endif
  };

  auto wallets = ListWallets0(chain);
  for (auto&& wallet_id : wallets) {
    rekey(GetWalletDir(chain, wallet_id), wallet_id);
  }
  auto signers = ListMasterSigners0(chain);
  for (auto&& signer_id : signers) {
    rekey(GetSignerDir(chain, signer_id), signer_id);
  }
  rekey(GetRoomDir(chain), "matrix");
  passphrase_ = value;
}

void NunchukStorage::SetInternalEncryptKey(const std::vector<uint8_t>& key) {
  std::unique_lock<std::shared_mutex> lock(access_);
  internal_encrypt_key_ = key;
}

void NunchukStorage::SetRecoveryMode(bool value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  recovery_mode_ = value;
}

bfs::path NunchukStorage::ChainStr(Chain chain) const {
  switch (chain) {
    case Chain::MAIN:
      return "mainnet";
    case Chain::TESTNET:
      return "testnet";
    case Chain::REGTEST:
      return "regtest";
    case Chain::SIGNET:
      return "signet";
  }
  throw NunchukException(NunchukException::INVALID_CHAIN, "Invalid chain");
}

bfs::path NunchukStorage::GetWalletDir(Chain chain, std::string id) const {
  return GetWalletDir0(datadir_, chain, id);
}

bfs::path NunchukStorage::GetWalletDir0(const bfs::path& dir, Chain chain,
                                        std::string id) const {
  if (id.empty()) {
    throw StorageException(StorageException::WALLET_NOT_FOUND,
                           "Wallet id cannot be empty!");
  }
  return dir / ChainStr(chain) / "wallets" / id;
}

bfs::path NunchukStorage::GetSignerDir(Chain chain, std::string id) const {
  return GetSignerDir0(datadir_, chain, id);
}

bfs::path NunchukStorage::GetSignerDir0(const bfs::path& dir, Chain chain,
                                        std::string id) const {
  if (id.empty()) {
    throw StorageException(StorageException::SIGNER_NOT_FOUND,
                           "Signer id cannot be empty!");
  }
  std::string lowercase_id = ba::to_lower_copy(id);
  bfs::path path = dir;
  path /= ChainStr(chain);
  path /= "signers";
  path /= lowercase_id;
  return path;
}

bfs::path NunchukStorage::GetAppStateDir(Chain chain) const {
  return datadir_ / ChainStr(chain) / "state";
}

bfs::path NunchukStorage::GetPrimaryDir(Chain chain) const {
  return basedatadir_ / ChainStr(chain) / "primary";
}

bfs::path NunchukStorage::GetLocalDir(Chain chain) const {
  return basedatadir_ / ChainStr(chain) / "local";
}

bfs::path NunchukStorage::GetRoomDir(Chain chain) const {
  return datadir_ / ChainStr(chain) / "room";
}

bfs::path NunchukStorage::GetGroupDir(Chain chain) const {
  return datadir_ / ChainStr(chain) / "group";
}

bfs::path NunchukStorage::GetTapprotocolDir(Chain chain,
                                            const bfs::path& dir) const {
  if (dir.empty()) {
    return datadir_ / ChainStr(chain) / "tap-protocol";
  } else {
    return dir / ChainStr(chain) / "tap-protocol";
  }
}

NunchukWalletDb NunchukStorage::GetWalletDb(Chain chain,
                                            const std::string& id) {
  bfs::path db_file = GetWalletDir(chain, id);
  if (!bfs::exists(db_file)) {
    throw StorageException(StorageException::WALLET_NOT_FOUND,
                           strprintf("Wallet doesn't exist! id = '%s'", id));
  }
  NunchukWalletDb wallet_db{
      chain,         id, db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
  // For Liquid wallets, eagerly inject the WallySigner so that every
  // walletdb-touching method (address derivation, transaction parsing, ...)
  // has access to it. Best-effort: skip silently if the signer DB isn't
  // available yet (e.g. orphaned wallet, recovery flow).
  if (wallet_db.IsSupportLiquid()) {
    auto signers = wallet_db.GetSigners();
    if (!signers.empty()) {
      try {
        const std::string mid =
            ba::to_lower_copy(signers.front().get_master_fingerprint());
        auto signer_db = GetSignerDb(chain, mid);
        std::string signer_passphrase =
            signer_passphrase_.count(mid) ? signer_passphrase_.at(mid) : "";
        auto wally_signer = signer_db.GetWallySigner(signer_passphrase);
        wallet_db.SetWallySigner(
            std::make_shared<wally::WallySigner>(std::move(wally_signer)));
      } catch (...) {
        // Leave wally_signer_ unset; downstream Liquid-aware code paths will
        // throw if they truly need it.
      }
    }
  }
  return wallet_db;
}

NunchukWalletDb NunchukStorage::GetLiquidSupportedWalletDb(
    Chain chain, const std::string& id) {
  bfs::path db_file = GetWalletDir(chain, id);
  if (!bfs::exists(db_file)) {
    throw StorageException(StorageException::WALLET_NOT_FOUND,
                           strprintf("Wallet doesn't exist! id = '%s'", id));
  }
  NunchukWalletDb wallet_db{
      chain,         id, db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
  if (wallet_db.IsSupportLiquid()) {
    auto signers = wallet_db.GetSigners();
    if (!signers.empty()) {
      const std::string mid =
          ba::to_lower_copy(signers.front().get_master_fingerprint());
      auto signer_db = GetSignerDb(chain, mid);
      std::string signer_passphrase =
          signer_passphrase_.count(mid) ? signer_passphrase_.at(mid) : "";
      auto wally_signer = signer_db.GetWallySigner(signer_passphrase);
      wallet_db.SetWallySigner(
          std::make_shared<wally::WallySigner>(std::move(wally_signer)));
    }
  }
  return wallet_db;
}

NunchukSignerDb NunchukStorage::GetSignerDb(Chain chain,
                                            const std::string& id) {
  bfs::path db_file = GetSignerDir(chain, id);
  if (!bfs::exists(db_file)) {
    throw StorageException(StorageException::MASTERSIGNER_NOT_FOUND,
                           strprintf("Key doesn't exist! id = '%s'", id));
  }
  return NunchukSignerDb{
      chain,         id, db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
}

NunchukAppStateDb NunchukStorage::GetAppStateDb(Chain chain) {
  bfs::path db_file = GetAppStateDir(chain);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukAppStateDb{
      chain, "", db_file.string(), "", internal_encrypt_key_, recovery_mode_};
  if (is_new) db.Init();
  return db;
}

NunchukPrimaryDb NunchukStorage::GetPrimaryDb(Chain chain) {
  bfs::path db_file = GetPrimaryDir(chain);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukPrimaryDb{
      chain, "", db_file.string(), "", internal_encrypt_key_, recovery_mode_};
  db.Init();
  return db;
}

NunchukLocalDb NunchukStorage::GetLocalDb(Chain chain) {
  bfs::path db_file = GetLocalDir(chain);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukLocalDb{
      chain, "", db_file.string(), "", internal_encrypt_key_, recovery_mode_};
  db.Init();
  return db;
}

NunchukGroupDb NunchukStorage::GetGroupDb(Chain chain) {
  bfs::path db_file = GetGroupDir(chain);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukGroupDb{
      chain, "", db_file.string(), "", internal_encrypt_key_, recovery_mode_};
  db.Init();
  return db;
}

NunchukTapprotocolDb NunchukStorage::GetTaprotocolDb(Chain chain,
                                                     const bfs::path& dir) {
  bfs::path db_file = GetTapprotocolDir(chain, dir);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukTapprotocolDb{
      chain, "", db_file.string(), "", internal_encrypt_key_, recovery_mode_};
  if (is_new) db.Init();
  return db;
}

NunchukRoomDb NunchukStorage::GetRoomDb(Chain chain) {
  bfs::path db_file = GetRoomDir(chain);
  bool is_new = !bfs::exists(db_file);
  auto db = NunchukRoomDb{
      chain,         "", db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
  if (is_new) db.Init();
  return db;
}

Wallet NunchukStorage::CreateWallet(Chain chain, const Wallet& wallet) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return CreateWallet0(chain, wallet);
}

Wallet NunchukStorage::CreateWallet0(Chain chain, const Wallet& wallet) {
  const AddressType at = wallet.get_address_type();
  const WalletType wt = wallet.get_wallet_type();

  const auto save_true_signer = [&](SingleSigner signer) {
    const std::string master_id = signer.get_master_fingerprint();
    NunchukSignerDb signer_db{chain,
                              master_id,
                              GetSignerDir(chain, master_id).string(),
                              passphrase_,
                              internal_encrypt_key_,
                              recovery_mode_};

    if (signer_db.IsMaster() && !signer.get_xpub().empty()) {
      int index = GetIndexFromPath(wt, at, signer.get_derivation_path());
      if (FormalizePath(GetBip32Path(chain, wt, at, index)) ==
          FormalizePath(signer.get_derivation_path())) {
        signer_db.AddXPub(wt, at, index, signer.get_xpub());
        signer_db.UseIndex(wt, at, index, true);
      } else {
        // custom derivation path
        signer_db.AddXPub(signer.get_derivation_path(), signer.get_xpub(),
                          "custom");
      }
      return signer;
    }

    try {
      signer_db.GetRemoteSigner(signer.get_derivation_path());
      signer_db.UseRemote(signer.get_derivation_path());
    } catch (StorageException& se) {
      if (se.code() != StorageException::SIGNER_NOT_FOUND) throw;
      // Import/Recover wallet, signers may not exist => we create as UNKNOWN
      // signers to hide on Key Manager, except for COLDCARD_NFC and PORTAL_NFC
      // signers, make them visible to able to sign transaction
      if (signer.get_type() != SignerType::COLDCARD_NFC &&
          signer.get_type() != SignerType::PORTAL_NFC &&
          signer.get_type() != SignerType::SERVER &&
          signer.get_type() != SignerType::PLATFORM) {
        signer.set_name("import");
        signer.set_type(SignerType::UNKNOWN);
      }
      signer_db.AddRemote(signer.get_name(), signer.get_xpub(),
                          signer.get_public_key(), signer.get_derivation_path(),
                          true, signer.get_type());
      return signer;
    }
    return signer;
  };

  auto id = wallet.get_id();
  bfs::path wallet_file = GetWalletDir(chain, id);
  if (bfs::exists(wallet_file)) {
    throw StorageException(StorageException::WALLET_EXISTED,
                           strprintf("Wallet already exists! id = '%s'", id));
  }
  std::vector<SingleSigner> true_signers;
  for (auto&& signer : wallet.get_signers()) {
    true_signers.emplace_back(save_true_signer(signer));
  }
  NunchukWalletDb wallet_db{chain,
                            id,
                            wallet_file.string(),
                            passphrase_,
                            internal_encrypt_key_,
                            recovery_mode_};
  wallet_db.InitWallet(wallet);
  GetAppStateDb(chain).RemoveDeletedWallet(id);

  Wallet true_wallet = wallet;
  true_wallet.set_signers(true_signers);
  return true_wallet;
}

SingleSigner NunchukStorage::GetTrueSigner0(Chain chain,
                                            const SingleSigner& signer,
                                            bool create_if_not_exist) const {
  const std::string master_id = signer.get_master_fingerprint();
  NunchukSignerDb signer_db{chain,
                            master_id,
                            GetSignerDir(chain, master_id).string(),
                            passphrase_,
                            internal_encrypt_key_,
                            recovery_mode_};

  if (signer_db.IsMaster()) {
    return SingleSigner(
        signer_db.GetName(), signer.get_xpub(), signer.get_public_key(),
        signer.get_derivation_path(), signer.get_external_internal_index(),
        signer.get_master_fingerprint(), signer_db.GetLastHealthCheck(),
        master_id, false, signer_db.GetSignerType(), signer_db.GetTags(),
        signer_db.IsVisible());
  }

  // remote
  try {
    auto remote = signer_db.GetRemoteSigner(signer.get_derivation_path());
    return SingleSigner(
        remote.get_name(), signer.get_xpub(), signer.get_public_key(),
        signer.get_derivation_path(), signer.get_external_internal_index(),
        signer.get_master_fingerprint(), remote.get_last_health_check(), {},
        false, signer_db.GetSignerType(), signer_db.GetTags(),
        signer_db.IsVisible());
  } catch (StorageException& se) {
    if (se.code() != StorageException::SIGNER_NOT_FOUND) throw;
    if (create_if_not_exist) {
      signer_db.AddRemote(signer.get_name(), signer.get_xpub(),
                          signer.get_public_key(), signer.get_derivation_path(),
                          true, signer.get_type(), signer.get_tags());
    }
    return signer;
  }
}

std::string NunchukStorage::CreateMasterSigner(Chain chain,
                                               const std::string& name,
                                               const Device& device,
                                               const std::string& mnemonic) {
  std::unique_lock<std::shared_mutex> lock(access_);
  std::string id = ba::to_lower_copy(device.get_master_fingerprint());
  NunchukSignerDb signer_db{chain,
                            id,
                            GetSignerDir(chain, id).string(),
                            passphrase_,
                            internal_encrypt_key_,
                            recovery_mode_};
  if (signer_db.IsMaster() &&
      signer_db.GetSignerType() == SignerType::SOFTWARE && mnemonic.empty()) {
    signer_db.DeleteSoftwareSigner();
  }
  signer_db.InitSigner(name, device, mnemonic);
  signer_db.SetVisible(true);
  GetAppStateDb(chain).RemoveDeletedSigner(id);
  return id;
}

std::string NunchukStorage::CreateSatochipMasterSigner(
    Chain chain, const std::string& name, const Device& device,
    std::function<std::string(std::string)> getxpub,
    std::function<bool(int)> progress,
    bool supports_taproot, bool supports_taproot_multisig) {
  std::unique_lock<std::shared_mutex> lock(access_);
  const std::string id = ba::to_lower_copy(device.get_master_fingerprint());
  const auto file = GetSignerDir(chain, id);
  const bool is_new = !bfs::exists(file);
  try {
    NunchukSignerDb signer_db{chain, id, file.string(), passphrase_};
    if (signer_db.IsMaster()) {
      if (!getxpub && signer_db.GetSignerType() == SignerType::SATOCHIP_NFC)
        return id;
      throw StorageException(
          StorageException::SIGNER_EXISTS,
          strprintf("Master signer already exists id = '%s'", id));
    }
    std::map<std::string, std::string> imported_xpubs;
    if (signer_db.TableExists("REMOTE")) {
      for (const auto& signer : signer_db.GetRemoteSigners(true)) {
        std::string path = signer.get_derivation_path();
        std::replace(path.begin(), path.end(), '\'', 'h');
        if (!getxpub && signer.get_xpub().empty()) continue;
        const auto xpub = getxpub ? getxpub(path) : signer.get_xpub();
        const auto pubkey = DecodeExtPubKey(xpub).pubkey;
        if (getxpub &&
            ((!signer.get_xpub().empty() && signer.get_xpub() != xpub) ||
             (!signer.get_public_key().empty() &&
              signer.get_public_key() != HexStr(pubkey)) ||
             (signer.get_xpub().empty() && signer.get_public_key().empty()))) {
          throw NunchukException(
              NunchukException::INVALID_PARAMETER,
              "This Satochip card does not contain the saved key.");
        }
        imported_xpubs.emplace(path, xpub);
      }
    }

    auto exec_sql = [&](const char* sql) {
      if (sqlite3_exec(signer_db.db_, sql, nullptr, nullptr, nullptr) !=
          SQLITE_OK) {
        throw StorageException(StorageException::SQL_ERROR,
                               sqlite3_errmsg(signer_db.db_));
      }
    };
    exec_sql("BEGIN IMMEDIATE;");
    try {
      signer_db.InitSigner(name, device, {});
      const std::vector<std::pair<WalletType, AddressType>> account_types = {
          {WalletType::SINGLE_SIG, AddressType::LEGACY},
          {WalletType::SINGLE_SIG, AddressType::NESTED_SEGWIT},
          {WalletType::SINGLE_SIG, AddressType::NATIVE_SEGWIT},
          {WalletType::SINGLE_SIG, AddressType::TAPROOT},
          {WalletType::MULTI_SIG, AddressType::LEGACY},
          {WalletType::MULTI_SIG, AddressType::NESTED_SEGWIT},
          {WalletType::MULTI_SIG, AddressType::NATIVE_SEGWIT},
          {WalletType::MULTI_SIG, AddressType::TAPROOT},
          {WalletType::ESCROW, AddressType::ANY},
      };
      for (const auto& [path, xpub] : imported_xpubs) {
        std::string type = "custom";
        for (const auto& [w, a] : account_types) {
          const int index = GetIndexFromPath(w, a, path);
          if (index < 0 ||
              (w == WalletType::MULTI_SIG && index == ESCROW_ACCOUNT_INDEX)) {
            continue;
          }
          if (GetBip32Path(chain, w, a, index) == path) {
            type = GetBip32Type(w, a);
            break;
          }
        }
        signer_db.AddXPub(path, xpub, type);
      }
      if (!imported_xpubs.empty()) {
        exec_sql(
            "UPDATE BIP32 SET USED = 1 WHERE TYPE != 'bip45' AND PATH IN "
            "(SELECT REPLACE(PATH, '''', 'h') FROM REMOTE WHERE USED = 1);");
      }
      if (getxpub)
        CacheMasterSignerXPub0(chain, signer_db, getxpub, progress, true,
                              supports_taproot, supports_taproot_multisig);
      signer_db.SetVisible(true);
      exec_sql("COMMIT;");
    } catch (...) {
      sqlite3_exec(signer_db.db_, "ROLLBACK;", nullptr, 0, nullptr);
      std::unique_lock<std::shared_mutex> cache_lock(NunchukDb::cache_access_);
      NunchukDb::vstr_cache_.erase(file.string());
      NunchukDb::vint_cache_.erase(file.string());
      throw;
    }
  } catch (...) {
    if (is_new) {
      std::error_code ec;
      bfs::remove(file, ec);
    }
    throw;
  }
  GetAppStateDb(chain).RemoveDeletedSigner(id);
  return id;
}

std::string NunchukStorage::CreateMasterSignerFromMasterXprv(
    Chain chain, const std::string& name, const Device& device,
    const std::string& master_xprv) {
  std::unique_lock<std::shared_mutex> lock(access_);
  std::string id = ba::to_lower_copy(device.get_master_fingerprint());
  NunchukSignerDb signer_db{chain,
                            id,
                            GetSignerDir(chain, id).string(),
                            passphrase_,
                            internal_encrypt_key_,
                            recovery_mode_};
  signer_db.SetVisible(true);
  signer_db.InitSignerMasterXprv(name, device, master_xprv);
  GetAppStateDb(chain).RemoveDeletedSigner(id);
  return id;
}

SingleSigner NunchukStorage::CreateSingleSigner(
    Chain chain, const std::string& name, const std::string& xpub,
    const std::string& public_key, const std::string& derivation_path,
    const std::string& master_fingerprint, SignerType signer_type,
    std::vector<SignerTag> tags, bool replace) {
  std::unique_lock<std::shared_mutex> lock(access_);
  std::string id = master_fingerprint;
  NunchukSignerDb signer_db{chain,
                            id,
                            GetSignerDir(chain, id).string(),
                            passphrase_,
                            internal_encrypt_key_,
                            recovery_mode_};
  signer_db.SetVisible(true);
  if (signer_db.IsMaster()) {
    if (replace) {
      if (signer_db.GetSignerType() == SignerType::SOFTWARE) {
        signer_db.DeleteSoftwareSigner();
      } else if (signer_db.GetSignerType() == SignerType::NFC) {
        GetTaprotocolDb(chain).DeleteTapsigner(id);
      }
    } else {
      throw StorageException(StorageException::SIGNER_EXISTS,
                             strprintf("Signer already exists id = '%s'", id));
    }
  }
  if (signer_type == SignerType::SOFTWARE) {
    signer_type = SignerType::FOREIGN_SOFTWARE;
  }
  if (!signer_db.AddRemote(name, xpub, public_key, derivation_path, false,
                           signer_type, tags)) {
    throw StorageException(StorageException::SIGNER_EXISTS,
                           strprintf("Signer already exists id = '%s'", id));
  }

  if (replace) {
    signer_db.SetSignerType(signer_type);
  }

  GetAppStateDb(chain).RemoveDeletedSigner(id);
  return signer_db.GetRemoteSigner(derivation_path);
}

bool NunchukStorage::HasSigner(Chain chain, const std::string& signer_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  bfs::path db_file = GetSignerDir(chain, signer_id);
  return bfs::exists(db_file);
}

bool NunchukStorage::HasSigner(Chain chain, const SingleSigner& signer) {
  std::shared_lock<std::shared_mutex> lock(access_);
  std::string id = signer.get_master_fingerprint();
  bfs::path db_file = GetSignerDir(chain, id);
  if (!bfs::exists(db_file)) return false;
  NunchukSignerDb signer_db{
      chain,         id, db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
  if (signer_db.IsMaster()) return true;
  try {
    auto remote = signer_db.GetRemoteSigner(signer.get_derivation_path());
    return remote.get_type() != SignerType::UNKNOWN &&
           remote.get_xpub() == signer.get_xpub() &&
           remote.get_public_key() == signer.get_public_key();

  } catch (StorageException& e) {
    if (e.code() != StorageException::SIGNER_NOT_FOUND) {
      throw;
    }
    return false;
  }
}

SingleSigner NunchukStorage::GetSignerFromMasterSigner(
    Chain chain, const std::string& mastersigner_id,
    const WalletType& wallet_type, const AddressType& address_type, int index) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, mastersigner_id);
  const std::string path =
      GetBip32Path(chain, wallet_type, address_type, index);
  std::string xpub = signer_db.GetXpub(wallet_type, address_type, index);

  if (xpub.empty()) {
    if (signer_db.GetSignerType() == SignerType::SOFTWARE) {
      auto ss = GetSoftwareSigner0(chain, mastersigner_id);
      xpub = ss.GetXpubAtPath(path);
      signer_db.AddXPub(wallet_type, address_type, index, xpub);
    } else {
      throw NunchukException(
          NunchukException::RUN_OUT_OF_CACHED_XPUB,
          strprintf("[%s] has run out of XPUBs. Please top up.",
                    signer_db.GetName()));
    }
  }
  auto signer = SingleSigner(
      signer_db.GetName(), xpub, "", path, {0, 1}, signer_db.GetFingerprint(),
      signer_db.GetLastHealthCheck(), mastersigner_id, false,
      signer_db.GetSignerType(), signer_db.GetTags(), signer_db.IsVisible());
  return signer;
}

SingleSigner NunchukStorage::GetSignerFromMasterSigner(
    Chain chain, const std::string& mastersigner_id, const std::string& path) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, mastersigner_id);
  std::string xpub = signer_db.GetXpub(path);

  if (xpub.empty()) {
    if (signer_db.GetSignerType() == SignerType::SOFTWARE) {
      auto ss = GetSoftwareSigner0(chain, mastersigner_id);
      xpub = ss.GetXpubAtPath(path);
      signer_db.AddXPub(path, xpub, "custom");
    } else {
      throw NunchukException(
          NunchukException::RUN_OUT_OF_CACHED_XPUB,
          strprintf("[%s] has run out of XPUBs. Please top up.",
                    signer_db.GetName()));
    }
  }
  auto signer = SingleSigner(
      signer_db.GetName(), xpub, "", path, {0, 1}, signer_db.GetFingerprint(),
      signer_db.GetLastHealthCheck(), mastersigner_id, false,
      signer_db.GetSignerType(), signer_db.GetTags(), signer_db.IsVisible());
  return signer;
}

SingleSigner NunchukStorage::AddSignerToMasterSigner(
    Chain chain, const std::string& mastersigner_id,
    const SingleSigner& signer) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, mastersigner_id);
  std::string xpub = signer_db.GetXpub(signer.get_derivation_path());
  if (!xpub.empty()) {
    throw StorageException(
        StorageException::SIGNER_EXISTS,
        strprintf("Signer already exists id = '%s'", mastersigner_id));
  }

  signer_db.AddXPub(signer.get_derivation_path(), signer.get_xpub(),
                    GetBip32Type(signer.get_derivation_path()));
  return SingleSigner(
      signer_db.GetName(), signer.get_xpub(), "", signer.get_derivation_path(),
      signer.get_external_internal_index(), signer_db.GetFingerprint(),
      signer_db.GetLastHealthCheck(), mastersigner_id, false,
      signer_db.GetSignerType(), signer_db.GetTags(), signer_db.IsVisible());
}

std::vector<SingleSigner> NunchukStorage::GetSignersFromMasterSigner(
    Chain chain, const std::string& mastersigner_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id).GetSingleSigners();
}

std::vector<SingleSigner> NunchukStorage::GetSignerXpubs(
    Chain chain, const std::string& signer_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto db = GetSignerDb(chain, signer_id);
  auto signers = db.GetSingleSigners(false);
  const auto remote = db.GetRemoteSigners();
  signers.insert(signers.end(), remote.begin(), remote.end());
  return signers;
}

void NunchukStorage::CacheMasterSignerXPub(
    Chain chain, const std::string& id,
    std::function<std::string(std::string)> getxpub,
    std::function<bool(int)> progress, bool first,
    bool satochip_supports_taproot, bool satochip_supports_taproot_multisig) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, id);
  CacheMasterSignerXPub0(chain, signer_db, getxpub, progress, first,
                        satochip_supports_taproot,
                        satochip_supports_taproot_multisig);
}

void NunchukStorage::CacheMasterSignerXPub0(
    Chain chain, NunchukSignerDb& signer_db,
    std::function<std::string(std::string)> getxpub,
    std::function<bool(int)> progress, bool first,
    bool satochip_supports_taproot, bool satochip_supports_taproot_multisig) {
  auto signer_type = signer_db.GetSignerType();
  if (signer_type == SignerType::SATOCHIP_NFC && !first) {
    const auto root = getxpub("m");
    const auto root_id = DecodeExtPubKey(root).pubkey.GetID();
    if (HexStr(MakeUCharSpan(root_id).first(4)) != signer_db.GetFingerprint()) {
      throw NunchukException(
          NunchukException::INVALID_PARAMETER,
          "Wrong Satochip card. Use the card for the selected key.");
    }
    const auto cached_root = signer_db.GetXpub("m");
    if (cached_root.empty()) {
      auto signers = signer_db.GetSingleSigners(false);
      auto remotes = signer_db.GetRemoteSigners(true);
      signers.insert(signers.end(), remotes.begin(), remotes.end());
      for (const auto& signer : signers) {
        const auto xpub = getxpub(signer.get_derivation_path());
        if ((!signer.get_xpub().empty() && signer.get_xpub() != xpub) ||
            (!signer.get_public_key().empty() &&
             signer.get_public_key() != HexStr(DecodeExtPubKey(xpub).pubkey))) {
          throw NunchukException(
              NunchukException::INVALID_PARAMETER,
              "This Satochip card does not contain the imported key.");
        }
      }
      first = true;
    } else if (root != cached_root) {
      throw NunchukException(
          NunchukException::INVALID_PARAMETER,
          "Wrong Satochip card. Use the card originally added to Nunchuk.");
    }
  }
  bool is_software = signer_type == SignerType::SOFTWARE;
  bool is_nfc = signer_type == SignerType::NFC;
  bool is_bitbox2 = signer_db.GetDeviceType() == "bitbox02";
  bool is_ledger = signer_db.GetDeviceType() == "ledger";
  bool is_trezor = signer_db.GetDeviceType() == "trezor";
  bool is_keepkey = signer_db.GetDeviceType() == "keepkey";
  int count = 0;
  auto total = is_software ? 82 : TOTAL_CACHE_NUMBER;
  progress(count++ * 100 / total);

  // Retrieve standard BIP32 paths when connected to a device for the first time
  if (first && !is_bitbox2 && !is_ledger && !is_trezor && !is_keepkey) {
    auto cachePath = [&](const std::string& path) {
      signer_db.AddXPub(path, getxpub(path), "custom");
      progress(count++ * 100 / total);
    };
    cachePath("m");
    cachePath(chain == Chain::MAIN ? MAINNET_HEALTH_CHECK_PATH
                                   : TESTNET_HEALTH_CHECK_PATH);
  }

  auto cacheNumber = [&](WalletType w, AddressType a) {
    if (is_software) {
      if (w == WalletType::LIQUID) return 1;
      return 10;
    }
    if (w == WalletType::LIQUID) return 0;
    if (is_bitbox2) {
      if (w == WalletType::ESCROW) return 0;
      if (w == WalletType::MULTI_SIG && a == AddressType::LEGACY) return 0;
      if (w == WalletType::MULTI_SIG && a == AddressType::TAPROOT) return 0;
      if (w == WalletType::SINGLE_SIG && a == AddressType::LEGACY) return 0;
    }
    if (is_ledger) {
      if (w == WalletType::ESCROW) return 0;
      if (w == WalletType::MULTI_SIG && a == AddressType::LEGACY) return 0;
    }
    if (first) {
      if (w == WalletType::MULTI_SIG) {
        if (a == AddressType::NATIVE_SEGWIT) return 1;
      }
      if (w == WalletType::SINGLE_SIG) {
        if (a == AddressType::NATIVE_SEGWIT) return 1;
        if (a == AddressType::LEGACY) return 1;
      }
      return 0;
    }
    if (w == WalletType::ESCROW) return ESCROW_CACHE_NUMBER;
    if (w == WalletType::MULTI_SIG) {
      if (a == AddressType::NATIVE_SEGWIT) return MULTISIG_BIP48_2_CACHE_NUMBER;
      if (a == AddressType::TAPROOT) return MUSIG_BIP87_CACHE_NUMBER;
      if (a == AddressType::NESTED_SEGWIT) return MULTISIG_BIP48_1_CACHE_NUMBER;
      if (a == AddressType::LEGACY) return MULTISIG_BIP45_CACHE_NUMBER;
    }
    if (w == WalletType::SINGLE_SIG) {
      if (a == AddressType::NATIVE_SEGWIT) return SINGLESIG_BIP84_CACHE_NUMBER;
      if (a == AddressType::TAPROOT) return SINGLESIG_BIP86_CACHE_NUMBER;
      if (a == AddressType::NESTED_SEGWIT) return SINGLESIG_BIP49_CACHE_NUMBER;
      if (a == AddressType::LEGACY) return SINGLESIG_BIP44_CACHE_NUMBER;
    }
    return 0;
  };
  auto cacheIndex = [&](WalletType w, AddressType a) {
    if (signer_type == SignerType::SATOCHIP_NFC && a == AddressType::TAPROOT &&
        (w == WalletType::SINGLE_SIG ? !satochip_supports_taproot
                                     : !satochip_supports_taproot_multisig)) {
      return;
    }
    int n = cacheNumber(w, a);
    int index = signer_db.GetCachedIndex(w, a);
    // cache 0 index multisig for old key
    if (index != -1 && w == WalletType::MULTI_SIG) {
      auto xpub = signer_db.GetXpub(w, a, 0);
      if (xpub.empty()) {
        auto path = GetBip32Path(chain, w, a, 0);
        if (is_ledger) std::replace(path.begin(), path.end(), '\'', 'h');
        signer_db.AddXPub(w, a, 0, getxpub(path));
      }
    }
    for (int i = index + 1; i <= index + n; i++) {
      auto path = GetBip32Path(chain, w, a, i);
      if (is_ledger) std::replace(path.begin(), path.end(), '\'', 'h');
      signer_db.AddXPub(w, a, i, getxpub(path));
      progress(count++ * 100 / total);
    }
  };
  cacheIndex(WalletType::MULTI_SIG, AddressType::NATIVE_SEGWIT);
  cacheIndex(WalletType::MULTI_SIG, AddressType::NESTED_SEGWIT);
  cacheIndex(WalletType::MULTI_SIG, AddressType::LEGACY);
  cacheIndex(WalletType::SINGLE_SIG, AddressType::NATIVE_SEGWIT);
  cacheIndex(WalletType::SINGLE_SIG, AddressType::NESTED_SEGWIT);
  cacheIndex(WalletType::SINGLE_SIG, AddressType::LEGACY);
  cacheIndex(WalletType::LIQUID, AddressType::NATIVE_SEGWIT);
  if (!is_nfc) {
    cacheIndex(WalletType::SINGLE_SIG, AddressType::TAPROOT);
    cacheIndex(WalletType::MULTI_SIG, AddressType::TAPROOT);
  }
  cacheIndex(WalletType::ESCROW, AddressType::ANY);
  progress(100);
}

bool NunchukStorage::CacheDefaultMasterSignerXpub(
    Chain chain, const std::string& mastersigner_id,
    std::function<std::string(std::string)> getxpub,
    std::function<bool(int)> progress) {
  std::vector<std::string> DEFAULT_PATHS = {
      "m",
      chain == Chain::MAIN ? MAINNET_HEALTH_CHECK_PATH
                           : TESTNET_HEALTH_CHECK_PATH,
      GetBip32Path(chain, WalletType::MULTI_SIG, AddressType::NATIVE_SEGWIT, 0),
      GetBip32Path(chain, WalletType::MULTI_SIG, AddressType::NATIVE_SEGWIT, 1),
      GetBip32Path(chain, WalletType::SINGLE_SIG, AddressType::NATIVE_SEGWIT,
                   0),
      GetBip32Path(chain, WalletType::SINGLE_SIG, AddressType::LEGACY, 0),
  };
  auto signer_db = GetSignerDb(chain, mastersigner_id);

  auto is_exist_path = [&](const std::string& path) {
    if (signer_db.GetXpub(path).empty()) {
      return false;
    }
    return true;
  };

  DEFAULT_PATHS.erase(
      std::remove_if(DEFAULT_PATHS.begin(), DEFAULT_PATHS.end(), is_exist_path),
      DEFAULT_PATHS.end());

  int count = 0;
  int total = DEFAULT_PATHS.size();
  for (auto&& path : DEFAULT_PATHS) {
    progress(count++ * 100 / total);
    signer_db.AddXPub(path, getxpub(path), GetBip32Type(path));
  }
  return count != 0;
}

int NunchukStorage::GetCurrentIndexFromMasterSigner(
    Chain chain, const std::string& mastersigner_id,
    const WalletType& wallet_type, const AddressType& address_type) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id)
      .GetUnusedIndex(wallet_type, address_type);
}

int NunchukStorage::GetLastUsedIndexFromMasterSigner(
    Chain chain, const std::string& mastersigner_id,
    const WalletType& wallet_type, const AddressType& address_type) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id)
      .GetLastUsedIndex(wallet_type, address_type);
}

int NunchukStorage::GetCachedIndexFromMasterSigner(
    Chain chain, const std::string& mastersigner_id,
    const WalletType& wallet_type, const AddressType& address_type) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id)
      .GetCachedIndex(wallet_type, address_type);
}

std::string NunchukStorage::GetMasterSignerXPub(
    Chain chain, const std::string& mastersigner_id, const std::string& path) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id).GetXpub(path);
}

std::vector<std::string> NunchukStorage::ListWallets(Chain chain) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return ListWallets0(chain);
}

std::vector<std::string> NunchukStorage::ListRecentlyUsedWallets(Chain chain,
                                                                 bool liquid) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto ids = ListWallets0(chain);

  std::map<std::string, time_t> last_used_map;
  for (auto&& id : ids) {
    try {
      auto wallet_db = GetWalletDb(chain, id);
      if (wallet_db.IsSupportLiquid() != liquid) continue;
      if (wallet_db.IsWallySignerAvailable() != liquid) continue;
      auto wallet = wallet_db.GetWallet(true, true);
      if (!wallet.is_archived()) {
        last_used_map.insert({id, wallet.get_last_used()});
      }
    } catch (...) {
    }
  }

  ids.erase(std::remove_if(ids.begin(), ids.end(),
                           [&](const std::string& id) {
                             return last_used_map.find(id) ==
                                    last_used_map.end();
                           }),
            ids.end());

  std::sort(ids.begin(), ids.end(),
            [&](const std::string& lhs, const std::string& rhs) {
              return last_used_map[lhs] > last_used_map[rhs];
            });
  return ids;
}

std::vector<std::string> NunchukStorage::ListWallets0(Chain chain) {
  bfs::path directory = (datadir_ / ChainStr(chain) / "wallets");
  std::vector<std::string> ids;
  std::error_code ec;
  if (!bfs::is_directory(directory, ec)) return ids;
  for (auto&& f : bfs::directory_iterator(directory)) {
    auto id = f.path().filename().string();
    if (id.size() == 8) ids.push_back(id);
  }
  return ids;
}

std::vector<std::string> NunchukStorage::ListMasterSigners(Chain chain) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return ListMasterSigners0(chain);
}

std::vector<std::string> NunchukStorage::ListMasterSigners0(Chain chain) {
  bfs::path directory = (datadir_ / ChainStr(chain) / "signers");
  std::vector<std::string> ids;
  std::error_code ec;
  if (!bfs::is_directory(directory, ec)) return ids;
  for (auto&& f : bfs::directory_iterator(directory)) {
    auto id = f.path().filename().string();
    if (id.size() == 8) ids.push_back(id);
  }
  return ids;
}

Wallet NunchukStorage::GetWallet(Chain chain, const std::string& id,
                                 bool create_signers_if_not_exist,
                                 bool fill_extra, bool skip_balance) {
  std::unique_lock<std::shared_mutex> lock(access_);
  bfs::path db_file = GetWalletDir(chain, id);
  if (!bfs::exists(db_file)) {
    throw StorageException(StorageException::WALLET_NOT_FOUND,
                           strprintf("Wallet doesn't exist! id = '%s'", id));
  }
  NunchukWalletDb wallet_db{
      chain,         id, db_file.string(), passphrase_, internal_encrypt_key_,
      recovery_mode_};
  bool needs_passphrase = false;
  if (wallet_db.IsSupportLiquid()) {
    auto signers = wallet_db.GetSigners();
    if (!signers.empty()) {
      const std::string mid =
          ba::to_lower_copy(signers.front().get_master_fingerprint());
      auto signer_db = GetSignerDb(chain, mid);
      std::string signer_passphrase =
          signer_passphrase_.count(mid) ? signer_passphrase_.at(mid) : "";
      try {
        auto wally_signer = signer_db.GetWallySigner(signer_passphrase);
        wallet_db.SetWallySigner(
            std::make_shared<wally::WallySigner>(std::move(wally_signer)));
      } catch (const NunchukException& e) {
        if (e.code() == NunchukException::INVALID_SIGNER_PASSPHRASE) {
          needs_passphrase = true;
        } else {
          throw;
        }
      }
    }
  }

  Wallet wallet = wallet_db.GetWallet(skip_balance, true);
  wallet.set_needs_passphrase(needs_passphrase);
  if (!fill_extra) return wallet;

  std::vector<SingleSigner> true_signers;
  for (auto&& signer : wallet.get_signers()) {
    true_signers.push_back(
        GetTrueSigner0(chain, signer, create_signers_if_not_exist));
  }

  Wallet true_wallet;
  if (wallet.get_wallet_type() == WalletType::MINISCRIPT) {
    true_wallet = Wallet(wallet.get_miniscript(), true_signers,
                         wallet.get_address_type(), wallet.get_m());
    true_wallet.set_name(wallet.get_name());
    true_wallet.set_create_date(wallet.get_create_date());
  } else {
    true_wallet = Wallet(id, wallet.get_name(), wallet.get_m(), wallet.get_n(),
                         true_signers, wallet.get_address_type(),
                         wallet.get_wallet_type(), wallet.get_create_date());
  }
  true_wallet.set_description(wallet.get_description());
  true_wallet.set_balance(wallet.get_balance());
  true_wallet.set_unconfirmed_balance(wallet.get_unconfirmed_balance());
  for (auto&& asset_id : {Utils::GetUSDTAssetId(), Utils::GetLBTCAssetId()}) {
    true_wallet.set_asset_balance(asset_id, wallet.get_asset_balance(asset_id));
  }
  true_wallet.set_last_used(wallet.get_last_used());
  true_wallet.set_gap_limit(wallet.get_gap_limit());
  true_wallet.set_need_backup(wallet.need_backup());
  true_wallet.set_archived(wallet.is_archived());
  true_wallet.set_wallet_template(wallet.get_wallet_template());
  true_wallet.set_needs_passphrase(wallet.needs_passphrase());
  return true_wallet;
}

bool NunchukStorage::IsSupportLiquid(Chain chain,
                                     const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).IsSupportLiquid();
}

std::shared_ptr<wally::WallySigner> NunchukStorage::GetWallySignerForWallet(
    Chain chain, const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  NunchukWalletDb wallet_db = GetLiquidSupportedWalletDb(chain, wallet_id);
  return wallet_db.wally_signer_;
}

bool NunchukStorage::HasWallet(Chain chain, const std::string& wallet_id) {
  bfs::path wallet_file = GetWalletDir(chain, wallet_id);
  return bfs::exists(wallet_file);
}

MasterSigner NunchukStorage::GetMasterSigner(Chain chain,
                                             const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto mid = ba::to_lower_copy(id);
  auto signer_db = GetSignerDb(chain, mid);
  Device device{signer_db.GetDeviceType(), signer_db.GetDeviceModel(),
                signer_db.GetFingerprint()};
  SignerType signer_type = signer_db.GetSignerType();
  if (signer_type == SignerType::SOFTWARE) {
    if (signer_passphrase_.count(mid) == 0 && signer_db.IsSoftware("")) {
      signer_passphrase_[mid] = "";
    }
    device.set_needs_pass_phrase_sent(signer_passphrase_.count(mid) == 0);
  }
  MasterSigner signer{id, device, signer_db.GetLastHealthCheck(), signer_type};
  signer.set_name(signer_db.GetName());
  signer.set_tags(signer_db.GetTags());
  signer.set_visible(signer_db.IsVisible());
  if (signer_type == SignerType::SOFTWARE) {
    signer.set_need_backup(signer_db.IsNeedBackup());
  }
  return signer;
}

SoftwareSigner NunchukStorage::GetSoftwareSigner(Chain chain,
                                                 const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSoftwareSigner0(chain, id);
}

SoftwareSigner NunchukStorage::GetSoftwareSigner0(Chain chain,
                                                  const std::string& id) {
  auto mid = ba::to_lower_copy(id);
  auto signer_db = GetSignerDb(chain, mid);
  if (signer_passphrase_.count(mid) == 0) {
    auto software_signer = signer_db.GetSoftwareSigner("");
    signer_passphrase_[mid] = "";
    return software_signer;
  }
  return signer_db.GetSoftwareSigner(signer_passphrase_.at(mid));
}

bool NunchukStorage::HasSignerMnemonic(Chain chain,
                                       const std::string& signer_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto mid = ba::to_lower_copy(signer_id);
  return GetSignerDb(chain, mid).HasMnemonic();
}

bool NunchukStorage::HasSignerMasterXprv(Chain chain,
                                         const std::string& signer_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto mid = ba::to_lower_copy(signer_id);
  return GetSignerDb(chain, mid).HasMasterXprv();
}

std::string NunchukStorage::GetMnemonic(Chain chain, const std::string& id,
                                        const std::string passphrase) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto mid = ba::to_lower_copy(id);
  return GetSignerDb(chain, mid).GetMnemonic(passphrase);
}

std::string NunchukStorage::GetMasterXprv(Chain chain, const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto mid = ba::to_lower_copy(id);
  return GetSignerDb(chain, mid).GetMasterXprv();
}

bool NunchukStorage::UpdateWallet(Chain chain, const Wallet& wallet) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto wallet_db = GetWalletDb(chain, wallet.get_id());
  return wallet_db.SetName(wallet.get_name()) &&
         wallet_db.SetDescription(wallet.get_description()) &&
         wallet_db.SetLastUsed(wallet.get_last_used()) &&
         wallet_db.SetGapLimit(wallet.get_gap_limit()) &&
         wallet_db.SetNeedBackup(wallet.need_backup()) &&
         wallet_db.SetArchived(wallet.is_archived());
}

std::string NunchukStorage::GetLedgerWalletHmac(Chain chain,
                                                const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetLedgerWalletHmac();
}

bool NunchukStorage::SetLedgerWalletHmac(Chain chain,
                                         const std::string& wallet_id,
                                         const std::string& hmac) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).SetLedgerWalletHmac(hmac);
}

bool NunchukStorage::UpdateMasterSigner(Chain chain,
                                        const MasterSigner& signer) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, signer.get_id());
  return signer_db.SetName(signer.get_name()) &&
         signer_db.SetTags(signer.get_tags()) &&
         signer_db.SetVisible(signer.is_visible()) &&
         signer_db.SetNeedBackup(signer.need_backup());
}

bool NunchukStorage::DeleteWallet(Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  {
    auto wallet_db = GetWalletDb(chain, id);
    auto wallet = wallet_db.GetWallet(true, true);
    WalletType wt = wallet.get_wallet_type();
    AddressType at = wallet.get_address_type();
    for (auto&& signer : wallet.get_signers()) {
      int index = GetIndexFromPath(wt, at, signer.get_derivation_path());
      if (FormalizePath(GetBip32Path(chain, wt, at, index)) !=
          FormalizePath(signer.get_derivation_path())) {
        continue;
      }
      try {
        std::string master_id = signer.get_master_fingerprint();
        std::string db_dir = GetSignerDir(chain, master_id).string();
        NunchukSignerDb signer_db{chain,
                                  master_id,
                                  db_dir,
                                  passphrase_,
                                  internal_encrypt_key_,
                                  recovery_mode_};
        if (signer_db.IsMaster()) signer_db.UseIndex(wt, at, index, false);
      } catch (...) {
      }
    }
    wallet_db.DeleteWallet();
  }
  GetAppStateDb(chain).AddDeletedWallet(id);
  return bfs::remove(GetWalletDir(chain, id));
}

bool NunchukStorage::DeleteMasterSigner(Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, id);

  GetTaprotocolDb(chain).DeleteTapsigner(id);

  signer_db.DeleteSigner();
  GetAppStateDb(chain).AddDeletedSigner(id);
  return bfs::remove(GetSignerDir(chain, id));
}

bool NunchukStorage::SetHealthCheckSuccess(Chain chain,
                                           const std::string& mastersigner_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, mastersigner_id).SetLastHealthCheck(std::time(0));
}

bool NunchukStorage::SetHealthCheckSuccess(Chain chain,
                                           const SingleSigner& signer) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, signer.get_master_fingerprint())
      .SetRemoteLastHealthCheck(signer.get_derivation_path(), std::time(0));
}

bool NunchukStorage::AddAddress(Chain chain, const std::string& wallet_id,
                                const std::string& address, int index,
                                bool internal) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .AddAddress(address, index, internal);
}

std::vector<std::string> NunchukStorage::GetAddresses(
    Chain chain, const std::string& wallet_id, bool used, bool internal) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .GetAddresses(used, internal);
}

std::vector<std::string> NunchukStorage::GetAllAddresses(
    Chain chain, const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id).GetAllAddresses();
}

int NunchukStorage::GetCurrentAddressIndex(Chain chain,
                                           const std::string& wallet_id,
                                           bool internal) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .GetCurrentAddressIndex(internal);
}

Transaction NunchukStorage::InsertTransaction(
    Chain chain, const std::string& wallet_id, const std::string& raw_tx,
    int height, time_t blocktime, Amount fee, const std::string& memo,
    int change_pos) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto tx =
      db.InsertTransaction(raw_tx, height, blocktime, fee, memo, change_pos);
  db.FillSendReceiveData(tx);
  return tx;
}

std::vector<Transaction> NunchukStorage::GetTransactions(
    Chain chain, const std::string& wallet_id, int count, int skip) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto vtx = db.GetTransactions(count, skip);
  if (db.IsSupportLiquid()) {
    for (auto&& tx : vtx) {
      db.FillSendReceiveData(tx);
    }
    return vtx;
  }

  // remove invalid, out-of-date Send transactions
  const auto utxos_set = [utxos = db.GetCoins()]() {
    std::set<TxInput> ret;
    for (auto&& utxo : utxos) {
      ret.insert({utxo.get_txid(), utxo.get_vout()});
    }
    return ret;
  }();

  const auto used_inputs_set = [&]() {
    std::set<TxInput> ret;
    for (auto&& tx : vtx) {
      if (tx.get_height() > 0) {
        for (auto&& input : tx.get_inputs()) {
          ret.insert(input);
        }
      }
    }
    return ret;
  }();

  auto is_valid_input = [&](const TxInput& input) {
    return utxos_set.find(input) != utxos_set.end();
  };

  auto is_used_input = [&](const TxInput& input) {
    return used_inputs_set.find(input) != used_inputs_set.end();
  };

  auto end = std::remove_if(vtx.begin(), vtx.end(), [&](const Transaction& tx) {
    if (!tx.get_replace_txid().empty() && tx.get_replaced_by_txid().empty()) {
      // TODO: some vtxs are already being moved
      for (auto&& r : vtx) {
        if (r.get_txid() == tx.get_replace_txid() &&
            r.get_status() == TransactionStatus::PENDING_CONFIRMATION) {
          return false;
        }
      }
    }
    if (tx.get_height() == -1) {
      for (auto&& input : tx.get_inputs()) {
        if (!is_valid_input(input)) {
          return true;
        }
      }
    }

    // Remove replaced transaction on recipient's side
    if (tx.get_status() == TransactionStatus::PENDING_CONFIRMATION &&
        std::find_if(tx.get_inputs().begin(), tx.get_inputs().end(),
                     is_used_input) != tx.get_inputs().end()) {
      return true;
    }
    return false;
  });
  vtx.erase(end, vtx.end());

  for (auto&& tx : vtx) {
    db.FillSendReceiveData(tx);
  }
  return vtx;
}

std::vector<Transaction> NunchukStorage::GetTransactions(
    Chain chain, const std::string& wallet_id, TransactionStatus status,
    bool is_receive) {
  auto vtxs = GetTransactions(chain, wallet_id, 656565, 0);
  vtxs.erase(std::remove_if(vtxs.begin(), vtxs.end(),
                            [&](const Transaction& tx) {
                              bool ok = tx.is_receive() == is_receive &&
                                        tx.get_status() == status;
                              return !ok;
                            }),
             vtxs.end());
  return vtxs;
}

std::vector<UnspentOutput> NunchukStorage::GetUtxos(
    Chain chain, const std::string& wallet_id, bool include_spent) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetUtxos0(chain, wallet_id, include_spent);
}

std::vector<UnspentOutput> NunchukStorage::GetUtxos0(
    Chain chain, const std::string& wallet_id, bool include_spent) {
  auto wallet = GetWalletDb(chain, wallet_id);
  auto coins = wallet.GetCoins();
  std::vector<UnspentOutput> utxos{};
  for (auto&& coin : coins) {
    if (!include_spent && coin.get_status() == CoinStatus::SPENT) continue;
    // coin.set_memo(wallet.GetCoinMemo(coin.get_txid(), coin.get_vout()));
    coin.set_locked(wallet.IsLock(coin.get_txid(), coin.get_vout()));
    coin.set_tags(wallet.GetAddedTags(coin.get_txid(), coin.get_vout()));
    coin.set_collections(
        wallet.GetAddedCollections(coin.get_txid(), coin.get_vout()));
    utxos.push_back(coin);
  }
  auto miniscript = wallet.GetMiniscript();
  if (!miniscript.empty()) {
    MiniscriptTimeline timeline(miniscript);
    for (auto&& utxo : utxos) {
      utxo.set_timelocks(timeline.get_locks(utxo));
    }
  }
  return utxos;
}

Transaction NunchukStorage::GetTransaction(Chain chain,
                                           const std::string& wallet_id,
                                           const std::string& tx_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto tx = db.GetTransaction(tx_id);
  db.FillSendReceiveData(tx);
  return tx;
}

bool NunchukStorage::UpdateTransaction(Chain chain,
                                       const std::string& wallet_id,
                                       const std::string& raw_tx, int height,
                                       time_t blocktime,
                                       const std::string& reject_msg) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .UpdateTransaction(raw_tx, height, blocktime, reject_msg);
}

bool NunchukStorage::UpdateTransactionMemo(Chain chain,
                                           const std::string& wallet_id,
                                           const std::string& tx_id,
                                           const std::string& memo) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdateTransactionMemo(tx_id, memo);
}

bool NunchukStorage::UpdateTransactionSchedule(Chain chain,
                                               const std::string& wallet_id,
                                               const std::string& tx_id,
                                               time_t value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdateTransactionSchedule(tx_id, value);
}

bool NunchukStorage::DeleteTransaction(Chain chain,
                                       const std::string& wallet_id,
                                       const std::string& tx_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetAppStateDb(chain).AddDeletedTransaction(tx_id);
  return GetWalletDb(chain, wallet_id).DeleteTransaction(tx_id);
}

Transaction NunchukStorage::CreatePsbt(
    Chain chain, const std::string& wallet_id, const std::string& psbt,
    Amount fee, const std::string& memo, int change_pos,
    const std::map<std::string, Amount>& outputs, Amount fee_rate,
    bool subtract_fee_from_amount, const std::string& replace_tx) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetWalletDb(chain, wallet_id);
  auto tx = db.CreatePsbt(psbt, fee, memo, change_pos, outputs, fee_rate,
                          subtract_fee_from_amount, replace_tx);
  db.FillSendReceiveData(tx);
  GetAppStateDb(chain).RemoveDeletedTransaction(tx.get_txid());
  return tx;
}

Transaction NunchukStorage::CreateLiquidTransaction(
    Chain chain, const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, const std::string& memo, bool subtract_fee_from_amount) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto tx =
      db.CreateLiquidTransaction(outputs, fee_rate, memo,
                                 /*persist=*/true, subtract_fee_from_amount);
  db.FillSendReceiveData(tx);
  GetAppStateDb(chain).RemoveDeletedTransaction(tx.get_txid());
  return tx;
}

Transaction NunchukStorage::DraftLiquidTransaction(
    Chain chain, const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, bool subtract_fee_from_amount) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto tx =
      db.CreateLiquidTransaction(outputs, fee_rate, /*memo=*/{},
                                 /*persist=*/false, subtract_fee_from_amount);
  db.FillSendReceiveData(tx);
  return tx;
}

Amount NunchukStorage::EstimateFeeForLiquidTransaction(
    Chain chain, const std::string& wallet_id,
    const std::map<AssetId, std::map<std::string, Amount>>& outputs,
    Amount fee_rate, bool subtract_fee_from_amount) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .EstimateFeeForLiquidTransaction(outputs, fee_rate,
                                       subtract_fee_from_amount);
}

Transaction NunchukStorage::SignLiquidTransaction(Chain chain,
                                                  const std::string& wallet_id,
                                                  const std::string& tx_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetLiquidSupportedWalletDb(chain, wallet_id);
  auto tx = db.SignLiquidTransaction(tx_id);
  db.FillSendReceiveData(tx);
  return tx;
}

bool NunchukStorage::UpdatePsbt(Chain chain, const std::string& wallet_id,
                                const std::string& psbt) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdatePsbt(psbt);
}

bool NunchukStorage::UpdatePsbtTxId(Chain chain, const std::string& wallet_id,
                                    const std::string& old_id,
                                    const std::string& new_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdatePsbtTxId(old_id, new_id);
}

bool NunchukStorage::ReplaceTxId(Chain chain, const std::string& wallet_id,
                                 const std::string& txid,
                                 const std::string& replace_txid) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).ReplaceTxId(txid, replace_txid);
}

std::string NunchukStorage::GetPsbt(Chain chain, const std::string& wallet_id,
                                    const std::string& tx_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetPsbt(tx_id);
}

std::pair<std::string, bool> NunchukStorage::GetPsbtOrRawTx(
    Chain chain, const std::string& wallet_id, const std::string& tx_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetPsbtOrRawTx(tx_id);
}

void NunchukStorage::SaveSilentPaymentMapping(Chain chain,
                                              const std::string& wallet_id,
                                              const std::string& derived_addr,
                                              const std::string& sp_addr) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetWalletDb(chain, wallet_id).SaveSilentPaymentMapping(derived_addr, sp_addr);
}

std::string NunchukStorage::GetSilentPaymentAddress(
    Chain chain, const std::string& wallet_id,
    const std::string& derived_addr) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetSilentPaymentAddress(derived_addr);
}

bool NunchukStorage::SetUtxos(Chain chain, const std::string& wallet_id,
                              const std::string& address,
                              const std::string& utxo) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).SetUtxos(address, utxo);
}

WalletBalances NunchukStorage::GetBalances(Chain chain,
                                           const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto db = GetWalletDb(chain, wallet_id);
  WalletBalances balances;
  balances.balance = db.GetBalance(false);
  balances.unconfirmed_balance = db.GetBalance(true);
  balances.asset_balances = db.GetAssetBalances();
  return balances;
}

std::string NunchukStorage::FillPsbt(Chain chain, const std::string& wallet_id,
                                     const std::string& psbt) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).FillPsbt(psbt);
}

void NunchukStorage::MaybeMigrate(Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto wallets = ListWallets0(chain);
  for (auto&& wallet_id : wallets) {
    auto wallet_db = GetWalletDb(chain, wallet_id);
    wallet_db.MaybeMigrate();
    try {
      wallet_db.GetWallet(true, false);
    } catch (...) {
    }
  }
  auto signers = ListMasterSigners0(chain);
  for (auto&& signer_id : signers) {
    GetSignerDb(chain, signer_id).MaybeMigrate();
  }

  // migrate app state
  auto appstate = GetAppStateDb(chain);
  int64_t current_ver = appstate.GetStorageVersion();
  if (current_ver == STORAGE_VER) return;
  DLOG_F(INFO, "NunchukAppStateDb migrate to version %d", STORAGE_VER);
  appstate.SetStorageVersion(STORAGE_VER);
}

int NunchukStorage::GetChainTip(Chain chain, bool liquid) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).GetChainTip(liquid);
}

bool NunchukStorage::SetChainTip(Chain chain, int value, bool liquid) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).SetChainTip(value, liquid);
}

std::string NunchukStorage::GetSelectedWallet(Chain chain) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).GetSelectedWallet();
}

bool NunchukStorage::SetSelectedWallet(Chain chain, const std::string& value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).SetSelectedWallet(value);
}

std::string NunchukStorage::GetBitBoxPairingData(Chain chain) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).GetBitBoxPairingData();
}

bool NunchukStorage::SetBitBoxPairingData(Chain chain,
                                          const std::string& value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(chain).SetBitBoxPairingData(value);
}

SingleSigner NunchukStorage::GetRemoteSigner(Chain chain,
                                             const std::string& xfp,
                                             const std::string& path) {
  return GetSignerDb(chain, xfp).GetRemoteSigner(path);
}

std::vector<SingleSigner> NunchukStorage::GetRemoteSigners(
    Chain chain, const std::string& xfp) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, xfp).GetRemoteSigners();
}

std::vector<SingleSigner> NunchukStorage::GetRemoteSigners(Chain chain) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto signer_ids = ListMasterSigners0(chain);
  std::vector<SingleSigner> rs;
  for (auto&& signer_id : signer_ids) {
    auto remotes = GetSignerDb(chain, signer_id).GetRemoteSigners();
    for (auto&& signer : remotes) {
      auto existed =
          std::find_if(rs.begin(), rs.end(), [&](const SingleSigner& existed) {
            return existed.get_descriptor() == signer.get_descriptor();
          });

      if (existed != rs.end()) {
        // filter out duplicated signers
        if (existed->get_name() == "import") {
          *existed = std::move(signer);
        }
      } else {
        rs.emplace_back(std::move(signer));
      }
    }
  }
  return rs;
}

bool NunchukStorage::UpdateRemoteSignerType(Chain chain,
                                            const SingleSigner& remotesigner,
                                            SignerType signer_type) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, remotesigner.get_master_fingerprint())
      .UpdateSignerType(signer_type);
}

bool NunchukStorage::DeleteRemoteSigner(Chain chain,
                                        const std::string& master_fingerprint,
                                        const std::string& derivation_path) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, master_fingerprint)
      .DeleteRemoteSigner(derivation_path);
}

bool NunchukStorage::UpdateRemoteSigner(Chain chain,
                                        const SingleSigner& remotesigner) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto signer_db = GetSignerDb(chain, remotesigner.get_master_fingerprint());
  return signer_db.SetRemoteName(remotesigner.get_derivation_path(),
                                 remotesigner.get_name()) &&
         signer_db.SetTags(remotesigner.get_tags()) &&
         signer_db.SetVisible(remotesigner.is_visible());
}

bool NunchukStorage::IsMasterSigner(Chain chain, const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetSignerDb(chain, id).IsMaster();
}

std::pair<int, bool> NunchukStorage::GetAddressIndex(
    Chain chain, const std::string& wallet_id, const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto [index, internal] =
      GetLiquidSupportedWalletDb(chain, wallet_id).GetAddressIndex(address);
  if (index < 0)
    throw StorageException(
        StorageException::ADDRESS_NOT_FOUND,
        strprintf("Address not found wallet_id = '%s'", wallet_id));
  return {index, internal};
}

Amount NunchukStorage::GetAddressBalance(Chain chain,
                                         const std::string& wallet_id,
                                         const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .GetAddressBalance(address);
}

std::map<AssetId, Amount> NunchukStorage::GetAddressAssets(
    Chain chain, const std::string& wallet_id, const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id).GetAddressAssets(address);
}

bool NunchukStorage::MarkAddressAsUsed(Chain chain,
                                       const std::string& wallet_id,
                                       const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).MarkAddressAsUsed(address);
}

std::string NunchukStorage::GetAddressStatus(Chain chain,
                                             const std::string& wallet_id,
                                             const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetAddressStatus(address);
}

std::string NunchukStorage::GetMultisigConfig(Chain chain,
                                              const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return ::GetMultisigConfig(
      GetWalletDb(chain, wallet_id).GetWallet(true, true));
}

bool NunchukStorage::IsValidSignerPassphrase(Chain chain,
                                             const std::string& mastersigner_id,
                                             const std::string& passphrase) {
  std::shared_lock<std::shared_mutex> lock(access_);
  try {
    GetSignerDb(chain, mastersigner_id).GetSoftwareSigner(passphrase);
    return true;
  } catch (...) {
    return false;
  }
}

void NunchukStorage::SendSignerPassphrase(Chain chain,
                                          const std::string& mastersigner_id,
                                          const std::string& passphrase) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetSignerDb(chain, mastersigner_id).GetSoftwareSigner(passphrase);
  signer_passphrase_[ba::to_lower_copy(mastersigner_id)] = passphrase;
}

void NunchukStorage::ClearSignerPassphrase(Chain chain,
                                           const std::string& mastersigner_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  signer_passphrase_.erase(ba::to_lower_copy(mastersigner_id));
}

std::string NunchukStorage::ExportBackup() {
  std::unique_lock<std::shared_mutex> lock(access_);

  auto is_assisted_wallet = [&](const Wallet& wallet) {
    const auto& signers = wallet.get_signers();
    auto server_signer = std::find_if(
        signers.begin(), signers.end(), [](const SingleSigner& signer) {
          return signer.get_type() == SignerType::SERVER ||
                 signer.get_type() == SignerType::PLATFORM;
        });
    return server_signer != signers.end();
  };

  auto exportChain = [&](Chain chain) {
    json rs;
    rs["wallets"] = json::array();
    auto wids = ListWallets0(chain);
    for (auto&& id : wids) {
      try {
        auto wallet_db = GetWalletDb(chain, id);
        auto w = wallet_db.GetWallet(true, true);
        if (is_assisted_wallet(w)) {
          // skip sync assisted wallet
          continue;
        }

        json wallet = {
            {"id", w.get_id()},
            {"name", w.get_name()},
            {"descriptor",
             w.get_descriptor(DefaultDescriptorPath(w.get_signers()))},
            {"create_date", w.get_create_date()},
            {"description", w.get_description()},
            {"pending_signatures", json::array()},
        };
        auto txs = wallet_db.GetTransactions();
        for (auto&& tx : txs) {
          if (tx.get_status() != TransactionStatus::PENDING_SIGNATURES)
            continue;
          json outputs = json::array();
          for (const auto& o : tx.get_outputs()) {
            if (o.userAmount != 0) {
              outputs.push_back(
                  {{"address", o.address}, {"amount", o.userAmount}});
            }
          }
          int change_pos = -1;
          for (size_t i = 0; i < tx.get_outputs().size(); i++) {
            if (tx.get_outputs()[i].isChange) {
              change_pos = static_cast<int>(i);
              break;
            }
          }
          wallet["pending_signatures"].push_back(
              {{"psbt", tx.get_psbt()},
               {"fee", tx.get_fee()},
               {"memo", tx.get_memo()},
               {"change_pos", change_pos},
               {"fee_rate", tx.get_fee_rate()},
               {"subtract_fee_from_amount", tx.subtract_fee_from_amount()},
               {"outputs", outputs}});
        }
        rs["wallets"].push_back(wallet);
      } catch (...) {
      }
    }

    rs["signers"] = json::array();
    rs["tapsigners"] = json::array();
    auto tapprotocolDb = GetTaprotocolDb(chain);
    auto sids = ListMasterSigners0(chain);
    for (auto&& id : sids) {
      auto signerDb = GetSignerDb(chain, id);
      if (signerDb.GetId().empty()) continue;
      if (signerDb.GetSignerType() == SignerType::SERVER ||
          signerDb.GetSignerType() == SignerType::PLATFORM) {
        continue;
      }

      json tags = json::array();
      for (auto&& tag : signerDb.GetTags()) {
        tags.emplace_back(SignerTagToStr(tag));
      }

      const auto type = signerDb.GetSignerType();
      // Older clients reject new signer types; device_model retains identity.
      const auto backup_type = type == SignerType::SATOCHIP_NFC
                                   ? (signerDb.IsMaster() ? SignerType::HARDWARE
                                                          : SignerType::AIRGAP)
                                   : type;
      json signer = {{"id", signerDb.GetId()},
                     {"name", signerDb.GetName()},
                     {"device_type", signerDb.GetDeviceType()},
                     {"signer_type", SignerTypeToStr(backup_type)},
                     {"tags", tags},
                     {"visible", signerDb.IsVisible()},
                     {"device_model", type == SignerType::SATOCHIP_NFC
                                          ? "satochip"
                                          : signerDb.GetDeviceModel()},
                     {"last_health_check", signerDb.GetLastHealthCheck()},
                     {"bip32", json::array()},
                     {"remote", json::array()}};
      if (signerDb.GetDeviceModel() == "tapsigner") {
        try {
          auto tapsignerStatus =
              tapprotocolDb.GetTapsignerStatusFromMasterSigner(
                  signerDb.GetId());
          rs["tapsigners"].push_back(json{
              {"card_ident", tapsignerStatus.get_card_ident()},
              {"master_signer_id", tapsignerStatus.get_master_signer_id()},
              {"birth_height", tapsignerStatus.get_birth_height()},
              {"number_of_backup", tapsignerStatus.get_number_of_backup()},
              {"version", tapsignerStatus.get_version()},
              {"is_testnet", tapsignerStatus.is_testnet()},
          });
        } catch (...) {
          // Don't sync Tapsigner if it doesn't have card_ident
          continue;
        }
      }
      auto singleSigners = signerDb.GetSingleSigners(false);
      for (auto&& singleSigner : singleSigners) {
        signer["bip32"].push_back({{"path", singleSigner.get_derivation_path()},
                                   {"xpub", singleSigner.get_xpub()}});
      }
      auto remoteSigners = signerDb.GetRemoteSigners();
      for (auto&& singleSigner : remoteSigners) {
        signer["remote"].push_back(
            {{"path", singleSigner.get_derivation_path()},
             {"xpub", singleSigner.get_xpub()},
             {"pubkey", singleSigner.get_public_key()},
             {"name", singleSigner.get_name()},
             {"last_health_check", singleSigner.get_last_health_check()}});
      }
      rs["signers"].push_back(signer);
    }

    auto appstate = GetAppStateDb(chain);
    rs["deleted_wallets"] = appstate.GetDeletedWallets();
    rs["deleted_signers"] = appstate.GetDeletedSigners();
    rs["deleted_txs"] = appstate.GetDeletedTransactions();
    return rs;
  };

  time_t ts = std::time(0);
  json data = {{"testnet", exportChain(Chain::TESTNET)},
               {"mainnet", exportChain(Chain::MAIN)},
               {"signet", exportChain(Chain::SIGNET)},
               {"ts", ts}};
  GetAppStateDb(Chain::MAIN).SetLastExportTs(ts);
  return data.dump();
}

bool NunchukStorage::SyncWithBackup(const std::string& dataStr,
                                    std::function<bool(int)> progress) {
  std::unique_lock<std::shared_mutex> lock(access_);

  int percent = 0;

  auto hasTx = [](const std::vector<Transaction>& txs, const std::string& id,
                  bool pendingOnly) {
    auto check = [id, pendingOnly](const Transaction& t) {
      return t.get_txid() == id &&
             (!pendingOnly ||
              t.get_status() == TransactionStatus::PENDING_SIGNATURES);
    };
    return std::any_of(txs.begin(), txs.end(), check);
  };
  auto importChain = [&](Chain chain, json& d) {
    if (d == nullptr) return;
    auto appstate = GetAppStateDb(chain);
    auto tapprotocolDb = GetTaprotocolDb(chain);
    json signers = d["signers"];
    auto dsids = appstate.GetDeletedSigners();
    for (auto&& signer : signers) {
      std::string id = signer["id"];
      if (id.empty()) continue;
      if (std::find(dsids.begin(), dsids.end(), id) != dsids.end()) continue;
      bfs::path db_file = GetSignerDir(chain, id);
      NunchukSignerDb db{chain,
                         id,
                         db_file.string(),
                         passphrase_,
                         internal_encrypt_key_,
                         recovery_mode_};
      if (!signer["name"].get<std::string>().empty()) {
        db.InitSigner(signer["name"],
                      {signer["device_type"], signer["device_model"], id}, "");
        db.SetLastHealthCheck(signer["last_health_check"]);
        for (auto&& ss : signer["bip32"]) {
          db.AddXPub(ss["path"], ss["xpub"], GetBip32Type(ss["path"]));
        }
      }
      for (auto&& ss : signer["remote"]) {
        db.AddRemote(ss["name"], ss["xpub"], ss["pubkey"], ss["path"]);
        db.SetRemoteLastHealthCheck(ss["path"], ss["last_health_check"]);
      }

      if (auto signer_type = signer.find("signer_type");
          signer_type != signer.end()) {
        db.UpdateSignerType(signer.value("device_model", "") == "satochip"
                                ? SignerType::SATOCHIP_NFC
                                : SignerTypeFromStr(*signer_type));
      }

      if (auto signer_tags = signer.find("tags"); signer_tags != signer.end()) {
        std::vector<SignerTag> tags;
        for (std::string tag_str : *signer_tags) {
          tags.emplace_back(SignerTagFromStr(tag_str));
        }
        db.SetTags(tags);
      }
      if (auto signer_visible = signer.find("visible");
          signer_visible != signer.end()) {
        db.SetVisible(*signer_visible);
      }
    }
    if (d["deleted_signers"] != nullptr) {
      std::vector<std::string> deleted_signers = d["deleted_signers"];
      for (auto&& id : deleted_signers) {
        appstate.AddDeletedSigner(id);
        bfs::remove(GetSignerDir(chain, id));
      }
    }

    if (auto tapsigners = d.find("tapsigners"); tapsigners != d.end()) {
      const auto deleted_signers = appstate.GetDeletedSigners();
      for (auto&& tapsigner : *tapsigners) {
        std::string master_signer_id = tapsigner["master_signer_id"];
        if (std::find(deleted_signers.begin(), deleted_signers.end(),
                      master_signer_id) != deleted_signers.end())
          continue;
        const TapsignerStatus status(
            tapsigner["card_ident"], tapsigner["birth_height"],
            tapsigner["number_of_backup"], tapsigner["version"], std::string{},
            tapsigner["is_testnet"], 0, master_signer_id);
        tapprotocolDb.AddTapsigner(status);
      }
    }

    percent += 25;
    progress(percent);

    json wallets = d["wallets"];
    auto dwids = appstate.GetDeletedWallets();
    for (auto&& wallet : wallets) {
      std::string id = wallet["id"];
      if (id.empty()) continue;
      if (std::find(dwids.begin(), dwids.end(), id) != dwids.end()) continue;
      if (!HasWallet(chain, id)) {
        Wallet w = Utils::ParseWalletDescriptor(wallet["descriptor"]);
        w.set_name(wallet["name"]);
        w.set_description(wallet["description"]);
        w.set_create_date(wallet["create_date"]);
        CreateWallet0(chain, w);
      } else {
        auto db = GetWalletDb(chain, id);
        db.SetName(wallet["name"]);
        db.SetDescription(wallet["description"]);
      }

      if (wallet["pending_signatures"] == nullptr) continue;
      auto wallet_db = GetWalletDb(chain, id);
      json pending_txs = wallet["pending_signatures"];
      auto txs = wallet_db.GetTransactions();
      auto dtxids = appstate.GetDeletedTransactions();
      for (auto&& tx : pending_txs) {
        std::string psbt = tx["psbt"];
        PartiallySignedTransaction psbtx = DecodePsbt(psbt);
        std::string tx_id = psbtx.tx.value().GetHash().GetHex();
        if (hasTx(txs, tx_id, false)) continue;
        if (std::find(dtxids.begin(), dtxids.end(), tx_id) != dtxids.end())
          continue;
        std::map<std::string, Amount> outputs;
        for (auto&& output : tx["outputs"]) {
          outputs[output["address"]] = output["amount"];
        }
        try {
          wallet_db.CreatePsbt(psbt, tx["fee"], tx["memo"], tx["change_pos"],
                               outputs, tx["fee_rate"],
                               tx["subtract_fee_from_amount"], {});
        } catch (...) {
        }
      }

      if (d["deleted_txs"] != nullptr) {
        std::vector<std::string> deleted_txs = d["deleted_txs"];
        for (auto&& id : deleted_txs) {
          appstate.AddDeletedTransaction(id);
          if (hasTx(txs, id, true)) wallet_db.DeleteTransaction(id);
        }
      }
    }
    if (d["deleted_wallets"] != nullptr) {
      std::vector<std::string> deleted_wallets = d["deleted_wallets"];
      for (auto&& id : deleted_wallets) {
        appstate.AddDeletedWallet(id);
        bfs::remove(GetWalletDir(chain, id));
      }
    }
    percent += 25;
    progress(percent);
  };

  auto appState = GetAppStateDb(Chain::MAIN);
  json data = json::parse(dataStr);
  time_t ts = data["ts"];
  if (ts != appState.GetLastExportTs()) {
    importChain(Chain::TESTNET, data["testnet"]);
    importChain(Chain::MAIN, data["mainnet"]);
    importChain(Chain::SIGNET, data["signet"]);
  } else {
    progress(100);
  }
  return appState.SetLastSyncTs(ts);
}

time_t NunchukStorage::GetLastSyncTs() {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).GetLastSyncTs();
}

time_t NunchukStorage::GetLastExportTs() {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).GetLastExportTs();
}

std::vector<PrimaryKey> NunchukStorage::GetPrimaryKeys(Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetPrimaryDb(chain).GetPrimaryKeys();
}

bool NunchukStorage::AddPrimaryKey(Chain chain, const PrimaryKey& key) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetPrimaryDb(chain).AddPrimaryKey(key);
}

bool NunchukStorage::RemovePrimaryKey(Chain chain, const std::string& account) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetPrimaryDb(chain).RemovePrimaryKey(account);
}

bool NunchukStorage::AddTapsigner(Chain chain, const TapsignerStatus& status) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetTaprotocolDb(chain).AddTapsigner(status);
}
TapsignerStatus NunchukStorage::GetTapsignerStatusFromCardIdent(
    Chain chain, const std::string& card_ident) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetTaprotocolDb(chain).GetTapsignerStatusFromCardIdent(card_ident);
}
TapsignerStatus NunchukStorage::GetTapsignerStatusFromMasterSigner(
    Chain chain, const std::string& master_signer_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetTaprotocolDb(chain).GetTapsignerStatusFromMasterSigner(
      master_signer_id);
}

bool NunchukStorage::DeleteTapsigner(Chain chain,
                                     const std::string& master_signer_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetTaprotocolDb(chain).DeleteTapsigner(master_signer_id);
}

void NunchukStorage::ForceRefresh(Chain chain, const std::string& wallet_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetWalletDb(chain, wallet_id).ForceRefresh();
}

bool NunchukStorage::UpdateCoinMemo(Chain chain, const std::string& wallet_id,
                                    const std::string& tx_id, int vout,
                                    const std::string& memo) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdateCoinMemo(tx_id, vout, memo);
}

bool NunchukStorage::LockCoin(Chain chain, const std::string& wallet_id,
                              const std::string& tx_id, int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).LockCoin(tx_id, vout);
}

bool NunchukStorage::UnlockCoin(Chain chain, const std::string& wallet_id,
                                const std::string& tx_id, int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UnlockCoin(tx_id, vout);
}

CoinTag NunchukStorage::CreateCoinTag(Chain chain, const std::string& wallet_id,
                                      const std::string& name,
                                      const std::string& color) {
  std::unique_lock<std::shared_mutex> lock(access_);
  int id = GetWalletDb(chain, wallet_id).CreateCoinTag(name, color);
  return {id, name, color};
}

std::vector<CoinTag> NunchukStorage::GetCoinTags(Chain chain,
                                                 const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetCoinTags();
}

bool NunchukStorage::UpdateCoinTag(Chain chain, const std::string& wallet_id,
                                   const CoinTag& tag) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).UpdateCoinTag(tag);
}

bool NunchukStorage::DeleteCoinTag(Chain chain, const std::string& wallet_id,
                                   int tag_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).DeleteCoinTag(tag_id);
}

bool NunchukStorage::AddToCoinTag(Chain chain, const std::string& wallet_id,
                                  int tag_id, const std::string& tx_id,
                                  int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).AddToCoinTag(tag_id, tx_id, vout);
}

bool NunchukStorage::RemoveFromCoinTag(Chain chain,
                                       const std::string& wallet_id, int tag_id,
                                       const std::string& tx_id, int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).RemoveFromCoinTag(tag_id, tx_id, vout);
}

std::vector<UnspentOutput> NunchukStorage::GetCoinByTag(
    Chain chain, const std::string& wallet_id, int tag_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto coin = GetWalletDb(chain, wallet_id).GetCoinByTag(tag_id);
  auto check = [&](const UnspentOutput& output) {
    std::string c = strprintf("%s:%d", output.get_txid(), output.get_vout());
    return std::find(coin.begin(), coin.end(), c) == coin.end();
  };

  auto utxo = GetUtxos0(chain, wallet_id);
  utxo.erase(std::remove_if(utxo.begin(), utxo.end(), check), utxo.end());
  return utxo;
}

CoinCollection NunchukStorage::CreateCoinCollection(
    Chain chain, const std::string& wallet_id, const std::string& name) {
  std::unique_lock<std::shared_mutex> lock(access_);
  int id = GetWalletDb(chain, wallet_id).CreateCoinCollection(name);
  return {id, name};
}

std::vector<CoinCollection> NunchukStorage::GetCoinCollections(
    Chain chain, const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetCoinCollections();
}

bool NunchukStorage::UpdateCoinCollection(Chain chain,
                                          const std::string& wallet_id,
                                          const CoinCollection& collection,
                                          bool apply_to_existing_coins) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id)
      .UpdateCoinCollection(collection, apply_to_existing_coins);
}

bool NunchukStorage::DeleteCoinCollection(Chain chain,
                                          const std::string& wallet_id,
                                          int collection_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).DeleteCoinCollection(collection_id);
}

bool NunchukStorage::AddToCoinCollection(Chain chain,
                                         const std::string& wallet_id,
                                         int collection_id,
                                         const std::string& tx_id, int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id)
      .AddToCoinCollection(collection_id, tx_id, vout);
}

bool NunchukStorage::RemoveFromCoinCollection(Chain chain,
                                              const std::string& wallet_id,
                                              int collection_id,
                                              const std::string& tx_id,
                                              int vout) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id)
      .RemoveFromCoinCollection(collection_id, tx_id, vout);
}

std::vector<UnspentOutput> NunchukStorage::GetCoinInCollection(
    Chain chain, const std::string& wallet_id, int collection_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  auto coin = GetWalletDb(chain, wallet_id).GetCoinInCollection(collection_id);
  auto check = [&](const UnspentOutput& output) {
    std::string c = strprintf("%s:%d", output.get_txid(), output.get_vout());
    return std::find(coin.begin(), coin.end(), c) == coin.end();
  };

  auto utxo = GetUtxos0(chain, wallet_id);
  utxo.erase(std::remove_if(utxo.begin(), utxo.end(), check), utxo.end());
  return utxo;
}

std::string NunchukStorage::ExportCoinControlData(
    Chain chain, const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).ExportCoinControlData();
}

bool NunchukStorage::ImportCoinControlData(Chain chain,
                                           const std::string& wallet_id,
                                           const std::string& data, bool force,
                                           bool merge) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id)
      .ImportCoinControlData(data, force, merge);
}

std::string NunchukStorage::ExportBIP329(Chain chain,
                                         const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).ExportBIP329();
}

void NunchukStorage::ImportBIP329(Chain chain, const std::string& wallet_id,
                                  const std::string& data) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).ImportBIP329(data);
}

bool NunchukStorage::IsMyAddress(Chain chain, const std::string& wallet_id,
                                 const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id).IsMyAddress(address);
}

std::string NunchukStorage::GetAddressPath(Chain chain,
                                           const std::string& wallet_id,
                                           const std::string& address) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id).GetAddressPath(address);
}

std::string NunchukStorage::GetAddressPath(Chain chain,
                                           const std::string& wallet_id,
                                           const std::string& address,
                                           const SingleSigner& signer) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetLiquidSupportedWalletDb(chain, wallet_id)
      .GetAddressPath(address, signer);
}

std::vector<std::vector<UnspentOutput>> NunchukStorage::GetAncestry(
    Chain chain, const std::string& wallet_id, const std::string& tx_id,
    int vout) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetAncestry(tx_id, vout);
}

Transaction NunchukStorage::ImportDummyTx(
    Chain chain, const std::string& wallet_id, const std::string& id,
    const std::string& body, const std::vector<std::string>& tokens) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).ImportDummyTx(id, body, tokens);
}

RequestTokens NunchukStorage::SaveDummyTxRequestToken(
    Chain chain, const std::string& wallet_id, const std::string& id,
    const std::string& token) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).SaveDummyTxRequestToken(id, token);
}

bool NunchukStorage::DeleteDummyTx(Chain chain, const std::string& wallet_id,
                                   const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).DeleteDummyTx(id);
}

RequestTokens NunchukStorage::GetDummyTxRequestToken(
    Chain chain, const std::string& wallet_id, const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetDummyTxRequestToken(id);
}

std::map<std::string, Transaction> NunchukStorage::GetDummyTxs(
    Chain chain, const std::string& wallet_id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetDummyTxs();
}

Transaction NunchukStorage::GetDummyTx(Chain chain,
                                       const std::string& wallet_id,
                                       const std::string& id) {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetWalletDb(chain, wallet_id).GetDummyTx(id);
}

int NunchukStorage::GetHotWalletId() {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).GetHotWalletId();
}

bool NunchukStorage::SetHotWalletId(int value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).SetHotWalletId(value);
}

int NunchukStorage::GetLiquidWalletId() {
  std::shared_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).GetLiquidWalletId();
}

bool NunchukStorage::SetLiquidWalletId(int value) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetAppStateDb(Chain::MAIN).SetLiquidWalletId(value);
}

void NunchukStorage::InitDataDir(const bfs::path& dir) {
  for (const char* chain : {"testnet", "mainnet", "signet"}) {
    bfs::create_directories(dir / chain / "wallets");
    bfs::create_directories(dir / chain / "signers");
  }
  bfs::create_directories(dir / "tmp");
}

bfs::path NunchukStorage::GetDecoyPath(const std::string& pin) const {
  if (pin.empty()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER, "Pin is empty");
  }
  return basedatadir_ / Sha256Hex("decoy-" + pin);
}

bool NunchukStorage::NewDecoyPin(const std::string& pin) {
  bfs::path db_folder = GetDecoyPath(pin);
  InitDataDir(db_folder);
  WriteFile((db_folder / "decoy").string(), pin);
  return true;
}

bool NunchukStorage::IsExistingDecoyPin(const std::string& pin) {
  bfs::path db_folder = GetDecoyPath(pin);
  return bfs::is_directory(db_folder);
}

std::vector<std::string> NunchukStorage::ListDecoyPin() {
  std::vector<std::string> rs;
  for (auto&& entry : bfs::directory_iterator(basedatadir_)) {
    if (bfs::is_directory(entry)) {
      bfs::path decoyfile = entry.path() / "decoy";
      try {
        if (bfs::exists(decoyfile)) {
          rs.push_back(LoadFile(decoyfile.string()));
        }
      } catch (...) {
      }
    }
  }
  return rs;
}

bool NunchukStorage::ChangeDecoyPin(const std::string& old_pin,
                                    const std::string& new_pin) {
  bfs::path old_db_folder = GetDecoyPath(old_pin);
  bfs::path new_db_folder = GetDecoyPath(new_pin);
  if (!bfs::is_directory(old_db_folder)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "Old pin does not exist");
  }
  if (bfs::is_directory(new_db_folder)) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "New pin already exists");
  }
  bfs::rename(old_db_folder, new_db_folder);
  if (!bfs::is_directory(new_db_folder)) return false;
  WriteFile((new_db_folder / "decoy").string(), new_pin);
  return true;
}

Wallet NunchukStorage::CreateDecoyWallet(Chain chain, const Wallet& wallet,
                                         const std::string& pin) {
  std::unique_lock<std::shared_mutex> lock(access_);
  bfs::path db_folder = GetDecoyPath(pin);

  const AddressType at = wallet.get_address_type();
  const WalletType wt = wallet.get_wallet_type();

  const auto save_true_signer = [&](SingleSigner signer) {
    if (signer.get_xpub().empty()) {
      throw NunchukException(NunchukException::INVALID_PARAMETER,
                             "XPUB is empty");
    }
    const std::string id = signer.get_master_fingerprint();
    bfs::path signer_file = GetSignerDir(chain, id);
    bfs::path decoy_file = GetSignerDir0(db_folder, chain, id);

    NunchukSignerDb signer_db{chain,
                              id,
                              signer_file.string(),
                              passphrase_,
                              internal_encrypt_key_,
                              recovery_mode_};
    if (!bfs::exists(decoy_file) && signer_db.IsMaster()) {
      int index = GetIndexFromPath(wt, at, signer.get_derivation_path());
      if (FormalizePath(GetBip32Path(chain, wt, at, index)) ==
          FormalizePath(signer.get_derivation_path())) {
        signer_db.AddXPub(wt, at, index, signer.get_xpub());
        signer_db.UseIndex(wt, at, index, true);
      } else {
        // custom derivation path
        signer_db.AddXPub(signer.get_derivation_path(), signer.get_xpub(),
                          "custom");
      }
      if (passphrase_.empty()) {
        bfs::copy_file(signer_file, decoy_file);
      } else {
        signer_db.DecryptDb(decoy_file.string());
        NunchukSignerDb{
            chain,         id, decoy_file.string(), "", internal_encrypt_key_,
            recovery_mode_}
            .RemoveSecretMaterial();
      }
      return signer;
    }
    NunchukSignerDb decoy_db{
        chain,         id, decoy_file.string(), "", internal_encrypt_key_,
        recovery_mode_};
    if (decoy_db.IsMaster()) {
      int index = GetIndexFromPath(wt, at, signer.get_derivation_path());
      if (FormalizePath(GetBip32Path(chain, wt, at, index)) ==
          FormalizePath(signer.get_derivation_path())) {
        decoy_db.AddXPub(wt, at, index, signer.get_xpub());
        decoy_db.UseIndex(wt, at, index, true);
      } else {
        // custom derivation path
        decoy_db.AddXPub(signer.get_derivation_path(), signer.get_xpub(),
                         "custom");
      }
    } else {
      decoy_db.AddRemote(signer.get_name(), signer.get_xpub(),
                         signer.get_public_key(), signer.get_derivation_path(),
                         true, signer.get_type());
    }
    return signer;
  };

  auto id = wallet.get_id();
  bfs::path wallet_file = GetWalletDir0(db_folder, chain, id);
  if (bfs::exists(wallet_file)) {
    throw StorageException(StorageException::WALLET_EXISTED,
                           strprintf("Wallet already exists! id = '%s'", id));
  }
  auto taprotocol_db = GetTaprotocolDb(chain, db_folder);
  auto true_taprotocol_db = GetTaprotocolDb(chain);
  std::vector<SingleSigner> true_signers;
  for (auto&& signer : wallet.get_signers()) {
    true_signers.emplace_back(save_true_signer(signer));
    try {
      taprotocol_db.AddTapsigner(
          true_taprotocol_db.GetTapsignerStatusFromMasterSigner(
              signer.get_master_fingerprint()));
    } catch (...) {
    }
  }
  bfs::path real_wallet_file = GetWalletDir(chain, id);
  if (bfs::exists(real_wallet_file)) {
    if (passphrase_.empty()) {
      bfs::copy_file(real_wallet_file, wallet_file);
    } else {
      auto wallet_db = GetWalletDb(chain, id);
      wallet_db.DecryptDb(wallet_file.string());
    }
  } else {
    NunchukWalletDb wallet_db{
        chain,         id, wallet_file.string(), "", internal_encrypt_key_,
        recovery_mode_};
    wallet_db.InitWallet(wallet);
  }

  Wallet true_wallet = wallet;
  true_wallet.set_signers(true_signers);
  return true_wallet;
}

std::pair<std::string, std::string> NunchukStorage::GetGroupDeviceInfo(
    Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetDeviceInfo();
}

bool NunchukStorage::SetGroupDeviceInfo(Chain chain, const std::string& token,
                                        const std::string& uid) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetGroupDb(chain).SetDeviceInfo(token, uid);
  return true;
}

std::pair<std::string, std::string> NunchukStorage::GetGroupEphemeralKey(
    Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetEphemeralKey();
}

bool NunchukStorage::SetGroupEphemeralKey(Chain chain, const std::string& pub,
                                          const std::string& priv) {
  std::unique_lock<std::shared_mutex> lock(access_);
  GetGroupDb(chain).SetEphemeralKey(pub, priv);
  return true;
}

std::vector<std::string> NunchukStorage::GetGroupSandboxIds(Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetSandboxIds();
}

std::vector<std::string> NunchukStorage::AddGroupSandboxId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.AddSandboxId(id);
  return db.GetSandboxIds();
}

std::vector<std::string> NunchukStorage::RemoveGroupSandboxId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.RemoveSandboxId(id);
  return db.GetSandboxIds();
}

std::vector<std::string> NunchukStorage::GetGroupWalletIds(Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetWalletIds();
}

std::vector<std::string> NunchukStorage::AddGroupWalletId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.AddWalletId(id);
  return db.GetWalletIds();
}

std::vector<std::string> NunchukStorage::RemoveGroupWalletId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.RemoveWalletId(id);
  return db.GetWalletIds();
}

std::vector<std::string> NunchukStorage::GetDeprecatedGroupWalletIds(
    Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetDeprecatedIds();
}

std::vector<std::string> NunchukStorage::AddDeprecatedGroupWalletId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.AddDeprecatedId(id);
  return db.GetDeprecatedIds();
}

std::vector<std::string> NunchukStorage::RemoveDeprecatedGroupWalletId(
    Chain chain, const std::string& id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  auto db = GetGroupDb(chain);
  db.RemoveDeprecatedId(id);
  return db.GetDeprecatedIds();
}

std::string NunchukStorage::GetLastEvent(Chain chain,
                                         const std::string& wallet_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetLastEvent(wallet_id);
}

void NunchukStorage::SetReadEvent(Chain chain, const std::string& wallet_id,
                                  const std::string& event_id) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).SetReadEvent(wallet_id, event_id);
}

std::map<std::string, int> NunchukStorage::GetGroupReplaceStatus(Chain chain) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).GetReplaceStatus();
}

bool NunchukStorage::SetGroupReplaceStatus(Chain chain,
                                           const std::string& group_id,
                                           bool status) {
  std::unique_lock<std::shared_mutex> lock(access_);
  return GetGroupDb(chain).SetReplaceStatus(group_id, status);
}

}  // namespace nunchuk
