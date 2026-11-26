/*
 * This file is part of libnunchuk (https://github.com/nunchuk-io/libnunchuk).
 * Copyright (C) 2026 Nunchuk
 * Distributed under the GNU General Public License, version 3.
 */
#ifndef NUNCHUK_ONEKEY_SESSION_HPP
#define NUNCHUK_ONEKEY_SESSION_HPP

#include <chrono>
#include <mutex>
#include <optional>
#include <nunchuk.h>
#include "utils/onekey/psbt.hpp"
#include "utils/onekey/wire_framer.hpp"

namespace nunchuk::onekey {

class OneKeySession {
 public:
  OneKeySession(Chain chain, OneKeyTransport transport);
  ~OneKeySession();
  OneKeyStep initialize();
  OneKeyStep onData(std::span<const unsigned char> data);
  // Arm the platform timer on WRITE, AWAITING_USER and RECONNECT. A zero
  // delay is due immediately for an active wait. READ_MORE keeps the timer.
  std::chrono::milliseconds remainingTimeout() const;
  OneKeyStep onTimeout();
  // After RECONNECT, reopen the transport without replacing the session or
  // calling onDisconnected(), then resume. Discard I/O from the old link.
  OneKeyStep resume();
  OneKeyStep providePin(const std::string& pin);
  OneKeyStep enterPinOnDevice();
  OneKeyStep providePassphrase(const std::string& passphrase);
  OneKeyStep enterPassphraseOnDevice(bool attach_to_pin = false);
  OneKeyStep cancel();
  OneKeyStep onDisconnected();

  OneKeyStep getExtendedPublicKey(
      const std::string& derivation_path,
      const GetExtendedPublicKeyOptions& options = {});
  OneKeyStep getMasterFingerprint();
  OneKeyStep getWalletAddress(const Wallet& wallet, uint32_t address_index,
                              const WalletAddressOptions& options = {});
  OneKeyStep signMessage(const std::string& derivation_path,
                         const std::string& message);
  OneKeyStep signPsbt(const Wallet& wallet, const std::string& psbt);

  bool initialized() const;
  OneKeyDeviceInfo deviceInfo() const;
  OneKeyValue result() const;
  template <typename T>
  T result() const {
    return std::get<T>(result());
  }

 private:
  friend class OneKeyManager;

  enum class SessionState { UNINITIALIZED, READY, FAILED };
  enum class Protocol { V1, V2 };
  enum class Command {
    NONE,
    INITIALIZE,
    XPUB,
    FINGERPRINT,
    ADDRESS,
    MESSAGE,
    PSBT
  };
  enum class Phase {
    NONE,
    GET_FEATURES,
    GET_FEATURES_REPLY,
    FEATURES,
    XPUB,
    FINGERPRINT,
    ACCOUNT_KEY,
    MESSAGE_KEY,
    ADDRESS,
    MESSAGE,
    TX,
    RAW_PSBT,
    CANCEL
  };
  enum class Prompt { NONE, PIN, PASSPHRASE };
  enum class V2Phase {
    NONE,
    PROBE,
    PROBE_REPLY,
    RECONNECT,
    INFO,
    PROTOCOL,
    STATUS,
    UNLOCK,
    VERIFY_UNLOCK,
    SELECT,
    SESSION
  };

  OneKeyStep handleV2Response(uint16_t type, const nlohmann::json& response);
  OneKeyStep resumeV2Wallet();
  void clearV2Wallet();
  void continueSequenceFrom(const OneKeySession& previous);

  void requireAvailable(bool require_initialized = true) const;
  void begin(Command command);
  void resetCommand();
  OneKeyStep startInitialization(bool probe_v1 = false);
  OneKeyStep send(uint16_t type,
                  const nlohmann::json& data = nlohmann::json::object());
  OneKeyStep startPublicKeyRequest(std::vector<uint32_t> path, Phase phase);
  OneKeyStep sendPublicKey();
  OneKeyStep handleResponse(uint16_t type, const nlohmann::json& response);
  OneKeyStep continueWallet();
  OneKeyStep finish(OneKeyValue value);
  OneKeyStep fail(OneKeyErrorCode code, const std::string& message,
                  int device_code = 0);

  mutable std::mutex mutex_;
  Chain chain_;
  OneKeyTransport transport_;
  WireFramer framer_;
  Protocol protocol_ = Protocol::V2;
  V2Framer v2_framer_;
  V2Phase v2_phase_ = V2Phase::NONE;
  UserInteraction v2_key_interaction_ = UserInteraction::NONE;
  std::string v2_session_id_;
  std::string v2_wallet_address_;
  SessionState state_ = SessionState::UNINITIALIZED;
  std::optional<std::chrono::steady_clock::time_point> deadline_;
  bool on_device_entry_ = false;
  bool attach_pin_available_ = false;
  bool passphrase_required_on_device_ = false;
  OneKeyDeviceInfo device_info_;
  Command command_ = Command::NONE;
  Phase phase_ = Phase::NONE;
  Prompt prompt_ = Prompt::NONE;
  UserInteraction interaction_ = UserInteraction::NONE;
  OneKeyValue result_;
  std::vector<uint32_t> path_;
  std::string fingerprint_;
  std::optional<Wallet> wallet_;
  uint32_t address_index_ = 0;
  WalletAddressOptions address_options_;
  std::string expected_address_;
  std::string message_;
  std::string message_public_key_;
  std::string psbt_;
  std::optional<PreparedPsbt> prepared_;
  std::vector<std::string> signatures_;
};

}  // namespace nunchuk::onekey
#endif  // NUNCHUK_ONEKEY_SESSION_HPP
