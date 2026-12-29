/*
 * This file is part of libnunchuk (https://github.com/nunchuk-io/libnunchuk).
 * Copyright (C) 2026 Nunchuk
 * Distributed under the GNU General Public License, version 3.
 */
#include "utils/onekey/onekey_session.hpp"

#include <algorithm>
#include <stdexcept>
#include <common/signmessage.h>
#include <key_io.h>
#include <script/signingprovider.h>
#include <support/cleanse.h>
#include <util/strencodings.h>
#include <util/string.h>
#include "utils/bitbox/bitcoin.hpp"
#include "utils/onekey/bitcoin.hpp"
#include "utils/onekey/protobuf.hpp"

namespace nunchuk::onekey {
using namespace std::chrono_literals;
using json = nlohmann::json;

OneKeySession::OneKeySession(Chain chain, OneKeyTransport transport)
    : chain_(chain),
      transport_(transport),
      framer_(transport),
      v2_framer_(transport) {}

OneKeySession::~OneKeySession() { clearV2Wallet(); }

void OneKeySession::continueSequenceFrom(const OneKeySession& previous) {
  std::lock_guard<std::mutex> lock(previous.mutex_);
  v2_framer_.next_sequence_ = previous.v2_framer_.next_sequence_;
}

void OneKeySession::clearV2Wallet() {
  if (!v2_session_id_.empty())
    memory_cleanse(v2_session_id_.data(), v2_session_id_.size());
  v2_session_id_.clear();
  v2_wallet_address_.clear();
}

void OneKeySession::requireAvailable(bool require_initialized) const {
  if (command_ != Command::NONE)
    throw std::logic_error("OneKey command is already in progress");
  if (state_ == SessionState::FAILED)
    throw std::logic_error("Reconnect OneKey and create a new session");
  if (require_initialized &&
      (state_ != SessionState::READY || !device_info_.initialized)) {
    throw std::logic_error("OneKey device is not initialized");
  }
  if (chain_ != Utils::GetChain())
    throw std::logic_error("OneKey session network changed");
}

void OneKeySession::resetCommand() {
  deadline_.reset();
  command_ = Command::NONE;
  phase_ = Phase::NONE;
  prompt_ = Prompt::NONE;
  interaction_ = UserInteraction::NONE;
  on_device_entry_ = false;
  attach_pin_available_ = false;
  passphrase_required_on_device_ = false;
  wallet_.reset();
  prepared_.reset();
  signatures_.clear();
  path_.clear();
  fingerprint_.clear();
  message_.clear();
  message_public_key_.clear();
  expected_address_.clear();
  psbt_.clear();
  framer_.reset();
  v2_phase_ = V2Phase::NONE;
}

void OneKeySession::begin(Command command) {
  resetCommand();
  result_ = std::monostate{};
  command_ = command;
}

OneKeyStep OneKeySession::send(uint16_t type, const json& data) {
  auto bytes = proto::Encode(type, data);
  OneKeyStep step;
  step.type = OneKeyStepType::WRITE;
  step.interaction = interaction_;
  step.writes = protocol_ == Protocol::V2
                    ? v2_framer_.encode(type, bytes)
                    : WireFramer::encode(type, bytes);
  if (!bytes.empty()) memory_cleanse(bytes.data(), bytes.size());
  auto timeout = 120s;
  if (phase_ == Phase::CANCEL) {
    timeout = 10s;
  } else if (type == proto::V2_PING) {
    timeout = transport_ == OneKeyTransport::BLE ? 10s : 1s;
  } else if (type == proto::GET_FEATURES || type == proto::INITIALIZE) {
    timeout = transport_ == OneKeyTransport::BLE ? 3s : 5s;
  }
  deadline_ = std::chrono::steady_clock::now() + timeout;
  return step;
}

OneKeyStep OneKeySession::startPublicKeyRequest(std::vector<uint32_t> path,
                                                Phase phase) {
  path_ = std::move(path);
  phase_ = phase;
  if (protocol_ == Protocol::V2) {
    // Bind the wallet before the first key request of each operation.
    v2_key_interaction_ = interaction_;
    v2_phase_ = V2Phase::STATUS;
    return send(proto::V2_DEVICE_STATUS_GET);
  }
  return sendPublicKey();
}

OneKeyStep OneKeySession::sendPublicKey() {
  const bool display = interaction_ == UserInteraction::EXPORT_PUBLIC_KEY;
  return send(proto::GET_PUBLIC_KEY, {{"address_n", path_},
                                      {"coin_name", CoinName(chain_)},
                                      {"show_display", display}});
}

OneKeyStep OneKeySession::initialize() {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable(false);
  return startInitialization(state_ == SessionState::UNINITIALIZED &&
                             transport_ == OneKeyTransport::BLE);
}

OneKeyStep OneKeySession::startInitialization(bool probe_v1) {
  begin(Command::INITIALIZE);
  state_ = SessionState::UNINITIALIZED;
  clearV2Wallet();
  v2_framer_.reset();
  if (probe_v1) {
    protocol_ = Protocol::V1;
    phase_ = Phase::GET_FEATURES;
    return send(proto::GET_FEATURES);
  }
  if (protocol_ == Protocol::V2) {
    v2_phase_ = V2Phase::PROBE;
    return send(proto::V2_PING, {{"message", "protocol-v2-probe"}});
  }
  phase_ = Phase::FEATURES;
  return send(proto::INITIALIZE);
}

std::chrono::milliseconds OneKeySession::remainingTimeout() const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!deadline_) return 0ms;
  const auto remaining = *deadline_ - std::chrono::steady_clock::now();
  return std::max(0ms, std::chrono::ceil<std::chrono::milliseconds>(remaining));
}

OneKeyStep OneKeySession::onTimeout() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (command_ == Command::NONE)
    throw std::logic_error("No OneKey command to time out");
  if (chain_ != Utils::GetChain())
    return fail(OneKeyErrorCode::SESSION_LOST,
                "OneKey session network changed");
  if (phase_ == Phase::GET_FEATURES) {
    protocol_ = Protocol::V2;
    return startInitialization();
  }
  if (v2_phase_ == V2Phase::PROBE && phase_ != Phase::CANCEL) {
    // On BLE a sleeping Classic can ignore both probes. Initialize wakes it.
    protocol_ = Protocol::V1;
    if (transport_ == OneKeyTransport::USB) {
      v2_phase_ = V2Phase::RECONNECT;
      OneKeyStep step;
      step.type = OneKeyStepType::RECONNECT;
      deadline_ = std::chrono::steady_clock::now() + 10s;
      return step;
    }
    return startInitialization();
  }
  return fail(phase_ == Phase::CANCEL ? OneKeyErrorCode::USER_CANCELLED
                                     : OneKeyErrorCode::TIMEOUT,
              phase_ == Phase::CANCEL ? "OneKey operation cancelled"
                                      : "OneKey timed out; reconnect and retry");
}

OneKeyStep OneKeySession::resume() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (v2_phase_ != V2Phase::RECONNECT)
    throw std::logic_error("OneKey is not waiting for a transport reconnect");
  if (chain_ != Utils::GetChain())
    return fail(OneKeyErrorCode::SESSION_LOST,
                "OneKey session network changed");
  return startInitialization();
}

OneKeyStep OneKeySession::getExtendedPublicKey(
    const std::string& path, const GetExtendedPublicKeyOptions& options) {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable();
  auto keypath = ParseKeypath(path);
  begin(Command::XPUB);
  interaction_ = options.check_on_device ? UserInteraction::EXPORT_PUBLIC_KEY
                                         : UserInteraction::NONE;
  return startPublicKeyRequest(std::move(keypath), Phase::XPUB);
}

OneKeyStep OneKeySession::getMasterFingerprint() {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable();
  begin(Command::FINGERPRINT);
  return startPublicKeyRequest({0x80000000}, Phase::FINGERPRINT);
}

OneKeyStep OneKeySession::getWalletAddress(
    const Wallet& wallet, uint32_t index, const WalletAddressOptions& options) {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable();
  ValidateWallet(wallet);
  const auto address = WalletAddress(wallet, options.change, index);
  begin(Command::ADDRESS);
  wallet_ = wallet;
  address_index_ = index;
  address_options_ = options;
  expected_address_ = address;
  return startPublicKeyRequest({0x80000000}, Phase::FINGERPRINT);
}

OneKeyStep OneKeySession::signMessage(const std::string& path,
                                      const std::string& message) {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable();
  auto keypath = ParseKeypath(path);
  if (message.size() > 1024 * 1024)
    throw std::invalid_argument("OneKey message is too large");
  begin(Command::MESSAGE);
  message_ = message;
  return startPublicKeyRequest(std::move(keypath), Phase::MESSAGE_KEY);
}

OneKeyStep OneKeySession::signPsbt(const Wallet& wallet,
                                   const std::string& psbt) {
  std::lock_guard<std::mutex> lock(mutex_);
  requireAvailable();
  ValidateWallet(wallet);
  if (psbt.size() > WireFramer::MAX_MESSAGE_SIZE)
    throw std::invalid_argument("OneKey PSBT is too large");
  begin(Command::PSBT);
  wallet_ = wallet;
  psbt_ = psbt;
  return startPublicKeyRequest({0x80000000}, Phase::FINGERPRINT);
}

OneKeyStep OneKeySession::providePin(const std::string& pin) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (prompt_ != Prompt::PIN)
    throw std::logic_error("OneKey is not waiting for a PIN");
  if (pin.empty() || pin.size() > 50 ||
      pin.find_first_not_of("123456789") != std::string::npos) {
    throw std::invalid_argument("Invalid OneKey matrix PIN");
  }
  auto step = send(proto::PIN_MATRIX_ACK, {{"pin", pin}});
  prompt_ = Prompt::NONE;
  return step;
}

OneKeyStep OneKeySession::enterPinOnDevice() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (prompt_ != Prompt::PIN)
    throw std::logic_error("OneKey is not waiting for a PIN");
  if (device_info_.model == OneKeyModel::PRO)
    throw std::logic_error("Unexpected Pro matrix PIN request");
  prompt_ = Prompt::NONE;
  on_device_entry_ = true;
  return send(proto::PIN_ON_DEVICE);
}

OneKeyStep OneKeySession::providePassphrase(const std::string& passphrase) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (prompt_ != Prompt::PASSPHRASE)
    throw std::logic_error("OneKey is not waiting for a passphrase");
  if (passphrase_required_on_device_)
    throw std::logic_error("Enter the passphrase on OneKey");
  if (passphrase.size() > 50 || passphrase.find('\0') != std::string::npos) {
    throw std::invalid_argument("OneKey passphrase must be at most 50 bytes");
  }
  auto step = protocol_ == Protocol::V2
                  ? send(proto::V2_SESSION_ASK_PASSPHRASE,
                         {{"passphrase", passphrase}, {"on_device", false}})
                  : send(proto::PASSPHRASE_ACK, {{"passphrase", passphrase}});
  prompt_ = Prompt::NONE;
  return step;
}

OneKeyStep OneKeySession::enterPassphraseOnDevice(bool attach_to_pin) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (prompt_ != Prompt::PASSPHRASE)
    throw std::logic_error("OneKey is not waiting for a passphrase");
  if (attach_to_pin ? !attach_pin_available_
                    : !device_info_.passphrase_on_device &&
                          !passphrase_required_on_device_) {
    throw std::logic_error(
        "OneKey does not support this passphrase entry mode");
  }
  prompt_ = Prompt::NONE;
  on_device_entry_ = true;
  if (protocol_ == Protocol::V2) {
    interaction_ = attach_to_pin ? UserInteraction::UNLOCK_DEVICE
                                 : UserInteraction::ENTER_PASSPHRASE;
    return attach_to_pin
               ? send(proto::V2_SESSION_ASK_PIN, {{"type", 3}})
               : send(proto::V2_SESSION_ASK_PASSPHRASE, {{"on_device", true}});
  }
  return send(proto::PASSPHRASE_ACK, attach_to_pin
                                         ? json{{"on_device_attach_pin", true}}
                                         : json{{"on_device", true}});
}

OneKeyStep OneKeySession::cancel() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (command_ == Command::NONE)
    throw std::logic_error("No OneKey command to cancel");
  if (v2_phase_ == V2Phase::RECONNECT)
    return fail(OneKeyErrorCode::USER_CANCELLED, "OneKey operation cancelled");
  phase_ = Phase::CANCEL;
  prompt_ = Prompt::NONE;
  framer_.reset();
  return send(protocol_ == Protocol::V1 && on_device_entry_
                  ? proto::INITIALIZE
                  : proto::CANCEL);
}

OneKeyStep OneKeySession::onDisconnected() {
  std::lock_guard<std::mutex> lock(mutex_);
  return fail(OneKeyErrorCode::SESSION_LOST,
              "OneKey disconnected; reconnect and create a new session");
}

OneKeyStep OneKeySession::onData(std::span<const unsigned char> data) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (command_ == Command::NONE)
    return fail(OneKeyErrorCode::INVALID_STATE,
                "Unexpected OneKey data without a pending command");
  if (v2_phase_ == V2Phase::RECONNECT)
    return fail(OneKeyErrorCode::INVALID_STATE,
                "Reconnect OneKey transport before resuming");
  if (phase_ == Phase::GET_FEATURES && !data.empty()) {
    phase_ = Phase::GET_FEATURES_REPLY;
    // Some V2 firmware can report a disabled BLE link before a successful ping.
    if (data.front() == 0x5a) protocol_ = Protocol::V2;
  } else if (v2_phase_ == V2Phase::PROBE && phase_ != Phase::CANCEL && !data.empty()) {
    // Even a partial reply rules out retrying a silent probe. The original
    // Pro can answer the ping with a V1-framed failure.
    v2_phase_ = V2Phase::PROBE_REPLY;
    if (data.front() == '?') protocol_ = Protocol::V1;
  }
  if (chain_ != Utils::GetChain()) {
    return fail(OneKeyErrorCode::SESSION_LOST,
                "OneKey session network changed");
  }
  try {
    auto message = protocol_ == Protocol::V2 ? v2_framer_.receive(data)
                                             : framer_.receive(data);
    if (!message) {
      OneKeyStep step;
      step.interaction = interaction_;
      return step;
    }
    if (phase_ == Phase::CANCEL)
      return fail(OneKeyErrorCode::USER_CANCELLED,
                  "OneKey operation cancelled");
    return handleResponse(message->type,
                          proto::Decode(message->type, message->data));
  } catch (const std::exception& e) {
    return fail(OneKeyErrorCode::INVALID_RESPONSE, e.what());
  }
}

OneKeyStep OneKeySession::handleResponse(uint16_t type, const json& response) {
  if (v2_phase_ == V2Phase::PROBE_REPLY && protocol_ == Protocol::V1) {
    // A late BLE GetFeatures response still identifies a V1 device.
    if (transport_ == OneKeyTransport::BLE && type == proto::FEATURES)
      return startInitialization();
    if (type != proto::FAILURE)
      return fail(OneKeyErrorCode::INVALID_RESPONSE,
                  "Unexpected OneKey V1 reply to the V2 probe");
    // The Pro reports an invalid frame header as Failure_FirmwareError.
    if (response.at("code") == 99 && response.at("message") == "Firmware error")
      return startInitialization();
  }
  if (type == proto::V2_FAILURE || type == proto::FAILURE) {
    const int code = response.at("code");
    auto message = response.at("message").get<std::string>();
    auto error = type == proto::FAILURE && (code == 4 || code == 6)
                     ? OneKeyErrorCode::USER_CANCELLED
                     : OneKeyErrorCode::DEVICE;
    if (protocol_ == Protocol::V2 && code == 5 &&
        ToLower(util::TrimStringView(message)) == "link disabled") {
      error = OneKeyErrorCode::BLE_UNAVAILABLE_WHILE_USB_CONNECTED;
      message = "Your OneKey is connected by USB, which disables Bluetooth. "
                "Unplug the USB cable from your OneKey, then reconnect using "
                "Bluetooth.";
    }
    const int device_code = type == proto::V2_FAILURE
                                ? response.at("subcode").get<int>()
                                : code;
    return fail(error, message, device_code);
  }
  if (phase_ == Phase::GET_FEATURES_REPLY) {
    if (protocol_ == Protocol::V1 && type == proto::FEATURES)
      return startInitialization();
    return fail(OneKeyErrorCode::INVALID_RESPONSE,
                "Unexpected OneKey response to GetFeatures");
  }
  if (prompt_ != Prompt::NONE)
    return fail(OneKeyErrorCode::INVALID_RESPONSE,
                "OneKey replied before the pending prompt was answered");
  if (type == proto::BUTTON_REQUEST) {
    auto step = send(proto::BUTTON_ACK);
    step.request_code = response.at("code");
    if (step.request_code == 19)
      step.interaction = UserInteraction::ENTER_PASSPHRASE;
    if (step.request_code == 20)
      step.interaction = UserInteraction::UNLOCK_DEVICE;
    return step;
  }
  if (protocol_ == Protocol::V2 && v2_phase_ != V2Phase::NONE)
    return handleV2Response(type, response);
  if (type == proto::PIN_MATRIX_REQUEST || type == proto::PASSPHRASE_REQUEST) {
    if (protocol_ == Protocol::V2)
      return fail(OneKeyErrorCode::SESSION_LOST,
                  "OneKey wallet session changed during the operation");
    if (type == proto::PASSPHRASE_REQUEST &&
        (phase_ == Phase::ACCOUNT_KEY || phase_ == Phase::ADDRESS ||
         phase_ == Phase::TX || phase_ == Phase::RAW_PSBT ||
         phase_ == Phase::MESSAGE)) {
      return fail(OneKeyErrorCode::SESSION_LOST,
                  "OneKey wallet session changed during the operation");
    }
    OneKeyStep step;
    step.type = OneKeyStepType::AWAITING_USER;
    deadline_ = std::chrono::steady_clock::now() + 5min;
    if (type == proto::PIN_MATRIX_REQUEST) {
      prompt_ = Prompt::PIN;
      step.interaction = UserInteraction::ENTER_PIN;
      step.request_code = response.at("type");
      step.on_device_available = device_info_.model != OneKeyModel::PRO;
    } else {
      prompt_ = Prompt::PASSPHRASE;
      step.interaction = UserInteraction::ENTER_PASSPHRASE;
      attach_pin_available_ = response.at("exists_attach_pin_user");
      passphrase_required_on_device_ = response.at("on_device");
      step.on_device_required = passphrase_required_on_device_;
      step.on_device_available =
          device_info_.passphrase_on_device || passphrase_required_on_device_;
      step.attach_pin_available = attach_pin_available_;
    }
    return step;
  }
  if (phase_ == Phase::FEATURES && type == proto::FEATURES) {
    device_info_ = ParseDeviceInfo(response);
    if (device_info_.model == OneKeyModel::UNKNOWN || device_info_.bootloader) {
      return fail(OneKeyErrorCode::UNSUPPORTED_DEVICE,
                  "OneKey Pro, Classic, Classic 1S or Classic 1S Pure "
                  "firmware is required");
    }
    return finish(InitializeResult{device_info_});
  }
  if (type == proto::PUBLIC_KEY &&
      (phase_ == Phase::XPUB || phase_ == Phase::FINGERPRINT ||
       phase_ == Phase::ACCOUNT_KEY || phase_ == Phase::MESSAGE_KEY)) {
    const auto xpub = ValidatePublicKey(response, path_);
    if (phase_ == Phase::XPUB) return finish(GetExtendedPublicKeyResult{xpub});
    if (phase_ == Phase::FINGERPRINT) {
      fingerprint_ = MasterFingerprint(response);
      if (command_ == Command::FINGERPRINT)
        return finish(GetMasterFingerprintResult{fingerprint_});
      const auto& signer = WalletSigner(*wallet_, fingerprint_);
      path_ = ParseKeypath(signer.get_derivation_path());
      phase_ = Phase::ACCOUNT_KEY;
      return sendPublicKey();
    }
    if (phase_ == Phase::ACCOUNT_KEY) {
      const auto& signer = WalletSigner(*wallet_, fingerprint_);
      if (DecodeExtPubKey(xpub) != DecodeExtPubKey(signer.get_xpub()) ||
          (response.contains("root_fingerprint") &&
           MasterFingerprint(response) != fingerprint_)) {
        return fail(OneKeyErrorCode::UNSUPPORTED_WALLET,
                    "OneKey account key does not match the wallet");
      }
      return continueWallet();
    }
    const auto pubkey = DecodeExtPubKey(xpub).pubkey;
    message_public_key_ = HexStr(pubkey);
    const char* script_type = "SPENDADDRESS";
    CTxDestination destination = PKHash(pubkey);
    switch (path_.front()) {
      case 0x80000000 | 49:
        script_type = "SPENDP2SHWITNESS";
        destination =
            ScriptHash(GetScriptForDestination(WitnessV0KeyHash(pubkey)));
        break;
      case 0x80000000 | 84:
        script_type = "SPENDWITNESS";
        destination = WitnessV0KeyHash(pubkey);
        break;
      case 0x80000000 | 86:
        script_type = "SPENDTAPROOT";
        destination = TaprootBuilder().Finalize(XOnlyPubKey(pubkey)).GetOutput();
        break;
    }
    expected_address_ = EncodeDestination(destination);
    interaction_ = UserInteraction::SIGN_MESSAGE;
    phase_ = Phase::MESSAGE;
    return send(
        proto::SIGN_MESSAGE,
        {{"address_n", path_},
         {"script_type", script_type},
         {"coin_name", CoinName(chain_)},
         {"message", HexStr(std::span(reinterpret_cast<const unsigned char*>(
                                          message_.data()),
                                      message_.size()))}});
  }
  if (phase_ == Phase::ADDRESS && type == proto::ADDRESS) {
    if (response.at("address") != expected_address_) {
      return fail(OneKeyErrorCode::INVALID_RESPONSE,
                  "OneKey address does not match the wallet");
    }
    return finish(WalletAddressResult{expected_address_});
  }
  if (phase_ == Phase::MESSAGE && type == proto::MESSAGE_SIGNATURE) {
    auto signature = ParseHex(response.at("signature").get<std::string>());
    CPubKey recovered;
    if (signature.size() != 65 ||
        !recovered.RecoverCompact(MessageHash(message_), signature) ||
        HexStr(recovered) != message_public_key_ ||
        response.at("address") != expected_address_) {
      return fail(OneKeyErrorCode::INVALID_RESPONSE,
                  "Invalid OneKey message signature");
    }
    return finish(SignMessageResult{EncodeBase64(signature)});
  }
  if (phase_ == Phase::TX && type == proto::TX_REQUEST) {
    if (response.contains("signature_index")) {
      size_t index = response.at("signature_index").get<uint32_t>();
      if (index >= signatures_.size() || !signatures_[index].empty() ||
          response.at("signature").get<std::string>().empty()) {
        return fail(OneKeyErrorCode::INVALID_RESPONSE,
                    "Invalid or duplicate OneKey signature index");
      }
      signatures_[index] = response.at("signature");
    }
    if (response.at("request_type") == 3) {
      return finish(SignPsbtResult{MergeSignatures(*prepared_, signatures_)});
    }
    return send(proto::TX_ACK, TransactionAck(*prepared_, response));
  }
  if (phase_ == Phase::RAW_PSBT && type == proto::SIGNED_PSBT) {
    return finish(
        SignPsbtResult{MergeSignedPsbt(*prepared_, response.at("psbt"))});
  }
  return fail(OneKeyErrorCode::INVALID_RESPONSE,
              "Unexpected OneKey response for the pending command");
}

OneKeyStep OneKeySession::resumeV2Wallet() {
  v2_phase_ = V2Phase::SESSION;
  if (v2_session_id_.empty()) return send(proto::V2_SESSION_GET);
  return send(proto::V2_SESSION_GET,
              {{"session_id", v2_session_id_},
               {"btc_test_address", v2_wallet_address_}});
}

OneKeyStep OneKeySession::handleV2Response(uint16_t type,
                                           const json& response) {
  if (v2_phase_ == V2Phase::PROBE_REPLY && type == proto::V2_SUCCESS) {
    if (response.at("message") != "protocol-v2-probe")
      return fail(OneKeyErrorCode::INVALID_RESPONSE,
                  "Unexpected OneKey Protocol V2 probe response");
    v2_phase_ = V2Phase::INFO;
    return send(proto::V2_DEVICE_INFO_GET);
  }
  if (v2_phase_ == V2Phase::INFO && type == proto::V2_DEVICE_INFO) {
    switch (response.at("device_type").get<uint32_t>()) {
      case 7:
        device_info_.model = OneKeyModel::PRO2;
        break;
      case 8:
        device_info_.model = OneKeyModel::NEO;
        break;
      default:
        return fail(OneKeyErrorCode::UNSUPPORTED_DEVICE,
                    "Unsupported OneKey Protocol V2 model");
    }
    device_info_.firmware_version = response.at("firmware_version");
    device_info_.device_id = response.at("device_id");
    device_info_.passphrase_on_device = true;
    v2_phase_ = V2Phase::PROTOCOL;
    return send(proto::V2_PROTOCOL_INFO_REQUEST);
  }
  if (v2_phase_ == V2Phase::PROTOCOL && type == proto::V2_PROTOCOL_INFO) {
    const auto supported =
        response.at("supported_messages").get<std::vector<uint32_t>>();
    const auto has = [&](uint16_t id) {
      return std::find(supported.begin(), supported.end(), id) !=
             supported.end();
    };
    // Legacy firmware can omit capabilities. Confirm it with the read-only
    // status request; wallet commands are checked through their live responses.
    if (!response.at("legacy").get<bool>() &&
        !has(proto::V2_DEVICE_STATUS_GET))
      return fail(OneKeyErrorCode::UNSUPPORTED_FIRMWARE,
                  "OneKey firmware does not advertise DeviceStatusGet "
                  "(60602)");
    device_info_.supports_raw_psbt = has(proto::SIGN_PSBT);
    v2_phase_ = V2Phase::STATUS;
    return send(proto::V2_DEVICE_STATUS_GET);
  }
  if ((v2_phase_ == V2Phase::STATUS || v2_phase_ == V2Phase::VERIFY_UNLOCK) &&
      type == proto::V2_DEVICE_STATUS) {
    device_info_.initialized = response.at("initialized");
    device_info_.unlocked = response.at("unlocked");
    if (device_info_.unlocked) {
      device_info_.passphrase_protection = response.at("passphrase_protection");
      attach_pin_available_ = response.at("attach_pin_available");
    }
    if (command_ == Command::INITIALIZE)
      return finish(InitializeResult{device_info_});
    if (!device_info_.initialized)
      return fail(OneKeyErrorCode::INVALID_STATE,
                  "Set up the wallet on OneKey first");
    // Empty host passphrase must select the standard wallet, even if the
    // device was previously unlocked with an attached PIN by another client.
    const bool needs_main_pin =
        v2_session_id_.empty() &&
        response.at("unlocked_by_attach_pin").get<bool>();
    if (!device_info_.unlocked || needs_main_pin) {
      if (v2_phase_ == V2Phase::VERIFY_UNLOCK)
        return fail(OneKeyErrorCode::SESSION_LOST,
                    "OneKey did not enter the main PIN context");
      v2_phase_ = V2Phase::UNLOCK;
      interaction_ = UserInteraction::UNLOCK_DEVICE;
      return send(proto::V2_SESSION_ASK_PIN, {{"type", 2}});
    }
    if (!v2_session_id_.empty()) return resumeV2Wallet();
    if (device_info_.passphrase_protection) {
      v2_phase_ = V2Phase::SELECT;
      prompt_ = Prompt::PASSPHRASE;
      OneKeyStep step;
      step.type = OneKeyStepType::AWAITING_USER;
      deadline_ = std::chrono::steady_clock::now() + 5min;
      step.interaction = UserInteraction::ENTER_PASSPHRASE;
      step.on_device_available = true;
      step.attach_pin_available = attach_pin_available_;
      return step;
    }
    return resumeV2Wallet();
  }
  if (v2_phase_ == V2Phase::UNLOCK &&
      (type == proto::V2_SUCCESS || type == proto::V2_SESSION)) {
    v2_phase_ = V2Phase::VERIFY_UNLOCK;
    return send(proto::V2_DEVICE_STATUS_GET);
  }
  if (v2_phase_ == V2Phase::SELECT && type == proto::V2_SUCCESS)
    return resumeV2Wallet();
  if ((v2_phase_ == V2Phase::SESSION || v2_phase_ == V2Phase::SELECT) &&
      type == proto::V2_SESSION) {
    const auto id = response.at("session_id").get<std::string>();
    const auto address = response.at("btc_test_address").get<std::string>();
    if (!v2_session_id_.empty() &&
        (id != v2_session_id_ || address != v2_wallet_address_))
      return fail(OneKeyErrorCode::SESSION_LOST,
                  "OneKey returned a different wallet session");
    v2_session_id_ = id;
    v2_wallet_address_ = address;
    v2_phase_ = V2Phase::NONE;
    interaction_ = v2_key_interaction_;
    return sendPublicKey();
  }
  return fail(OneKeyErrorCode::INVALID_RESPONSE,
              "Unexpected OneKey Protocol V2 response for the pending command");
}

OneKeyStep OneKeySession::continueWallet() {
  if (command_ == Command::ADDRESS) {
    auto request =
        AddressRequest(*wallet_, WalletSigner(*wallet_, fingerprint_),
                       address_options_.change, address_index_);
    request["coin_name"] = CoinName(chain_);
    request["show_display"] = address_options_.check_on_device;
    interaction_ = address_options_.check_on_device
                       ? UserInteraction::VERIFY_ADDRESS
                       : UserInteraction::NONE;
    phase_ = Phase::ADDRESS;
    return send(proto::GET_ADDRESS, request);
  }
  try {
    prepared_ = PreparePsbt(*wallet_, psbt_, fingerprint_, chain_);
  } catch (const std::exception& e) {
    return fail(OneKeyErrorCode::INVALID_PSBT, e.what());
  }
  interaction_ = UserInteraction::SIGN_TRANSACTION;
  if (!prepared_->raw_psbt.empty() && device_info_.supports_raw_psbt) {
    phase_ = Phase::RAW_PSBT;
    return send(proto::SIGN_PSBT, {{"psbt", prepared_->raw_psbt},
                                   {"coin_name", CoinName(chain_)}});
  }
  // Before 3.18.0, Classic firmware only includes ECDSA signatures in
  // TxRequest when it also serializes the transaction.
  if (wallet_->get_address_type() != AddressType::TAPROOT &&
      (device_info_.model == OneKeyModel::CLASSIC ||
       device_info_.model == OneKeyModel::CLASSIC1S ||
       device_info_.model == OneKeyModel::CLASSIC1S_PURE) &&
      bitbox::FirmwareBefore(device_info_.firmware_version, 3, 18, 0)) {
    prepared_->transaction["serialize"] = true;
  }
  phase_ = Phase::TX;
  signatures_.resize(prepared_->transaction.at("inputs").size());
  return send(proto::SIGN_TX, prepared_->transaction);
}

OneKeyStep OneKeySession::finish(OneKeyValue value) {
  if (command_ == Command::INITIALIZE) state_ = SessionState::READY;
  resetCommand();
  result_ = std::move(value);
  OneKeyStep step;
  step.type = OneKeyStepType::COMPLETE;
  return step;
}

OneKeyStep OneKeySession::fail(OneKeyErrorCode code, const std::string& message,
                               int device_code) {
  resetCommand();
  result_ = std::monostate{};
  state_ = SessionState::FAILED;
  clearV2Wallet();
  v2_framer_.reset();
  OneKeyStep step;
  step.type = OneKeyStepType::FAILED;
  step.error = OneKeyError{code, message, device_code};
  return step;
}

bool OneKeySession::initialized() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_ == SessionState::READY;
}

OneKeyDeviceInfo OneKeySession::deviceInfo() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return device_info_;
}

OneKeyValue OneKeySession::result() const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (std::holds_alternative<std::monostate>(result_))
    throw std::logic_error("OneKey operation has not completed");
  return result_;
}

}  // namespace nunchuk::onekey
