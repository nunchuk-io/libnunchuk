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

#include <backend/electrum/client.h>
#include <boost/asio/ip/address.hpp>
#include <certs/sslcerts.h>
#include <iterator>
#include <utils/loguru.hpp>
#include <utils/errorutils.hpp>
#include <utils/stringutils.hpp>
#include <boost/tokenizer.hpp>
#include <boost/algorithm/string.hpp>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

using namespace boost::asio;

namespace nunchuk {

static const std::string DEFAULT_SERVER = "127.0.0.1:50001";
// Allow slow nodes the same grace period for RPC replies and socket inactivity.
static constexpr int ELECTRUM_TIMEOUT_SECONDS = 60;

static const std::string NETWORK_REJECTED_PREFIX =
    "the transaction was rejected by network rules.";

static std::string GetServerAddress(const AppSettings& appsettings,
                                    bool is_liquid) {
  auto firstOrDefault = [](const std::vector<std::string>& elements,
                           const std::string& def) {
    if (elements.empty()) {
      return def;
    }
    return elements.front();
  };

  if (is_liquid) {
    return firstOrDefault(appsettings.get_liquid_servers(), DEFAULT_SERVER);
  } else {
    return firstOrDefault(appsettings.get_electrum_servers(), DEFAULT_SERVER);
  }
}

static bool IsSelfSignedCert(X509* cert) {
  return cert != nullptr && X509_NAME_cmp(X509_get_subject_name(cert),
                                          X509_get_issuer_name(cert)) == 0;
}

static bool IsOnionHost(const std::string& host) {
  return boost::iends_with(host, ".onion");
}

static NunchukException MakeElectrumException(const std::string& error) {
  if (!boost::istarts_with(error, NETWORK_REJECTED_PREFIX)) {
    return NunchukException(NunchukException::SERVER_REQUEST_ERROR,
                            NormalizeErrorMessage(error));
  }

  boost::char_separator<char> sep("\n");
  boost::tokenizer<boost::char_separator<char>> tokens(error, sep);

  if (tokens.begin() != tokens.end() &&
      std::next(tokens.begin()) != tokens.end()) {
    return NunchukException(NunchukException::NETWORK_REJECTED,
                            NormalizeErrorMessage(*std::next(tokens.begin())));
  }

  return NunchukException(NunchukException::NETWORK_REJECTED,
                          NormalizeErrorMessage(error));
}

ElectrumClient::ElectrumClient(const AppSettings& appsettings,
                               const std::function<void()> on_disconnect,
                               bool is_liquid)
    : is_liquid_(is_liquid),
      io_thread_(),
      signal_thread_(),
      signal_worker_(make_work_guard(signal_service_)),
      interval_(5),
      timer_(io_service_, interval_) {
  disconnect_signal_.connect(on_disconnect);
  std::string server_url = GetServerAddress(appsettings, is_liquid_);

  size_t colonDoubleSlash = server_url.find("://");
  if (colonDoubleSlash != std::string::npos) {
    protocol_ = server_url.substr(0, colonDoubleSlash);
    server_url = server_url.substr(colonDoubleSlash + 3);
  }
  size_t colon = server_url.find(":");
  if (colon != std::string::npos) {
    host_ = server_url.substr(0, colon);
    std::string portStr = server_url.substr(colon + 1);
    port_ = portStr.empty() ? 50001 : std::stoi(portStr);
    if (port_ < 0 || port_ > 65353) port_ = 50001;
  } else {
    host_ = server_url;
  }
  use_proxy_ = appsettings.use_proxy();
  if (use_proxy_) {
    proxy_host_ = appsettings.get_proxy_host();
    proxy_port_ = appsettings.get_proxy_port();
    proxy_username_ = appsettings.get_proxy_username();
    proxy_password_ = appsettings.get_proxy_password();
  }

  is_secure_ = boost::iequals(protocol_, "ssl");
  if (is_secure_) {
    ssl::context ctx(ssl::context::tls);
    // .onion: still do a TLS handshake (ssl://), but skip cert verification.
    // Tor already authenticates the hidden service; StartOS/private CA
    // names never match the onion address.
    if (IsOnionHost(host_)) {
      ctx.set_verify_mode(ssl::verify_none);
    } else {
      // Always verify the peer. Use a caller-supplied CA/pin file when set;
      // otherwise load the embedded Mozilla CA bundle (same as GroupService).
      // Unpinned: certs that do not chain to Mozilla (private CA, self-signed)
      // are accepted without CA/CN/SAN checks. CA-signed peers still get a
      // hostname check.
      ctx.set_verify_mode(ssl::verify_peer);
      if (!appsettings.get_certificate_file().empty()) {
        ctx.load_verify_file(appsettings.get_certificate_file());
      } else {
        ssl_allow_self_signed_ = true;
        // SSL_CTX_set_cert_store takes ownership of the X509_STORE.
        SSL_CTX_set_cert_store(ctx.native_handle(), CreateEmbeddedCaCertStore());
      }
    }
    secure_socket_ = std::unique_ptr<ssl::stream<ip::tcp::socket>>(
        new ssl::stream<ip::tcp::socket>(io_service_, ctx));
  } else {
    socket_ =
        std::unique_ptr<ip::tcp::socket>(new ip::tcp::socket(io_service_));
  }
  socket_connect();
  start();
}

ElectrumClient::~ElectrumClient() {
  try {
    stop();
  } catch (...) {
    LOG_F(ERROR, "ElectrumClient::~ElectrumClient");
  }
}

void ElectrumClient::handle_error(const std::string& where,
                                  const std::string& message) {
  if (stopped_.exchange(true)) {
    return;
  }
  LOG_F(ERROR, "%s: %s", where.c_str(), message.c_str());
  for (auto &&it = callback_.begin(), next = it; it != callback_.end();
       it = next) {
    ++next;
    try {
      it->second.set_value(
          {{"error", {{"code", 1}, {"message", "Disconnected"}}}});
    } catch (const std::exception& e) {
      LOG_F(ERROR, "ElectrumClient::handle_error callback cleanup: %s",
            e.what());
    } catch (...) {
      LOG_F(ERROR, "ElectrumClient::handle_error callback cleanup");
    }
  }
  for (auto &&it = batch_callback_.begin(), next = it;
       it != batch_callback_.end(); it = next) {
    ++next;
    try {
      it->second.set_value(json::array());
    } catch (const std::exception& e) {
      LOG_F(ERROR, "ElectrumClient::handle_error batch callback cleanup: %s",
            e.what());
    } catch (...) {
      LOG_F(ERROR, "ElectrumClient::handle_error batch callback cleanup");
    }
  }
  pending_batch_bids_.clear();
  try {
    disconnect_signal_();
  } catch (const std::exception& e) {
    LOG_F(ERROR, "ElectrumClient::handle_error disconnect signal: %s",
          e.what());
  } catch (...) {
    LOG_F(ERROR, "ElectrumClient::handle_error disconnect signal");
  }
}

void ElectrumClient::subscribe(const std::string& method,
                               const NotifySignal::slot_type& lis) {
  sigmap_[method].connect(lis);
}

void ElectrumClient::scripthash_add_listener(
    const NotifySignal::slot_type& lis) {
  subscribe("blockchain.scripthash.subscribe", lis);
}

json ElectrumClient::WaitForResponse(std::future<json> response) {
  if (response.wait_for(std::chrono::seconds(ELECTRUM_TIMEOUT_SECONDS)) !=
      std::future_status::ready) {
    // Pongs do not guarantee that a particular RPC will ever complete.
    // Keep disconnect cleanup on the I/O thread, like socket errors.
    io_service_.post([this]() {
      handle_error("request_timeout", "Electrum request timed out");
    });
    throw MakeElectrumException("Electrum request timed out");
  }
  return response.get();
}

json ElectrumClient::call_method(const std::string& method,
                                 const json& params) {
  if (stopped_) {
    throw NunchukException(NunchukException::SERVER_REQUEST_ERROR,
                           "Disconnected");
  }

  int id = id_++;
  json req = {{"jsonrpc", "2.0"}, {"method", method}, {"id", id}};
  if (params != nullptr) req["params"] = params;

  callback_[id] =
      std::promise<json>(std::allocator_arg, std::allocator<json>());
  enqueue_message(req.dump());
  json resp = WaitForResponse(callback_[id].get_future());
  callback_.erase(id);
  if (auto error = resp.find("error"); error != resp.end()) {
    if (error->is_string()) {
      throw MakeElectrumException(*error);
    }
    throw MakeElectrumException((*error)["message"]);
  }
  return resp["result"];
}

json ElectrumClient::blockchain_headers_subscribe(
    const NotifySignal::slot_type& lis) {
  subscribe("blockchain.headers.subscribe", lis);
  return call_method("blockchain.headers.subscribe");
}

json ElectrumClient::blockchain_scripthash_subscribe(
    const std::string& scripthash) {
  return call_method("blockchain.scripthash.subscribe", {scripthash});
}

json ElectrumClient::blockchain_scripthash_listunspent(
    const std::string& scripthash) {
  return call_method("blockchain.scripthash.listunspent", {scripthash});
}

json ElectrumClient::blockchain_scripthash_get_history(
    const std::string& scripthash) {
  return call_method("blockchain.scripthash.get_history", {scripthash});
}

json ElectrumClient::blockchain_scripthash_get_mempool(
    const std::string& scripthash) {
  return call_method("blockchain.scripthash.get_mempool", {scripthash});
}

json ElectrumClient::blockchain_scripthash_get_balance(
    const std::string& scripthash) {
  return call_method("blockchain.scripthash.get_balance", {scripthash});
}

json ElectrumClient::blockchain_estimatefee(int number) {
  return call_method("blockchain.estimatefee", {number});
}

json ElectrumClient::blockchain_relayfee() {
  return call_method("blockchain.relayfee");
}

json ElectrumClient::blockchain_transaction_broadcast(
    const std::string& raw_tx) {
  return call_method("blockchain.transaction.broadcast", {raw_tx});
}

json ElectrumClient::blockchain_transaction_get(const std::string& tx_hash) {
  return call_method("blockchain.transaction.get", {tx_hash});
}

json ElectrumClient::blockchain_block_header(int height) {
  return call_method("blockchain.block.header", {height});
}

json ElectrumClient::blockchain_block_headers(int start_height, int count) {
  return call_method("blockchain.block.headers", {start_height, count});
}

json ElectrumClient::server_version() {
  return call_method("server.version", {"Nunchuk", {"1.3", "1.4.2"}});
}

bool ElectrumClient::support_batch_requests() { return support_batch_request_; }

std::vector<json> ElectrumClient::call_batch(
    const std::vector<std::string>& methods, const std::vector<json>& params) {
  if (stopped_) {
    throw NunchukException(NunchukException::SERVER_REQUEST_ERROR,
                           "Disconnected");
  }
  if (methods.size() != params.size()) {
    throw NunchukException(NunchukException::INVALID_PARAMETER,
                           "call_batch methods/params size mismatch");
  }
  if (params.empty()) return {};

  auto error_message = [](const json& obj) -> std::string {
    if (!obj.contains("error")) return {};
    const auto& error = obj["error"];
    if (error.is_string()) return error.get<std::string>();
    if (error.is_object() && error.contains("message") &&
        error["message"].is_string()) {
      return error["message"].get<std::string>();
    }
    return {};
  };

  // Fulcrum: "Batch limit exceeded" (often as a top-level id=null error).
  // ElectrumX/aiorpcx: "response too large (over N bytes" on oversized
  // batch members (or occasionally as a request-level error).
  auto should_fallback = [&](const std::string& err_msg) {
    return boost::icontains(err_msg, "batch limit exceeded") ||
           boost::icontains(err_msg, "response too large");
  };

  auto fallback_separate = [&]() -> std::vector<json> {
    LOG_F(WARNING,
          "ElectrumClient::call_batch falling back to separate requests "
          "(size=%zu)",
          params.size());
    std::vector<json> rs;
    rs.reserve(params.size());
    for (size_t i = 0; i < params.size(); i++) {
      try {
        json result = call_method(methods[i], params[i]);
        rs.push_back({{"jsonrpc", "2.0"},
                      {"id", static_cast<int>(i)},
                      {"result", std::move(result)}});
      } catch (const std::exception& e) {
        rs.push_back({{"jsonrpc", "2.0"},
                      {"id", static_cast<int>(i)},
                      {"error", {{"message", e.what()}}}});
      }
    }
    return rs;
  };

  std::vector<int> ids{};
  json req = json::array();
  for (size_t i = 0; i < params.size(); i++) {
    int id = id_++;
    ids.push_back(id);
    req.push_back({{"jsonrpc", "2.0"},
                   {"method", methods[i]},
                   {"id", id},
                   {"params", params[i]}});
  }

  std::string bid = join(ids, '-');
  batch_callback_[bid] =
      std::promise<json>(std::allocator_arg, std::allocator<json>());
  pending_batch_bids_.push_back(bid);
  enqueue_message(req.dump());
  json resp = WaitForResponse(batch_callback_[bid].get_future());
  batch_callback_.erase(bid);

  // Whole-batch rejection (e.g. Fulcrum id=null "Batch limit exceeded").
  if (!resp.is_array()) {
    const std::string err_msg = error_message(resp);
    if (should_fallback(err_msg)) {
      return fallback_separate();
    }
    throw NunchukException(NunchukException::SERVER_REQUEST_ERROR,
                           err_msg.empty() ? resp.dump() : err_msg);
  }

  // ElectrumX may still return a batch array where some/all members are
  // "response too large" errors once the cumulative response exceeds
  // max_send. Fall back so callers don't silently drop those items.
  for (const auto& item : resp) {
    if (should_fallback(error_message(item))) {
      return fallback_separate();
    }
  }

  std::map<int, json> respMap{};
  for (auto&& item : resp) {
    int id = item["id"].get<int>();
    respMap[id] = item;
  }
  std::vector<json> rs{};
  for (auto&& id : ids) {
    rs.push_back(respMap[id]);
  }
  return rs;
}

std::map<std::string, std::string> ElectrumClient::get_multi_rawtx(
    const std::vector<std::string>& txs_hash) {
  if (txs_hash.size() == 0) return {};
  std::vector<std::string> methods(txs_hash.size(),
                                   "blockchain.transaction.get");
  std::vector<json> params{};
  for (auto&& tx_hash : txs_hash) {
    params.push_back({tx_hash});
  }
  auto batchResp = call_batch(methods, params);
  std::map<std::string, std::string> rs;
  for (int i = 0; i < txs_hash.size(); i++) {
    if (batchResp[i].contains("error")) continue;
    rs[txs_hash[i]] = batchResp[i]["result"];
  }
  return rs;
}

std::map<std::string, json> ElectrumClient::get_multi_history(
    const std::vector<std::string>& scripthashes) {
  if (scripthashes.size() == 0) return {};
  std::vector<std::string> methods(scripthashes.size(),
                                   "blockchain.scripthash.get_history");
  std::vector<json> params{};
  for (auto&& scripthash : scripthashes) {
    params.push_back({scripthash});
  }
  auto batchResp = call_batch(methods, params);
  std::map<std::string, json> rs;
  for (int i = 0; i < scripthashes.size(); i++) {
    if (batchResp[i].contains("error")) continue;
    if (batchResp[i]["result"] == nullptr) continue;
    rs[scripthashes[i]] = batchResp[i]["result"];
  }
  return rs;
}

std::map<int, std::string> ElectrumClient::get_multi_rawheader(
    const std::vector<int>& heights) {
  if (heights.size() == 0) return {};
  std::vector<std::string> methods(heights.size(), "blockchain.block.header");
  std::vector<json> params{};
  for (auto&& height : heights) {
    params.push_back({height});
  }
  auto batchResp = call_batch(methods, params);
  std::map<int, std::string> rs;
  for (int i = 0; i < heights.size(); i++) {
    if (batchResp[i].contains("error")) {
      rs[heights[i]] = blockchain_block_header(heights[i]);
    } else {
      rs[heights[i]] = batchResp[i]["result"];
    }
  }
  return rs;
}

std::map<std::string, std::string> ElectrumClient::subscribe_multi_scripthash(
    const std::vector<std::string>& scripthashes) {
  if (scripthashes.size() == 0) return {};
  std::vector<std::string> methods(scripthashes.size(),
                                   "blockchain.scripthash.subscribe");
  std::vector<json> params{};
  for (auto&& scripthash : scripthashes) {
    params.push_back({scripthash});
  }
  auto batchResp = call_batch(methods, params);
  std::map<std::string, std::string> rs;
  for (int i = 0; i < scripthashes.size(); i++) {
    if (batchResp[i].contains("error")) continue;
    rs[scripthashes[i]] =
        batchResp[i]["result"] == nullptr ? "" : batchResp[i]["result"];
  }
  return rs;
}

void ElectrumClient::start() {
  io_thread_ = std::thread([&]() {
    try {
      io_service_.run();
    } catch (std::exception& e) {
      LOG_F(ERROR, "ElectrumClient::io_thread_ %s", e.what());
    }
  });
  signal_thread_ = std::thread([&]() {
    try {
      signal_service_.run();
    } catch (std::exception& e) {
      LOG_F(ERROR, "ElectrumClient::signal_thread_ %s", e.what());
    }
  });
  try {
    std::string version = server_version()[0].get<std::string>();
    support_batch_request_ = boost::starts_with(version, "ElectrumX");
    support_batch_request_ |= boost::starts_with(version, "electrs/");
    support_batch_request_ |= boost::istarts_with(version, "fulcrum");
    support_batch_request_ |= boost::istarts_with(version, "libbitcoin");
  } catch (...) {
    support_batch_request_ = false;
  }
}

void ElectrumClient::stop() {
  stopped_ = true;
  signal_worker_.reset();
  io_service_.stop();
  signal_thread_.join();
  io_thread_.join();
  request_queue_.clear();
}

void ElectrumClient::enqueue_message(const std::string& jsonrpc_request) {
  bool write_in_progress = !request_queue_.empty();
  request_queue_.push_back(jsonrpc_request);
  if (!write_in_progress) {
    socket_write();
  }
}

void ElectrumClient::socket_connect() {
  std::string h = use_proxy_ ? proxy_host_ : host_;
  int p = use_proxy_ ? proxy_port_ : port_;
  ip::tcp::resolver::query resolver_query(h, std::to_string(p));
  ip::tcp::resolver resolver(io_service_);
  boost::system::error_code error;
  auto resolve_rs = resolver.resolve(resolver_query, error);
  if (error.value() != 0) {
    return handle_error("socket_connect", "can not resolve host");
  }
  async_connect(
      is_secure_ ? secure_socket_->next_layer() : socket_->lowest_layer(),
      resolve_rs,
      boost::bind(&ElectrumClient::handle_connect, this, placeholders::error));
}

void ElectrumClient::socket_read() {
  if (is_secure_) {
    async_read_until(
        *secure_socket_, receive_buffer_, "\n",
        boost::bind(&ElectrumClient::handle_read, this, placeholders::error));
  } else {
    async_read_until(
        *socket_, receive_buffer_, "\n",
        boost::bind(&ElectrumClient::handle_read, this, placeholders::error));
  }
}

void ElectrumClient::socket_write() {
  if (request_queue_.empty() || !connected_ || stopped_) {
    return;
  }

  std::ostream request(&request_buffer_);
  try {
    std::string data = request_queue_.at(0);
    request << data << "\n";
  } catch (std::out_of_range& oor) {
    return;
  }

  if (is_secure_) {
    async_write(
        *secure_socket_, request_buffer_,
        boost::bind(&ElectrumClient::handle_write, this, placeholders::error));
  } else {
    async_write(
        *socket_, request_buffer_,
        boost::bind(&ElectrumClient::handle_write, this, placeholders::error));
  }
}

void ElectrumClient::ping(const boost::system::error_code& error) {
  time_t current = std::time(0);
  if (current - last_read_ > ELECTRUM_TIMEOUT_SECONDS) {
    return handle_error("handle_ping", "no pong");
  }

  json req = {{"jsonrpc", "2.0"}, {"method", "server.ping"}, {"id", id_++}};
  enqueue_message(req.dump());
  timer_.expires_at(timer_.expires_at() + interval_);
  timer_.async_wait(
      boost::bind(&ElectrumClient::ping, this, placeholders::error));
}

void ElectrumClient::handle_connect(const boost::system::error_code& error) {
  if (error) {
    return handle_error("handle_connect", error.message());
  }
  if (!handle_socks5()) {
    return handle_error("handle_connect", "handle socks5 error");
  }

  if (is_secure_) {
    secure_socket_->lowest_layer().set_option(ip::tcp::no_delay(true));
    // SNI and certificate identity must always refer to the Electrum server
    // (host_), never the SOCKS5 proxy host.
    SSL* ssl = secure_socket_->native_handle();
    boost::system::error_code addr_err;
    boost::asio::ip::make_address(host_, addr_err);
    const bool host_is_ip = !addr_err;
    const bool host_is_onion = IsOnionHost(host_);
    if (!host_is_ip && !host_is_onion) {
      if (SSL_set_tlsext_host_name(ssl, host_.c_str()) != 1) {
        return handle_error("handle_connect", "Failed to set TLS SNI hostname");
      }
      // Skip OpenSSL identity checks when unpinned so private-CA /
      // self-signed certs are not rejected after the callback.
      if (!ssl_allow_self_signed_ &&
          SSL_set1_host(ssl, host_.c_str()) != 1) {
        return handle_error("handle_connect",
                            "Failed to set TLS verification hostname");
      }
    } else if (!ssl_allow_self_signed_ && host_is_ip) {
      // Pinned cert: require the certificate IP SAN to match host_.
      X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
      if (param == nullptr ||
          X509_VERIFY_PARAM_set1_ip_asc(param, host_.c_str()) != 1) {
        return handle_error("handle_connect",
                            "Failed to set TLS verification IP address");
      }
    }
    if (!host_is_onion) {
      secure_socket_->set_verify_callback(
          [allow_untrusted = ssl_allow_self_signed_, host = host_, host_is_ip](
              bool preverified, ssl::verify_context& ctx) {
            X509_STORE_CTX* store_ctx = ctx.native_handle();
            // The private-CA fallback must never accept known compromised keys,
            // including intermediates cross-signed by a different root.
            if (!CheckCertificateChainForCompromisedKeys(store_ctx)) {
              return false;
            }
            X509* cert = X509_STORE_CTX_get_current_cert(store_ctx);
            const int depth = X509_STORE_CTX_get_error_depth(store_ctx);
            const bool self_signed_leaf =
                depth == 0 && IsSelfSignedCert(cert);

            // Unpinned: accept anything not chained to Mozilla (private CA,
            // self-signed, incomplete chain). Hostname is not enforced here.
            if (allow_untrusted && !preverified) {
              char subject_name[256] = {};
              if (cert != nullptr) {
                X509_NAME_oneline(X509_get_subject_name(cert), subject_name,
                                  sizeof(subject_name));
              }
              LOG_F(WARNING,
                    "Accepting TLS certificate not trusted by Mozilla CA "
                    "(err=%d depth=%d): %s",
                    X509_STORE_CTX_get_error(store_ctx), depth, subject_name);
              return true;
            }
            // Pinned self-signed that chained to the pin: skip CN/SAN only.
            if (self_signed_leaf && preverified) {
              return true;
            }
            // Unpinned ssl://ip:port: Electrum certs usually have a DNS SAN
            // only, so skip IP identity checks.
            if (allow_untrusted && host_is_ip) {
              return preverified;
            }
            return ssl::host_name_verification(host)(preverified, ctx);
          });
    }
    boost::system::error_code handshake_ec;
    secure_socket_->handshake(ssl::stream_base::client, handshake_ec);
    if (handshake_ec) {
      return handle_error("handle_connect", handshake_ec.message());
    }
  }

  connected_ = true;
  socket_read();
  socket_write();
  timer_.async_wait(
      boost::bind(&ElectrumClient::ping, this, placeholders::error));
}

void ElectrumClient::handle_read(const boost::system::error_code& error) {
  if (error) {
    return handle_error("handle_read", error.message());
  }
  std::stringstream ss;
  ss << buffer_cast<const char*>(receive_buffer_.data());
  std::string message;
  std::getline(ss, message);
  if (!message.empty()) {
    DLOG_F(INFO, "Read message: %s", message.c_str());
    json response = json::parse(message);
    if (response.is_array()) {
      std::vector<int> ids{};
      for (auto&& item : response) {
        ids.push_back(item["id"].get<int>());
      }
      sort(ids.begin(), ids.end());
      std::string bid = join(ids, '-');
      auto pending =
          std::find(pending_batch_bids_.begin(), pending_batch_bids_.end(),
                    bid);
      if (pending != pending_batch_bids_.end()) {
        pending_batch_bids_.erase(pending);
      }
      auto cb = batch_callback_.find(bid);
      if (cb != batch_callback_.end()) {
        cb->second.set_value(response);
      }
    } else if (response.contains("method") && response["method"] != nullptr) {
      signal_service_.post([this, response]() {
        sigmap_.at(response["method"])(response["params"]);
      });
    } else if (!response.contains("id") || response["id"].is_null()) {
      // Batch-level error from server, e.g.:
      // {"error":{"code":4,"message":"Batch limit exceeded"},"id":null,...}
      if (!pending_batch_bids_.empty()) {
        std::string bid = pending_batch_bids_.front();
        pending_batch_bids_.pop_front();
        auto cb = batch_callback_.find(bid);
        if (cb != batch_callback_.end()) {
          cb->second.set_value(response);
        }
      } else {
        LOG_F(ERROR, "Unhandled batch error with null id: %s",
              response.dump().c_str());
      }
    } else {
      int id = response["id"].get<int>();
      auto cb = callback_.find(id);
      if (cb != callback_.end()) {
        cb->second.set_value(response);
      }
    }
  }
  receive_buffer_.consume(message.size() + 1);
  last_read_ = std::time(0);
  socket_read();
}

void ElectrumClient::handle_write(const boost::system::error_code& error) {
  if (error) {
    return handle_error("handle_write", error.message());
  }
  if (request_queue_.empty()) return;
  std::string data = request_queue_.front();
  DLOG_F(INFO, "Write message: %s", data.c_str());
  request_buffer_.consume(data.size());
  request_queue_.pop_front();
  socket_write();
}

// Reference: https://tools.ietf.org/html/rfc1928
bool ElectrumClient::handle_socks5() {
  if (!use_proxy_) return true;
  bool auth = !proxy_username_.empty() && !proxy_password_.empty();

  auto my_write = [&](const std::vector<uint8_t>& req) {
    write(is_secure_ ? secure_socket_->next_layer() : *socket_, buffer(req));
  };
  auto my_read = [&](uint8_t* res, int i) {
    read(is_secure_ ? secure_socket_->next_layer() : *socket_, buffer(res, i));
  };

  std::vector<uint8_t> auth_req{0x05};
  if (auth) {
    auth_req.push_back(0x02);
    auth_req.push_back(0x00);
    auth_req.push_back(0x02);
  } else {
    auth_req.push_back(0x01);
    auth_req.push_back(0x00);
  }
  my_write(auth_req);
  uint8_t authen_reply[2];
  my_read(authen_reply, 2);
  if (authen_reply[0] != 0x05) {
    LOG_F(ERROR, "Proxy failed to initialize");
    return false;
  }

  if (auth && authen_reply[1] == 0x02) {
    // Reference: https://tools.ietf.org/html/rfc1929
    std::vector<uint8_t> up_req{0x01};
    up_req.push_back(proxy_username_.length());
    up_req.insert(up_req.end(), proxy_username_.begin(), proxy_username_.end());
    up_req.push_back(proxy_password_.length());
    up_req.insert(up_req.end(), proxy_password_.begin(), proxy_password_.end());
    my_write(up_req);
    uint8_t up_reply[2];
    my_read(up_reply, 2);
    if (up_reply[0] != 0x01 || up_reply[1] != 0x00) {
      LOG_F(ERROR, "Authentication unsuccessful");
      return false;
    }
  } else if (authen_reply[1] != 0x00) {
    LOG_F(ERROR, "Authentication wrong method: %02x", authen_reply[1]);
    return false;
  }

  std::vector<uint8_t> connect_req{0x05, 0x01, 0x00, 0x03};
  connect_req.push_back(host_.length());
  connect_req.insert(connect_req.end(), host_.begin(), host_.end());
  connect_req.push_back((port_ >> 8) & 0xff);
  connect_req.push_back(port_ & 0xff);
  my_write(connect_req);
  uint8_t connect_reply[4];
  my_read(connect_reply, 4);
  if (connect_reply[0] != 0x05 || connect_reply[1] != 0x00 ||
      connect_reply[2] != 0x00) {
    LOG_F(ERROR, "Connect socks5 failed: %02x", connect_reply[1]);
    return false;
  }

  uint8_t resp[256];
  switch (connect_reply[3]) {
    case 0x01:  // IP V4
      my_read(resp, 4);
      break;
    case 0x04:  // IP V6
      my_read(resp, 16);
      break;
    case 0x03:  // DOMAINNAME
      my_read(resp, 1);
      my_read(resp, resp[0]);
      break;
    default:
      LOG_F(ERROR, "Error: malformed proxy response");
      return false;
  }
  my_read(resp, 2);
  return true;
}

}  // namespace nunchuk
