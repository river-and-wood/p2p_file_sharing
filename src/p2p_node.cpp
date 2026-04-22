#include "common.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <deque>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <stdexcept>

namespace fs = std::filesystem;

namespace {

bool parse_bool_str(const std::string &v) {
    return v == "1" || v == "true" || v == "TRUE" || v == "yes" || v == "on";
}

struct Metadata {
    std::string filename;
    std::uint64_t filesize{0};
    std::uint32_t chunk_size{0};
    std::vector<std::string> chunk_hashes;
    std::string file_hash;
    std::string meta_id;
    std::string signature_alg;
    std::string signature;

    std::size_t chunk_count() const {
        if (chunk_size == 0) {
            return 0;
        }
        return static_cast<std::size_t>((filesize + chunk_size - 1) / chunk_size);
    }

    bool verify_chunk(std::size_t idx, const std::vector<std::uint8_t> &data) const {
        if (idx >= chunk_hashes.size()) {
            return false;
        }
        return chunk_hashes[idx] == p2p::sha256_bytes(data);
    }
};

std::string metadata_canonical_payload(const Metadata &m) {
    return "filename=" + m.filename + "\n" +
           "filesize=" + std::to_string(m.filesize) + "\n" +
           "chunk_size=" + std::to_string(m.chunk_size) + "\n" +
           "file_hash=" + m.file_hash + "\n" +
           "meta_id=" + m.meta_id + "\n" +
           "chunk_hashes=" + p2p::join(m.chunk_hashes, ',') + "\n";
}

void sign_metadata(Metadata &m, const std::string &secret_key) {
    if (secret_key.empty()) {
        m.signature_alg.clear();
        m.signature.clear();
        return;
    }
    m.signature_alg = "HMAC-SHA256";
    m.signature = p2p::hmac_sha256_hex(secret_key, metadata_canonical_payload(m));
}

bool verify_metadata_signature(const Metadata &m, const std::string &secret_key) {
    const bool has_sig = !m.signature_alg.empty() || !m.signature.empty();
    if (secret_key.empty()) {
        return !has_sig;
    }
    if (!has_sig || m.signature_alg != "HMAC-SHA256" || m.signature.empty()) {
        return false;
    }
    return m.signature == p2p::hmac_sha256_hex(secret_key, metadata_canonical_payload(m));
}

Metadata create_metadata(const fs::path &path, std::uint32_t chunk_size) {
    if (!fs::exists(path)) {
        throw std::runtime_error("file not found: " + path.string());
    }
    Metadata m;
    m.filename = path.filename().string();
    m.filesize = fs::file_size(path);
    m.chunk_size = chunk_size;

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open file: " + path.string());
    }
    std::vector<std::uint8_t> buf(chunk_size);
    while (in) {
        in.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in.gcount();
        if (got <= 0) {
            break;
        }
        std::vector<std::uint8_t> piece(buf.begin(), buf.begin() + got);
        m.chunk_hashes.push_back(p2p::sha256_bytes(piece));
    }
    m.file_hash = p2p::sha256_file(path);
    m.meta_id = p2p::sha256_string(m.file_hash + ":" + std::to_string(m.filesize) + ":" + std::to_string(m.chunk_size));
    return m;
}

void save_metadata(const Metadata &m, const fs::path &out) {
    fs::create_directories(out.parent_path());
    std::ofstream os(out, std::ios::trunc);
    if (!os) {
        throw std::runtime_error("failed to write metadata: " + out.string());
    }
    os << metadata_canonical_payload(m);
    if (!m.signature_alg.empty()) {
        os << "signature_alg=" << m.signature_alg << "\n";
    }
    if (!m.signature.empty()) {
        os << "signature=" << m.signature << "\n";
    }
}

Metadata load_metadata(const fs::path &path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("failed to open metadata: " + path.string());
    }
    Metadata m;
    std::string line;
    while (std::getline(in, line)) {
        auto pos = line.find('=');
        if (pos == std::string::npos) {
            continue;
        }
        std::string key = line.substr(0, pos);
        std::string val = line.substr(pos + 1);
        if (key == "filename") {
            m.filename = val;
        } else if (key == "filesize") {
            m.filesize = static_cast<std::uint64_t>(std::stoull(val));
        } else if (key == "chunk_size") {
            m.chunk_size = static_cast<std::uint32_t>(std::stoul(val));
        } else if (key == "file_hash") {
            m.file_hash = val;
        } else if (key == "meta_id") {
            m.meta_id = val;
        } else if (key == "chunk_hashes") {
            m.chunk_hashes = p2p::split(val, ',');
            if (m.chunk_hashes.size() == 1 && m.chunk_hashes[0].empty()) {
                m.chunk_hashes.clear();
            }
        } else if (key == "signature_alg") {
            m.signature_alg = val;
        } else if (key == "signature") {
            m.signature = val;
        }
    }
    if (m.chunk_count() != m.chunk_hashes.size()) {
        throw std::runtime_error("invalid metadata: chunk_count mismatch");
    }
    return m;
}

struct StoreState {
    std::set<int> completed;
    std::unordered_map<std::string, int> peer_failures;
};

class ChunkStore {
public:
    ChunkStore(Metadata meta, fs::path base_dir, std::optional<fs::path> source)
        : meta_(std::move(meta)), base_dir_(std::move(base_dir)), source_file_(std::move(source)) {
        chunks_dir_ = base_dir_ / "chunks";
        state_file_ = base_dir_ / "state.txt";
        fs::create_directories(chunks_dir_);
    }

    const Metadata &meta() const { return meta_; }

    fs::path chunk_path(int idx) const {
        std::ostringstream oss;
        oss << std::setw(8) << std::setfill('0') << idx << ".part";
        return chunks_dir_ / oss.str();
    }

    bool has_chunk(int idx) const {
        if (idx < 0 || static_cast<std::size_t>(idx) >= meta_.chunk_count()) {
            return false;
        }
        if (source_file_.has_value()) {
            return true;
        }
        return fs::exists(chunk_path(idx));
    }

    std::vector<std::uint8_t> read_chunk(int idx) const {
        if (idx < 0 || static_cast<std::size_t>(idx) >= meta_.chunk_count()) {
            throw std::runtime_error("chunk index out of range");
        }
        if (source_file_.has_value()) {
            std::ifstream in(*source_file_, std::ios::binary);
            if (!in) {
                throw std::runtime_error("failed to open source file");
            }
            in.seekg(static_cast<std::streamoff>(static_cast<std::uint64_t>(idx) * meta_.chunk_size));
            std::vector<std::uint8_t> buf(meta_.chunk_size);
            in.read(reinterpret_cast<char *>(buf.data()), static_cast<std::streamsize>(buf.size()));
            std::streamsize got = in.gcount();
            if (got < 0) {
                throw std::runtime_error("source read error");
            }
            buf.resize(static_cast<std::size_t>(got));
            return buf;
        }
        std::ifstream in(chunk_path(idx), std::ios::binary);
        if (!in) {
            throw std::runtime_error("missing chunk file");
        }
        std::vector<std::uint8_t> out;
        in.seekg(0, std::ios::end);
        auto size = in.tellg();
        in.seekg(0, std::ios::beg);
        if (size < 0) {
            throw std::runtime_error("chunk file size error");
        }
        out.resize(static_cast<std::size_t>(size));
        in.read(reinterpret_cast<char *>(out.data()), static_cast<std::streamsize>(out.size()));
        return out;
    }

    bool write_chunk(int idx, const std::vector<std::uint8_t> &data) {
        return p2p::atomic_write_file(chunk_path(idx), data);
    }

    std::set<int> scan_valid_chunks() {
        std::set<int> done;
        for (std::size_t i = 0; i < meta_.chunk_count(); ++i) {
            auto p = chunk_path(static_cast<int>(i));
            if (!fs::exists(p)) {
                continue;
            }
            try {
                auto bytes = read_chunk(static_cast<int>(i));
                if (meta_.verify_chunk(i, bytes)) {
                    done.insert(static_cast<int>(i));
                } else {
                    fs::remove(p);
                }
            } catch (...) {
                std::error_code ec;
                fs::remove(p, ec);
            }
        }
        return done;
    }

    void save_state(const StoreState &s) {
        std::ostringstream oss;
        std::vector<std::string> completed;
        for (int idx : s.completed) {
            completed.push_back(std::to_string(idx));
        }
        std::vector<std::string> failures;
        for (const auto &[id, cnt] : s.peer_failures) {
            failures.push_back(id + ":" + std::to_string(cnt));
        }
        oss << "completed=" << p2p::join(completed, ',') << "\n";
        oss << "peer_failures=" << p2p::join(failures, ';') << "\n";
        const std::string payload = oss.str();
        auto data = std::vector<std::uint8_t>(payload.begin(), payload.end());
        p2p::atomic_write_file(state_file_, data);
    }

    StoreState load_state() {
        StoreState out;
        out.completed = scan_valid_chunks();
        if (!fs::exists(state_file_)) {
            return out;
        }
        std::ifstream in(state_file_);
        if (!in) {
            return out;
        }
        std::string line;
        while (std::getline(in, line)) {
            auto pos = line.find('=');
            if (pos == std::string::npos) {
                continue;
            }
            std::string key = line.substr(0, pos);
            std::string val = line.substr(pos + 1);
            if (key == "peer_failures") {
                for (const auto &entry : p2p::split(val, ';')) {
                    if (entry.empty()) {
                        continue;
                    }
                    auto p = entry.rfind(':');
                    if (p == std::string::npos) {
                        continue;
                    }
                    try {
                        out.peer_failures[entry.substr(0, p)] = std::stoi(entry.substr(p + 1));
                    } catch (...) {
                    }
                }
            }
        }
        return out;
    }

    void merge_to(const fs::path &output) {
        fs::create_directories(output.parent_path());
        fs::path tmp = output;
        tmp += ".partial";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) {
                throw std::runtime_error("cannot create merged file");
            }
            for (std::size_t i = 0; i < meta_.chunk_count(); ++i) {
                auto chunk = read_chunk(static_cast<int>(i));
                out.write(reinterpret_cast<const char *>(chunk.data()), static_cast<std::streamsize>(chunk.size()));
                if (!out) {
                    throw std::runtime_error("write merged file failed");
                }
            }
        }
        if (fs::file_size(tmp) != meta_.filesize) {
            throw std::runtime_error("merged file size mismatch");
        }
        if (p2p::sha256_file(tmp) != meta_.file_hash) {
            throw std::runtime_error("merged file hash mismatch");
        }
        fs::rename(tmp, output);
    }

private:
    Metadata meta_;
    fs::path base_dir_;
    fs::path chunks_dir_;
    fs::path state_file_;
    std::optional<fs::path> source_file_;
};

std::string make_auth_token(
    const std::string &secret_key,
    const std::string &meta_id,
    const std::string &node_id,
    std::int64_t ts_sec,
    const std::string &nonce) {
    return p2p::hmac_sha256_hex(
        secret_key,
        meta_id + "|" + node_id + "|" + std::to_string(ts_sec) + "|" + nonce);
}

std::string make_tracker_auth_token(
    const std::string &secret_key,
    const std::string &action,
    const std::string &node_id,
    std::int64_t ts_sec,
    const std::string &nonce,
    const std::string &payload) {
    return p2p::hmac_sha256_hex(
        secret_key,
        action + "|" + node_id + "|" + std::to_string(ts_sec) + "|" + nonce + "|" + payload);
}

class NonceCache {
public:
    explicit NonceCache(std::int64_t ttl_sec, std::size_t max_entries = 200000)
        : ttl_sec_(std::max<std::int64_t>(10, ttl_sec)),
          max_entries_(std::max<std::size_t>(1000, max_entries)) {}

    bool allow_and_store(const std::string &nonce, std::int64_t ts_sec) {
        if (nonce.empty() || nonce.size() > 128) {
            return false;
        }
        const std::int64_t now = p2p::unix_timestamp_sec();
        const std::int64_t min_ts = now - ttl_sec_;
        const std::int64_t max_ts = now + ttl_sec_;
        if (ts_sec < min_ts || ts_sec > max_ts) {
            return false;
        }
        std::lock_guard<std::mutex> lk(mu_);
        cleanup_locked(now);
        auto it = seen_.find(nonce);
        if (it != seen_.end()) {
            return false;
        }
        while (seen_.size() >= max_entries_ && !order_.empty()) {
            const auto victim = order_.front();
            order_.pop_front();
            seen_.erase(victim);
        }
        seen_[nonce] = now;
        order_.push_back(nonce);
        return true;
    }

private:
    void cleanup_locked(std::int64_t now) {
        while (!order_.empty()) {
            const auto &front = order_.front();
            auto it = seen_.find(front);
            if (it == seen_.end()) {
                order_.pop_front();
                continue;
            }
            if ((now - it->second) <= ttl_sec_) {
                break;
            }
            seen_.erase(it);
            order_.pop_front();
        }
    }

    std::int64_t ttl_sec_;
    std::size_t max_entries_;
    std::mutex mu_;
    std::unordered_map<std::string, std::int64_t> seen_;
    std::deque<std::string> order_;
};

class Runtime {
public:
    Runtime(
        std::string node_id,
        ChunkStore *store,
        std::set<int> completed,
        std::size_t upload_rate,
        std::string auth_key,
        double corrupt_rate)
        : node_id_(std::move(node_id)),
          store_(store),
          completed_(std::move(completed)),
          upload_limiter_(upload_rate),
          auth_key_(std::move(auth_key)),
          started_at_sec_(p2p::unix_timestamp_sec()),
          nonce_cache_(120),
          corrupt_rate_(std::clamp(corrupt_rate, 0.0, 1.0)) {}

    const Metadata &meta() const { return store_->meta(); }
    p2p::Stats &stats() { return stats_; }
    const std::string &node_id() const { return node_id_; }
    std::int64_t uptime_sec() const { return std::max<std::int64_t>(0, p2p::unix_timestamp_sec() - started_at_sec_); }

    void mark_done(int idx) {
        std::lock_guard<std::mutex> lk(mu_);
        completed_.insert(idx);
    }

    bool has_done(int idx) {
        std::lock_guard<std::mutex> lk(mu_);
        return completed_.find(idx) != completed_.end();
    }

    int completed_count() {
        std::lock_guard<std::mutex> lk(mu_);
        return static_cast<int>(completed_.size());
    }

    std::set<int> completed_copy() {
        std::lock_guard<std::mutex> lk(mu_);
        return completed_;
    }

    std::string bitfield() {
        std::string bits(meta().chunk_count(), '0');
        std::lock_guard<std::mutex> lk(mu_);
        for (int idx : completed_) {
            if (idx >= 0 && static_cast<std::size_t>(idx) < bits.size()) {
                bits[static_cast<std::size_t>(idx)] = '1';
            }
        }
        return bits;
    }

    std::string handle_request(const std::string &line) {
        std::istringstream iss(line);
        std::string cmd;
        iss >> cmd;
        if (cmd == "PING") {
            return "PONG";
        }

        if (cmd == "HANDSHAKE" || cmd == "GET_BITFIELD") {
            std::string remote_node;
            std::string meta_id;
            std::int64_t ts = 0;
            std::string nonce;
            std::string token;
            iss >> remote_node >> meta_id;
            if (!(iss >> ts >> nonce >> token)) {
                return "ERR invalid_auth_fields";
            }
            if (meta_id != meta().meta_id) {
                return "ERR meta_mismatch";
            }
            if (!authenticate(remote_node, meta_id, ts, nonce, token)) {
                return "ERR auth_failed";
            }
            return "BITFIELD " + std::to_string(meta().chunk_count()) + " " + bitfield() + " " + node_id_;
        }

        if (cmd == "REQUEST_CHUNK") {
            std::string remote_node;
            std::string meta_id;
            int index = -1;
            std::int64_t ts = 0;
            std::string nonce;
            std::string token;
            iss >> remote_node >> meta_id >> index;
            if (!(iss >> ts >> nonce >> token)) {
                return "ERR invalid_auth_fields";
            }
            if (meta_id != meta().meta_id) {
                return "ERR meta_mismatch";
            }
            if (!authenticate(remote_node, meta_id, ts, nonce, token)) {
                return "ERR auth_failed";
            }
            if (index < 0 || static_cast<std::size_t>(index) >= meta().chunk_count()) {
                return "ERR invalid_index";
            }
            if (!has_done(index) || !store_->has_chunk(index)) {
                return "ERR chunk_unavailable";
            }
            auto bytes = store_->read_chunk(index);
            if (!meta().verify_chunk(static_cast<std::size_t>(index), bytes)) {
                return "ERR local_chunk_corrupted";
            }
            if (should_corrupt()) {
                if (!bytes.empty()) {
                    bytes[0] = static_cast<std::uint8_t>(bytes[0] ^ 0xFF);
                }
            }
            upload_limiter_.acquire(bytes.size());
            stats_.bytes_sent.fetch_add(bytes.size(), std::memory_order_relaxed);
            return "CHUNK_DATA " + std::to_string(index) + " " + meta().chunk_hashes[static_cast<std::size_t>(index)] + " " + p2p::hex_encode(bytes);
        }

        return "ERR unknown_command";
    }

private:
    bool should_corrupt() {
        if (corrupt_rate_ <= 0.0) {
            return false;
        }
        std::lock_guard<std::mutex> lk(rand_mu_);
        std::uniform_real_distribution<double> dist(0.0, 1.0);
        return dist(rng_) < corrupt_rate_;
    }

    bool authenticate(
        const std::string &remote_node,
        const std::string &meta_id,
        std::int64_t ts,
        const std::string &nonce,
        const std::string &token) {
        if (!nonce_cache_.allow_and_store(nonce, ts)) {
            return false;
        }
        const auto expected = make_auth_token(auth_key_, meta_id, remote_node, ts, nonce);
        return expected == token;
    }

    std::string node_id_;
    ChunkStore *store_;
    std::set<int> completed_;
    std::mutex mu_;
    p2p::TokenBucket upload_limiter_;
    p2p::Stats stats_;
    std::string auth_key_;
    std::int64_t started_at_sec_;
    NonceCache nonce_cache_;
    double corrupt_rate_;
    std::mutex rand_mu_;
    std::mt19937_64 rng_{std::random_device{}()};
};

struct TlsOptions {
    bool enabled{false};
    bool verify_peer{false};
    std::string cert_file{};
    std::string key_file{};
    std::string ca_file{};
};

class PeerServer {
public:
    PeerServer(Runtime *runtime, std::string host, int port, int max_connections, TlsOptions tls_options)
        : runtime_(runtime),
          host_(std::move(host)),
          port_(port),
          max_connections_(std::max(1, max_connections)),
          tls_options_(std::move(tls_options)) {}
    ~PeerServer() { stop(); }

    void start() {
        if (tls_options_.enabled) {
            if (tls_options_.cert_file.empty() || tls_options_.key_file.empty()) {
                throw std::runtime_error("peer TLS enabled but --cert-file/--key-file missing");
            }
            tls_ctx_ = p2p::create_server_ssl_ctx(
                tls_options_.cert_file,
                tls_options_.key_file,
                tls_options_.ca_file,
                tls_options_.verify_peer);
            if (tls_ctx_ == nullptr) {
                throw std::runtime_error("failed to create peer TLS context");
            }
        }
        lfd_ = p2p::listen_tcp(host_, port_, 128);
        if (lfd_ < 0) {
            p2p::free_ssl_ctx(tls_ctx_);
            tls_ctx_ = nullptr;
            throw std::runtime_error("failed to listen peer server");
        }
        worker_ = std::thread([this]() { accept_loop(); });
    }

    void stop() {
        stop_.store(true);
        if (lfd_ >= 0) {
            ::shutdown(lfd_, SHUT_RDWR);
            p2p::close_fd(lfd_);
            lfd_ = -1;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        join_all_workers();
        p2p::free_ssl_ctx(tls_ctx_);
        tls_ctx_ = nullptr;
    }

private:
    struct WorkerRec {
        std::thread th;
        std::shared_ptr<std::atomic<bool>> done;
    };

    void accept_loop() {
        while (!stop_.load()) {
            reap_finished_workers();
            sockaddr_in caddr{};
            socklen_t clen = sizeof(caddr);
            int cfd = accept(lfd_, reinterpret_cast<sockaddr *>(&caddr), &clen);
            if (cfd < 0) {
                if (stop_.load()) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(active_mu_);
                if (active_connections_ >= max_connections_) {
                    p2p::close_fd(cfd);
                    continue;
                }
                active_connections_ += 1;
            }
            auto done = std::make_shared<std::atomic<bool>>(false);
            WorkerRec rec;
            rec.done = done;
            rec.th = std::thread([this, cfd, done]() {
                handle_client(cfd);
                done->store(true, std::memory_order_release);
            });
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.push_back(std::move(rec));
        }
    }

    void set_connection_timeout(int cfd) {
        timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    void finish_connection() {
        std::lock_guard<std::mutex> lk(active_mu_);
        if (active_connections_ > 0) {
            active_connections_ -= 1;
        }
    }

    void reap_finished_workers() {
        std::lock_guard<std::mutex> lk(workers_mu_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if (!it->done->load(std::memory_order_acquire)) {
                ++it;
                continue;
            }
            if (it->th.joinable()) {
                it->th.join();
            }
            it = workers_.erase(it);
        }
    }

    void join_all_workers() {
        std::deque<WorkerRec> local;
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            local.swap(workers_);
        }
        for (auto &w : local) {
            if (w.th.joinable()) {
                w.th.join();
            }
        }
    }

    void handle_client(int cfd) {
        set_connection_timeout(cfd);
        SSL *ssl = nullptr;
        if (tls_options_.enabled) {
            ssl = p2p::tls_accept(cfd, tls_ctx_);
            if (ssl == nullptr) {
                p2p::close_fd(cfd);
                finish_connection();
                return;
            }
        }
        auto recv_line_any = [&](std::string &line, std::size_t max_len) -> bool {
            if (tls_options_.enabled) {
                return p2p::recv_line_ssl(ssl, line, max_len);
            }
            return p2p::recv_line(cfd, line, max_len);
        };
        auto send_line_any = [&](const std::string &line) -> bool {
            if (tls_options_.enabled) {
                return p2p::send_line_ssl(ssl, line);
            }
            return p2p::send_line(cfd, line);
        };

        std::string req;
        while (recv_line_any(req, 64 * 1024 * 1024)) {
            try {
                auto resp = runtime_->handle_request(req);
                if (!send_line_any(resp)) {
                    break;
                }
            } catch (...) {
                runtime_->stats().errors.fetch_add(1, std::memory_order_relaxed);
                send_line_any("ERR internal");
            }
        }
        p2p::close_ssl(ssl);
        p2p::close_fd(cfd);
        finish_connection();
    }

    Runtime *runtime_;
    std::string host_;
    int port_;
    int max_connections_;
    TlsOptions tls_options_;
    SSL_CTX *tls_ctx_{nullptr};
    int lfd_{-1};
    std::mutex workers_mu_;
    std::deque<WorkerRec> workers_;
    std::mutex active_mu_;
    int active_connections_{0};
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

class StatsHttpServer {
public:
    StatsHttpServer(Runtime *runtime, std::string host, int port)
        : runtime_(runtime), host_(std::move(host)), port_(port) {}
    ~StatsHttpServer() { stop(); }

    void start_if_enabled() {
        if (port_ <= 0) {
            return;
        }
        lfd_ = p2p::listen_tcp(host_, port_, 64);
        if (lfd_ < 0) {
            throw std::runtime_error("failed to listen stats http server");
        }
        worker_ = std::thread([this]() { accept_loop(); });
    }

    void stop() {
        stop_.store(true);
        if (lfd_ >= 0) {
            ::shutdown(lfd_, SHUT_RDWR);
            p2p::close_fd(lfd_);
            lfd_ = -1;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        join_all_workers();
    }

private:
    struct WorkerRec {
        std::thread th;
        std::shared_ptr<std::atomic<bool>> done;
    };

    void accept_loop() {
        while (!stop_.load()) {
            reap_finished_workers();
            sockaddr_in caddr{};
            socklen_t clen = sizeof(caddr);
            int cfd = accept(lfd_, reinterpret_cast<sockaddr *>(&caddr), &clen);
            if (cfd < 0) {
                if (stop_.load()) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(active_mu_);
                active_connections_ += 1;
            }
            auto done = std::make_shared<std::atomic<bool>>(false);
            WorkerRec rec;
            rec.done = done;
            rec.th = std::thread([this, cfd, done]() {
                handle_client(cfd);
                done->store(true, std::memory_order_release);
            });
            std::lock_guard<std::mutex> lk(workers_mu_);
            workers_.push_back(std::move(rec));
        }
    }

    void set_connection_timeout(int cfd) {
        timeval tv{};
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    void finish_connection() {
        std::lock_guard<std::mutex> lk(active_mu_);
        if (active_connections_ > 0) {
            active_connections_ -= 1;
        }
    }

    void reap_finished_workers() {
        std::lock_guard<std::mutex> lk(workers_mu_);
        for (auto it = workers_.begin(); it != workers_.end();) {
            if (!it->done->load(std::memory_order_acquire)) {
                ++it;
                continue;
            }
            if (it->th.joinable()) {
                it->th.join();
            }
            it = workers_.erase(it);
        }
    }

    void join_all_workers() {
        std::deque<WorkerRec> local;
        {
            std::lock_guard<std::mutex> lk(workers_mu_);
            local.swap(workers_);
        }
        for (auto &w : local) {
            if (w.th.joinable()) {
                w.th.join();
            }
        }
    }

    std::string stats_json() {
        const auto &meta = runtime_->meta();
        const auto done = runtime_->completed_count();
        const auto total = static_cast<int>(meta.chunk_count());
        const auto &s = runtime_->stats();
        std::ostringstream oss;
        oss << "{"
            << "\"node_id\":\"" << runtime_->node_id() << "\","
            << "\"meta_id\":\"" << meta.meta_id << "\","
            << "\"completed_chunks\":" << done << ","
            << "\"total_chunks\":" << total << ","
            << "\"bytes_sent\":" << s.bytes_sent.load() << ","
            << "\"bytes_received\":" << s.bytes_received.load() << ","
            << "\"active_peers\":" << s.active_peers.load() << ","
            << "\"errors\":" << s.errors.load() << ","
            << "\"uptime_sec\":" << runtime_->uptime_sec()
            << "}";
        return oss.str();
    }

    void handle_client(int cfd) {
        set_connection_timeout(cfd);
        std::string line;
        if (!p2p::recv_line(cfd, line, 32 * 1024)) {
            p2p::close_fd(cfd);
            finish_connection();
            return;
        }
        std::istringstream iss(line);
        std::string method;
        std::string path;
        iss >> method >> path;

        std::string body;
        std::string status = "200 OK";
        if (method != "GET" || path != "/stats") {
            status = "404 Not Found";
            body = "{\"error\":\"not found\"}";
        } else {
            body = stats_json();
        }

        std::ostringstream resp;
        resp << "HTTP/1.1 " << status << "\r\n";
        resp << "Content-Type: application/json\r\n";
        resp << "Content-Length: " << body.size() << "\r\n";
        resp << "Connection: close\r\n\r\n";
        resp << body;
        send(cfd, resp.str().data(), resp.str().size(), 0);
        p2p::close_fd(cfd);
        finish_connection();
    }

    Runtime *runtime_;
    std::string host_;
    int port_;
    int lfd_{-1};
    std::mutex workers_mu_;
    std::deque<WorkerRec> workers_;
    std::mutex active_mu_;
    int active_connections_{0};
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

class UdpNatService {
public:
    UdpNatService(
        std::string node_id,
        std::string bind_host,
        int udp_port,
        std::string tracker_udp_ip,
        int tracker_udp_port)
        : node_id_(std::move(node_id)),
          bind_host_(std::move(bind_host)),
          udp_port_(udp_port),
          tracker_udp_ip_(std::move(tracker_udp_ip)),
          tracker_udp_port_(tracker_udp_port) {}
    ~UdpNatService() { stop(); }

    bool start() {
        if (udp_port_ <= 0) {
            return false;
        }
        sfd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (sfd_ < 0) {
            return false;
        }
        int reuse = 1;
        setsockopt(sfd_, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 200 * 1000;
        setsockopt(sfd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<std::uint16_t>(udp_port_));
        if (bind_host_ == "0.0.0.0") {
            addr.sin_addr.s_addr = INADDR_ANY;
        } else if (inet_pton(AF_INET, bind_host_.c_str(), &addr.sin_addr) != 1) {
            p2p::close_fd(sfd_);
            sfd_ = -1;
            return false;
        }
        if (bind(sfd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
            p2p::close_fd(sfd_);
            sfd_ = -1;
            return false;
        }

        running_.store(true);
        worker_ = std::thread([this]() { loop(); });
        if (!tracker_udp_ip_.empty() && tracker_udp_port_ > 0) {
            stun_worker_ = std::thread([this]() { stun_keepalive_loop(); });
        }
        return true;
    }

    void stop() {
        running_.store(false);
        if (sfd_ >= 0) {
            p2p::close_fd(sfd_);
            sfd_ = -1;
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        if (stun_worker_.joinable()) {
            stun_worker_.join();
        }
    }

    int udp_port() const { return udp_port_; }

    std::optional<std::pair<std::string, int>> public_endpoint() const {
        std::lock_guard<std::mutex> lk(public_mu_);
        if (public_udp_ip_.empty() || public_udp_port_ <= 0) {
            return std::nullopt;
        }
        return std::make_pair(public_udp_ip_, public_udp_port_);
    }

    void set_stun_token(const std::string &token) {
        std::lock_guard<std::mutex> lk(token_mu_);
        stun_token_ = token;
    }

    void send_punch(const std::string &ip, int udp_port) {
        if (sfd_ < 0 || udp_port <= 0) {
            return;
        }
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(static_cast<std::uint16_t>(udp_port));
        if (inet_pton(AF_INET, ip.c_str(), &dst.sin_addr) != 1) {
            return;
        }
        const std::string msg = "PUNCH " + node_id_;
        {
            std::lock_guard<std::mutex> lk(send_mu_);
            sendto(sfd_, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
        }
        punches_sent_.fetch_add(1, std::memory_order_relaxed);
    }

private:
    void send_stun_probe() {
        if (sfd_ < 0 || tracker_udp_port_ <= 0 || tracker_udp_ip_.empty()) {
            return;
        }
        std::string token;
        {
            std::lock_guard<std::mutex> lk(token_mu_);
            token = stun_token_;
        }
        if (token.empty()) {
            return;
        }
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(static_cast<std::uint16_t>(tracker_udp_port_));
        if (inet_pton(AF_INET, tracker_udp_ip_.c_str(), &dst.sin_addr) != 1) {
            return;
        }
        const std::string msg = "STUN_REQUEST " + node_id_ + " " + token;
        std::lock_guard<std::mutex> lk(send_mu_);
        sendto(sfd_, msg.data(), msg.size(), 0, reinterpret_cast<sockaddr *>(&dst), sizeof(dst));
    }

    void stun_keepalive_loop() {
        while (running_.load()) {
            send_stun_probe();
            for (int i = 0; i < 15 && running_.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }
    }

    void loop() {
        std::array<char, 1024> buf{};
        while (running_.load()) {
            sockaddr_in src{};
            socklen_t slen = sizeof(src);
            int n = recvfrom(sfd_, buf.data(), static_cast<int>(buf.size() - 1), 0, reinterpret_cast<sockaddr *>(&src), &slen);
            if (n <= 0) {
                continue;
            }
            std::string msg(buf.data(), static_cast<std::size_t>(n));
            if (msg.rfind("PUNCH ", 0) == 0) {
                punches_received_.fetch_add(1, std::memory_order_relaxed);
                const std::string ack = "PUNCH_ACK " + node_id_;
                std::lock_guard<std::mutex> lk(send_mu_);
                sendto(sfd_, ack.data(), ack.size(), 0, reinterpret_cast<sockaddr *>(&src), slen);
                continue;
            }
            if (msg.rfind("STUN_RESPONSE ", 0) == 0) {
                std::istringstream iss(msg);
                std::string tag;
                std::string ip;
                int port = 0;
                iss >> tag >> ip >> port;
                if (!ip.empty() && port > 0) {
                    std::lock_guard<std::mutex> lk(public_mu_);
                    public_udp_ip_ = ip;
                    public_udp_port_ = port;
                }
            }
        }
    }

    std::string node_id_;
    std::string bind_host_;
    int udp_port_{0};
    std::string tracker_udp_ip_;
    int tracker_udp_port_{0};
    int sfd_{-1};
    std::atomic<bool> running_{false};
    std::thread worker_;
    std::thread stun_worker_;
    std::mutex send_mu_;
    mutable std::mutex token_mu_;
    std::string stun_token_;
    mutable std::mutex public_mu_;
    std::string public_udp_ip_;
    int public_udp_port_{0};
    std::atomic<std::uint64_t> punches_sent_{0};
    std::atomic<std::uint64_t> punches_received_{0};
};

struct PeerEndpoint {
    std::string id;
    std::string ip;
    int port{0};
    std::string udp_ip;
    int udp_port{0};
};

class TrackerClient {
public:
    TrackerClient(std::string ip, int port, bool tls_enabled, SSL_CTX *tls_client_ctx, std::string auth_key)
        : ip_(std::move(ip)),
          port_(port),
          tls_enabled_(tls_enabled),
          tls_client_ctx_(tls_client_ctx),
          auth_key_(std::move(auth_key)) {}

    bool register_peer(const std::string &id, const std::string &ip, int port, int udp_port, const std::vector<std::string> &files) {
        std::string files_csv = p2p::join(files, ',');
        const auto ts = p2p::unix_timestamp_sec();
        const auto nonce = p2p::random_hex(12);
        const std::string payload = ip + "|" + std::to_string(port) + "|" + files_csv + "|" + std::to_string(udp_port);
        const auto req_token = make_tracker_auth_token(auth_key_, "REGISTER", id, ts, nonce, payload);
        auto resp = rpc(
            "REGISTER " + id + " " + ip + " " + std::to_string(port) + " " + files_csv + " " + std::to_string(udp_port) + " " +
            std::to_string(ts) + " " + nonce + " " + req_token);
        std::istringstream iss(resp);
        std::string tag;
        std::string stun_token;
        iss >> tag >> stun_token;
        if (tag != "OK") {
            return false;
        }
        if (!stun_token.empty()) {
            std::lock_guard<std::mutex> lk(token_mu_);
            stun_token_ = stun_token;
        }
        return true;
    }

    bool ping(const std::string &id) {
        const auto ts = p2p::unix_timestamp_sec();
        const auto nonce = p2p::random_hex(12);
        const auto token = make_tracker_auth_token(auth_key_, "PING", id, ts, nonce, "");
        auto resp = rpc("PING " + id + " " + std::to_string(ts) + " " + nonce + " " + token);
        return resp.rfind("OK", 0) == 0;
    }

    std::string stun_token_copy() const {
        std::lock_guard<std::mutex> lk(token_mu_);
        return stun_token_;
    }

    std::vector<PeerEndpoint> get_peers(const std::string &exclude_id, const std::string &meta_id, int limit) {
        const auto ts = p2p::unix_timestamp_sec();
        const auto nonce = p2p::random_hex(12);
        const auto token = make_tracker_auth_token(
            auth_key_, "GET_PEERS", exclude_id, ts, nonce, meta_id + "|" + std::to_string(limit));
        auto resp = rpc(
            "GET_PEERS " + exclude_id + " " + meta_id + " " + std::to_string(limit) + " " + std::to_string(ts) + " " + nonce + " " + token);
        std::istringstream iss(resp);
        std::string tag;
        int n = 0;
        iss >> tag >> n;
        if (tag != "PEERS") {
            return {};
        }
        std::string body;
        std::getline(iss, body);
        body = p2p::trim(body);
        std::vector<PeerEndpoint> out;
        if (body.empty()) {
            return out;
        }
        for (const auto &entry : p2p::split(body, ';')) {
            auto parts = p2p::split(entry, ',');
            if (parts.size() != 3 && parts.size() != 4 && parts.size() != 5) {
                continue;
            }
            try {
                int port = std::stoi(parts[2]);
                std::string udp_ip = parts[1];
                int udp_port = port;
                if (parts.size() == 4) {
                    udp_port = std::stoi(parts[3]);
                } else if (parts.size() == 5) {
                    udp_ip = parts[3];
                    udp_port = std::stoi(parts[4]);
                }
                if (udp_ip.empty()) {
                    udp_ip = parts[1];
                }
                out.push_back(PeerEndpoint{parts[0], parts[1], port, udp_ip, udp_port});
            } catch (...) {
            }
        }
        return out;
    }

private:
    std::string rpc(const std::string &line) {
        int fd = p2p::connect_tcp(ip_, port_, 3000);
        if (fd < 0) {
            throw std::runtime_error("tracker connect failed");
        }
        SSL *ssl = nullptr;
        if (tls_enabled_) {
            ssl = p2p::tls_connect(fd, tls_client_ctx_, ip_);
            if (ssl == nullptr) {
                p2p::close_fd(fd);
                throw std::runtime_error("tracker TLS connect failed");
            }
        }
        std::string resp;
        bool ok = false;
        if (tls_enabled_) {
            ok = p2p::send_line_ssl(ssl, line) && p2p::recv_line_ssl(ssl, resp, 8 * 1024 * 1024);
        } else {
            ok = p2p::send_line(fd, line) && p2p::recv_line(fd, resp, 8 * 1024 * 1024);
        }
        p2p::close_ssl(ssl);
        p2p::close_fd(fd);
        if (!ok) {
            throw std::runtime_error("tracker rpc failed");
        }
        return resp;
    }

    std::string ip_;
    int port_;
    bool tls_enabled_{false};
    SSL_CTX *tls_client_ctx_{nullptr};
    std::string auth_key_;
    mutable std::mutex token_mu_;
    std::string stun_token_;
};

struct DownloadConfig {
    std::string node_id;
    Runtime *runtime{nullptr};
    ChunkStore *store{nullptr};
    TrackerClient *tracker{nullptr};
    int workers{4};
    std::size_t download_rate{10 * 1024 * 1024};
    std::string auth_key;
    bool tls_enabled{false};
    SSL_CTX *tls_client_ctx{nullptr};
    UdpNatService *udp_nat{nullptr};
    int idle_timeout_sec{45};
};

class Downloader {
public:
    explicit Downloader(DownloadConfig cfg)
        : cfg_(cfg), limiter_(cfg.download_rate) {}

    void set_peer_failures(const std::unordered_map<std::string, int> &f) {
        std::lock_guard<std::mutex> lk(mu_);
        peer_failures_ = f;
    }

    std::unordered_map<std::string, int> peer_failures_copy() {
        std::lock_guard<std::mutex> lk(mu_);
        return peer_failures_;
    }

    void run() {
        refresh_peers();

        std::vector<std::thread> threads;
        for (int i = 0; i < std::max(1, cfg_.workers); ++i) {
            threads.emplace_back([this]() { worker_loop(); });
        }

        const int total = static_cast<int>(cfg_.runtime->meta().chunk_count());
        int last_done = cfg_.runtime->completed_count();
        auto last_progress = std::chrono::steady_clock::now();
        std::string idle_reason;
        while (cfg_.runtime->completed_count() < total) {
            auto done = cfg_.runtime->completed_count();
            if (done > last_done) {
                last_done = done;
                last_progress = std::chrono::steady_clock::now();
            }
            double pct = total > 0 ? (100.0 * static_cast<double>(done) / static_cast<double>(total)) : 100.0;
            auto &s = cfg_.runtime->stats();
            std::cout << "[download] " << done << '/' << total << " (" << std::fixed << std::setprecision(1) << pct
                      << "%) peers=" << s.active_peers.load() << " recv=" << s.bytes_received.load() << "B sent="
                      << s.bytes_sent.load() << "B err=" << s.errors.load() << '\n';
            std::this_thread::sleep_for(std::chrono::milliseconds(1200));
            refresh_peers();

            const auto idle_for = std::chrono::duration_cast<std::chrono::seconds>(
                                      std::chrono::steady_clock::now() - last_progress)
                                      .count();
            if (cfg_.idle_timeout_sec > 0 && idle_for >= cfg_.idle_timeout_sec) {
                idle_reason = stalled_reason();
                break;
            }
        }

        stop_.store(true);
        for (auto &t : threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        if (!idle_reason.empty() && cfg_.runtime->completed_count() < total) {
            throw std::runtime_error("download stalled: " + idle_reason + " (increase --idle-timeout if needed)");
        }
    }

private:
    struct Task {
        int chunk_idx{-1};
        PeerEndpoint peer;
    };

    void refresh_peers() {
        std::vector<PeerEndpoint> peers;
        try {
            peers = cfg_.tracker->get_peers(cfg_.node_id, cfg_.runtime->meta().meta_id, 200);
        } catch (...) {
            return;
        }

        {
            std::lock_guard<std::mutex> lk(mu_);
            cfg_.runtime->stats().active_peers.store(static_cast<int>(peers.size()), std::memory_order_relaxed);
        }

        for (const auto &p : peers) {
            if (p.id == cfg_.node_id) {
                continue;
            }
            if (is_blacklisted(p.id)) {
                continue;
            }
            if (cfg_.udp_nat != nullptr) {
                cfg_.udp_nat->send_punch(p.udp_ip, p.udp_port);
            }
            auto bits = fetch_bitfield(p);
            if (!bits.has_value()) {
                continue;
            }
            std::lock_guard<std::mutex> lk(mu_);
            peer_bits_[p.id] = *bits;
            peer_addr_[p.id] = p;
        }
    }

    bool is_blacklisted(const std::string &id) {
        std::lock_guard<std::mutex> lk(mu_);
        return blacklist_.find(id) != blacklist_.end();
    }

    std::optional<std::unordered_set<int>> fetch_bitfield(const PeerEndpoint &p) {
        int fd = p2p::connect_tcp(p.ip, p.port, 3000);
        if (fd < 0) {
            return std::nullopt;
        }
        SSL *ssl = nullptr;
        if (cfg_.tls_enabled) {
            ssl = p2p::tls_connect(fd, cfg_.tls_client_ctx, p.ip);
            if (ssl == nullptr) {
                p2p::close_fd(fd);
                return std::nullopt;
            }
        }
        const auto ts = p2p::unix_timestamp_sec();
        const auto nonce = p2p::random_hex(12);
        const auto token = make_auth_token(cfg_.auth_key, cfg_.runtime->meta().meta_id, cfg_.node_id, ts, nonce);
        std::string req = "HANDSHAKE " + cfg_.node_id + " " + cfg_.runtime->meta().meta_id + " " + std::to_string(ts) + " " + nonce + " " + token;
        std::string resp;
        bool ok = false;
        if (cfg_.tls_enabled) {
            ok = p2p::send_line_ssl(ssl, req) && p2p::recv_line_ssl(ssl, resp, 8 * 1024 * 1024);
        } else {
            ok = p2p::send_line(fd, req) && p2p::recv_line(fd, resp, 8 * 1024 * 1024);
        }
        p2p::close_ssl(ssl);
        p2p::close_fd(fd);
        if (!ok) {
            return std::nullopt;
        }

        std::istringstream iss(resp);
        std::string tag;
        std::size_t count = 0;
        std::string bits;
        std::string remote;
        iss >> tag >> count >> bits >> remote;
        if (tag != "BITFIELD") {
            return std::nullopt;
        }
        if (bits.size() != count) {
            return std::nullopt;
        }
        std::unordered_set<int> present;
        for (std::size_t i = 0; i < bits.size(); ++i) {
            if (bits[i] == '1') {
                present.insert(static_cast<int>(i));
            }
        }
        return present;
    }

    std::optional<Task> select_task() {
        const int total = static_cast<int>(cfg_.runtime->meta().chunk_count());

        std::lock_guard<std::mutex> lk(mu_);
        int best_idx = -1;
        std::vector<std::string> owners;

        for (int idx = 0; idx < total; ++idx) {
            if (cfg_.runtime->has_done(idx)) {
                continue;
            }
            if (in_progress_.find(idx) != in_progress_.end()) {
                continue;
            }
            std::vector<std::string> candidates;
            for (const auto &[pid, bits] : peer_bits_) {
                if (blacklist_.find(pid) != blacklist_.end()) {
                    continue;
                }
                if (bits.find(idx) != bits.end()) {
                    candidates.push_back(pid);
                }
            }
            if (candidates.empty()) {
                continue;
            }
            if (best_idx == -1 || candidates.size() < owners.size()) {
                best_idx = idx;
                owners = std::move(candidates);
            }
        }

        if (best_idx == -1 || owners.empty()) {
            return std::nullopt;
        }
        std::sort(owners.begin(), owners.end(), [&](const std::string &a, const std::string &b) {
            return peer_failures_[a] < peer_failures_[b];
        });
        const auto &pid = owners.front();
        auto it = peer_addr_.find(pid);
        if (it == peer_addr_.end()) {
            return std::nullopt;
        }
        in_progress_.insert(best_idx);
        return Task{best_idx, it->second};
    }

    bool request_chunk(const Task &task) {
        if (cfg_.udp_nat != nullptr) {
            cfg_.udp_nat->send_punch(task.peer.udp_ip, task.peer.udp_port);
        }
        int fd = p2p::connect_tcp(task.peer.ip, task.peer.port, 5000);
        if (fd < 0) {
            return false;
        }
        SSL *ssl = nullptr;
        if (cfg_.tls_enabled) {
            ssl = p2p::tls_connect(fd, cfg_.tls_client_ctx, task.peer.ip);
            if (ssl == nullptr) {
                p2p::close_fd(fd);
                return false;
            }
        }

        const auto ts = p2p::unix_timestamp_sec();
        const auto nonce = p2p::random_hex(12);
        const auto token = make_auth_token(cfg_.auth_key, cfg_.runtime->meta().meta_id, cfg_.node_id, ts, nonce);
        std::string req = "REQUEST_CHUNK " + cfg_.node_id + " " + cfg_.runtime->meta().meta_id + " " + std::to_string(task.chunk_idx) +
                          " " + std::to_string(ts) + " " + nonce + " " + token;
        std::string resp;
        bool ok = false;
        if (cfg_.tls_enabled) {
            ok = p2p::send_line_ssl(ssl, req) && p2p::recv_line_ssl(ssl, resp, 64 * 1024 * 1024);
        } else {
            ok = p2p::send_line(fd, req) && p2p::recv_line(fd, resp, 64 * 1024 * 1024);
        }
        p2p::close_ssl(ssl);
        p2p::close_fd(fd);
        if (!ok) {
            return false;
        }

        std::istringstream iss(resp);
        std::string tag;
        iss >> tag;
        if (tag != "CHUNK_DATA") {
            return false;
        }
        int idx = -1;
        std::string hash;
        std::string hex;
        iss >> idx >> hash >> hex;
        if (idx != task.chunk_idx || hex.empty()) {
            return false;
        }

        std::vector<std::uint8_t> data;
        try {
            data = p2p::hex_decode(hex);
        } catch (...) {
            return false;
        }
        limiter_.acquire(data.size());

        if (cfg_.runtime->meta().chunk_hashes[static_cast<std::size_t>(idx)] != hash) {
            return false;
        }
        if (!cfg_.runtime->meta().verify_chunk(static_cast<std::size_t>(idx), data)) {
            return false;
        }
        if (!cfg_.store->write_chunk(idx, data)) {
            return false;
        }

        cfg_.runtime->mark_done(idx);
        cfg_.runtime->stats().bytes_received.fetch_add(data.size(), std::memory_order_relaxed);
        return true;
    }

    std::string stalled_reason() {
        const int total = static_cast<int>(cfg_.runtime->meta().chunk_count());
        std::lock_guard<std::mutex> lk(mu_);
        int missing = 0;
        for (int idx = 0; idx < total; ++idx) {
            if (!cfg_.runtime->has_done(idx)) {
                ++missing;
            }
        }
        if (peer_addr_.empty()) {
            return "no available peers";
        }
        int providers = 0;
        for (const auto &[pid, bits] : peer_bits_) {
            if (blacklist_.find(pid) != blacklist_.end()) {
                continue;
            }
            for (int idx = 0; idx < total; ++idx) {
                if (cfg_.runtime->has_done(idx)) {
                    continue;
                }
                if (bits.find(idx) != bits.end()) {
                    ++providers;
                    break;
                }
            }
        }
        if (providers == 0) {
            return "connected peers do not have missing chunks";
        }
        return "all candidate peers repeatedly failed";
    }

    void save_state() {
        StoreState s;
        s.completed = cfg_.runtime->completed_copy();
        s.peer_failures = peer_failures_copy();
        cfg_.store->save_state(s);
    }

    void worker_loop() {
        while (!stop_.load()) {
            if (cfg_.runtime->completed_count() >= static_cast<int>(cfg_.runtime->meta().chunk_count())) {
                return;
            }
            auto task = select_task();
            if (!task.has_value()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                refresh_peers();
                continue;
            }

            bool ok = request_chunk(*task);
            {
                std::lock_guard<std::mutex> lk(mu_);
                in_progress_.erase(task->chunk_idx);
                if (!ok) {
                    int &cnt = peer_failures_[task->peer.id];
                    cnt += 1;
                    if (cnt >= 5) {
                        blacklist_.insert(task->peer.id);
                    }
                } else {
                    int &cnt = peer_failures_[task->peer.id];
                    cnt = std::max(0, cnt - 1);
                }
            }
            save_state();
        }
    }

    DownloadConfig cfg_;
    p2p::TokenBucket limiter_;
    std::mutex mu_;
    std::unordered_map<std::string, std::unordered_set<int>> peer_bits_;
    std::unordered_map<std::string, PeerEndpoint> peer_addr_;
    std::unordered_map<std::string, int> peer_failures_;
    std::unordered_set<std::string> blacklist_;
    std::set<int> in_progress_;
    std::atomic<bool> stop_{false};
};

struct ParsedArgs {
    std::string subcmd;
    std::unordered_map<std::string, std::string> opts;
    std::unordered_set<std::string> flags;
};

ParsedArgs parse_args(int argc, char **argv) {
    if (argc < 2) {
        throw std::runtime_error("missing subcommand");
    }
    ParsedArgs out;
    out.subcmd = argv[1];
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind("--", 0) != 0) {
            throw std::runtime_error("invalid argument: " + a);
        }
        if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) {
            out.opts[a] = argv[++i];
        } else {
            out.flags.insert(a);
        }
    }
    return out;
}

std::string get_opt(const ParsedArgs &args, const std::string &key, const std::string &fallback = "") {
    auto it = args.opts.find(key);
    if (it == args.opts.end()) {
        return fallback;
    }
    return it->second;
}

int get_opt_int(const ParsedArgs &args, const std::string &key, int fallback) {
    auto it = args.opts.find(key);
    if (it == args.opts.end()) {
        return fallback;
    }
    return std::stoi(it->second);
}

bool has_flag(const ParsedArgs &args, const std::string &key) {
    return args.flags.find(key) != args.flags.end();
}

std::pair<std::string, int> require_tracker(const ParsedArgs &args) {
    auto endpoint = p2p::parse_endpoint(get_opt(args, "--tracker", "127.0.0.1:6881"));
    if (!endpoint.has_value()) {
        throw std::runtime_error("invalid --tracker, expected host:port");
    }
    return *endpoint;
}

void register_tracker_with_retry(
    TrackerClient &tracker,
    const std::string &node_id,
    const std::string &advertise_ip,
    int port,
    int udp_port,
    const std::string &meta_id) {
    for (int i = 0; i < 25; ++i) {
        try {
            if (tracker.register_peer(node_id, advertise_ip, port, udp_port, {meta_id})) {
                return;
            }
        } catch (...) {
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    throw std::runtime_error("failed to register to tracker");
}

TlsOptions parse_tls_options(const ParsedArgs &args) {
    TlsOptions tls;
    tls.enabled = parse_bool_str(get_opt(args, "--tls", "false"));
    tls.verify_peer = parse_bool_str(get_opt(args, "--tls-verify-peer", "true"));
    tls.cert_file = get_opt(args, "--cert-file", "");
    tls.key_file = get_opt(args, "--key-file", "");
    tls.ca_file = get_opt(args, "--ca-file", "");
    return tls;
}

std::string now_node_id(const std::string &prefix, int port) {
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
                   .count();
    return prefix + "-" + std::to_string(port) + "-" + std::to_string(now);
}

void run_create_meta(const ParsedArgs &args) {
    fs::path file = get_opt(args, "--file");
    if (file.empty()) {
        throw std::runtime_error("create-meta requires --file");
    }
    int chunk_size = get_opt_int(args, "--chunk-size", 256 * 1024);
    if (chunk_size <= 0) {
        throw std::runtime_error("invalid --chunk-size");
    }
    std::string meta_secret = get_opt(args, "--meta-secret", "");

    auto meta = create_metadata(file, static_cast<std::uint32_t>(chunk_size));
    sign_metadata(meta, meta_secret);
    fs::path out = get_opt(args, "--out");
    if (out.empty()) {
        out = file;
        out += ".p2pmeta";
    }
    save_metadata(meta, out);
    std::cout << "[meta] created: " << out << '\n';
    std::cout << "[meta] chunks=" << meta.chunk_count() << " meta_id=" << meta.meta_id << '\n';
}

void run_seed(const ParsedArgs &args) {
    fs::path file = get_opt(args, "--file");
    if (file.empty()) {
        throw std::runtime_error("seed requires --file");
    }
    file = fs::absolute(file);
    auto meta_path_opt = get_opt(args, "--meta", "");

    Metadata meta;
    if (!meta_path_opt.empty()) {
        meta = load_metadata(meta_path_opt);
    } else {
        int chunk_size = get_opt_int(args, "--chunk-size", 256 * 1024);
        std::string meta_secret = get_opt(args, "--meta-secret", "");
        meta = create_metadata(file, static_cast<std::uint32_t>(chunk_size));
        sign_metadata(meta, meta_secret);
        fs::path auto_meta = file;
        auto_meta += ".p2pmeta";
        save_metadata(meta, auto_meta);
        std::cout << "[seed] metadata generated at " << auto_meta << '\n';
    }

    std::string host = get_opt(args, "--host", "0.0.0.0");
    std::string advertise_ip = get_opt(args, "--advertise-ip", "127.0.0.1");
    int port = get_opt_int(args, "--port", 6882);
    int udp_port = get_opt_int(args, "--udp-port", port);
    int stats_port = get_opt_int(args, "--stats-port", 0);
    int max_connections = get_opt_int(args, "--max-connections", 256);
    double corrupt_rate = std::stod(get_opt(args, "--corrupt-rate", "0"));
    auto [tracker_ip, tracker_port] = require_tracker(args);
    int tracker_udp_port = get_opt_int(args, "--tracker-udp-port", tracker_port);
    auto tls_options = parse_tls_options(args);
    std::size_t upload_rate = static_cast<std::size_t>(get_opt_int(args, "--upload-rate", 5 * 1024 * 1024));
    std::string auth_key = get_opt(args, "--auth-key", "");
    std::string meta_secret = get_opt(args, "--meta-secret", "");
    if (auth_key.empty()) {
        throw std::runtime_error("seed requires non-empty --auth-key");
    }

    if (!verify_metadata_signature(meta, meta_secret)) {
        throw std::runtime_error("metadata signature verify failed");
    }

    std::string node_id = now_node_id("seed", port);
    fs::path base = fs::path(".p2p") / meta.meta_id;
    ChunkStore store(meta, base, file);
    std::set<int> completed;
    for (std::size_t i = 0; i < meta.chunk_count(); ++i) {
        completed.insert(static_cast<int>(i));
    }

    std::unique_ptr<SSL_CTX, void (*)(SSL_CTX *)> tls_client_ctx(nullptr, p2p::free_ssl_ctx);
    if (tls_options.enabled) {
        tls_client_ctx.reset(p2p::create_client_ssl_ctx(
            tls_options.ca_file,
            tls_options.verify_peer,
            tls_options.cert_file,
            tls_options.key_file));
        if (!tls_client_ctx) {
            throw std::runtime_error("failed to create node TLS client context");
        }
    }

    Runtime runtime(node_id, &store, completed, upload_rate, auth_key, corrupt_rate);
    PeerServer server(&runtime, host, port, max_connections, tls_options);
    server.start();
    UdpNatService nat_service(node_id, host, udp_port, tracker_ip, tracker_udp_port);
    if (udp_port > 0 && !nat_service.start()) {
        throw std::runtime_error("failed to start UDP NAT service");
    }
    StatsHttpServer stats_server(&runtime, host, stats_port);
    stats_server.start_if_enabled();

    TrackerClient tracker(tracker_ip, tracker_port, tls_options.enabled, tls_client_ctx.get(), auth_key);
    register_tracker_with_retry(tracker, node_id, advertise_ip, port, udp_port, meta.meta_id);
    nat_service.set_stun_token(tracker.stun_token_copy());

    std::atomic<bool> stop{false};
    std::thread hb([&]() {
        std::string last_public_udp;
        while (!stop.load()) {
            try {
                tracker.register_peer(node_id, advertise_ip, port, udp_port, {meta.meta_id});
                tracker.ping(node_id);
                nat_service.set_stun_token(tracker.stun_token_copy());
            } catch (...) {
            }
            if (auto ep = nat_service.public_endpoint(); ep.has_value()) {
                const std::string cur = ep->first + ":" + std::to_string(ep->second);
                if (cur != last_public_udp) {
                    std::cout << "[seed] nat_public_udp=" << cur << '\n';
                    last_public_udp = cur;
                }
            }
            std::this_thread::sleep_for(std::chrono::seconds(5));
        }
    });

    std::cout << "[seed] node_id=" << node_id << " sharing " << file.filename().string() << " on " << host << ':' << port
              << " udp=" << udp_port << " tracker_udp=" << tracker_ip << ':' << tracker_udp_port << '\n';
    std::cout << "[seed] Ctrl+C stop\n";

    static std::atomic<bool> interrupted{false};
    std::signal(SIGINT, [](int) { interrupted = true; });
    auto shutdown = [&]() {
        stop = true;
        if (hb.joinable()) {
            hb.join();
        }
        nat_service.stop();
        stats_server.stop();
        server.stop();
    };

    try {
        while (!interrupted.load()) {
            auto &s = runtime.stats();
            std::cout << "[seed] sent=" << s.bytes_sent.load() << "B recv=" << s.bytes_received.load() << "B err=" << s.errors.load() << '\n';
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        shutdown();
    } catch (...) {
        shutdown();
        throw;
    }
}

void run_download(const ParsedArgs &args) {
    fs::path meta_path = get_opt(args, "--meta");
    if (meta_path.empty()) {
        throw std::runtime_error("download requires --meta");
    }
    auto meta = load_metadata(meta_path);

    std::string host = get_opt(args, "--host", "0.0.0.0");
    std::string advertise_ip = get_opt(args, "--advertise-ip", "127.0.0.1");
    int port = get_opt_int(args, "--port", 6883);
    int udp_port = get_opt_int(args, "--udp-port", port);
    int stats_port = get_opt_int(args, "--stats-port", 0);
    int max_connections = get_opt_int(args, "--max-connections", 256);
    int workers = get_opt_int(args, "--workers", 4);
    int idle_timeout = get_opt_int(args, "--idle-timeout", 45);
    std::size_t download_rate = static_cast<std::size_t>(get_opt_int(args, "--download-rate", 10 * 1024 * 1024));
    std::size_t upload_rate = static_cast<std::size_t>(get_opt_int(args, "--upload-rate", 3 * 1024 * 1024));
    fs::path data_dir = fs::absolute(get_opt(args, "--data-dir", ".p2p"));
    fs::path output_dir = fs::absolute(get_opt(args, "--output-dir", "downloads"));
    bool stay = has_flag(args, "--stay");
    std::string auth_key = get_opt(args, "--auth-key", "");
    std::string meta_secret = get_opt(args, "--meta-secret", "");
    auto tls_options = parse_tls_options(args);
    if (auth_key.empty()) {
        throw std::runtime_error("download requires non-empty --auth-key");
    }

    auto [tracker_ip, tracker_port] = require_tracker(args);
    int tracker_udp_port = get_opt_int(args, "--tracker-udp-port", tracker_port);

    if (!verify_metadata_signature(meta, meta_secret)) {
        throw std::runtime_error("metadata signature verify failed");
    }

    std::string node_id = now_node_id("dl", port);
    fs::path base = data_dir / meta.meta_id;
    ChunkStore store(meta, base, std::nullopt);
    auto state = store.load_state();

    std::unique_ptr<SSL_CTX, void (*)(SSL_CTX *)> tls_client_ctx(nullptr, p2p::free_ssl_ctx);
    if (tls_options.enabled) {
        tls_client_ctx.reset(p2p::create_client_ssl_ctx(
            tls_options.ca_file,
            tls_options.verify_peer,
            tls_options.cert_file,
            tls_options.key_file));
        if (!tls_client_ctx) {
            throw std::runtime_error("failed to create node TLS client context");
        }
    }

    Runtime runtime(node_id, &store, state.completed, upload_rate, auth_key, 0.0);
    PeerServer server(&runtime, host, port, max_connections, tls_options);
    server.start();
    UdpNatService nat_service(node_id, host, udp_port, tracker_ip, tracker_udp_port);
    if (udp_port > 0 && !nat_service.start()) {
        throw std::runtime_error("failed to start UDP NAT service");
    }
    StatsHttpServer stats_server(&runtime, host, stats_port);
    stats_server.start_if_enabled();

    TrackerClient tracker(tracker_ip, tracker_port, tls_options.enabled, tls_client_ctx.get(), auth_key);
    register_tracker_with_retry(tracker, node_id, advertise_ip, port, udp_port, meta.meta_id);
    nat_service.set_stun_token(tracker.stun_token_copy());

    std::atomic<bool> hb_stop{false};
    std::thread hb([&]() {
        std::string last_public_udp;
        while (!hb_stop.load()) {
            try {
                tracker.register_peer(node_id, advertise_ip, port, udp_port, {meta.meta_id});
                tracker.ping(node_id);
                nat_service.set_stun_token(tracker.stun_token_copy());
            } catch (...) {
            }
            if (auto ep = nat_service.public_endpoint(); ep.has_value()) {
                const std::string cur = ep->first + ":" + std::to_string(ep->second);
                if (cur != last_public_udp) {
                    std::cout << "[download] nat_public_udp=" << cur << '\n';
                    last_public_udp = cur;
                }
            }
            std::this_thread::sleep_for(std::chrono::seconds(5));
        }
    });

    std::cout << "[download] node_id=" << node_id << " listen=" << host << ':' << port << " udp=" << udp_port
              << " tracker_udp=" << tracker_ip << ':' << tracker_udp_port << '\n';
    std::cout << "[download] resume " << runtime.completed_count() << '/' << meta.chunk_count() << " chunks\n";

    DownloadConfig cfg;
    cfg.node_id = node_id;
    cfg.runtime = &runtime;
    cfg.store = &store;
    cfg.tracker = &tracker;
    cfg.workers = workers;
    cfg.download_rate = download_rate;
    cfg.auth_key = auth_key;
    cfg.tls_enabled = tls_options.enabled;
    cfg.tls_client_ctx = tls_client_ctx.get();
    cfg.udp_nat = &nat_service;
    cfg.idle_timeout_sec = idle_timeout;

    Downloader downloader(cfg);
    downloader.set_peer_failures(state.peer_failures);
    auto shutdown = [&]() {
        hb_stop = true;
        if (hb.joinable()) {
            hb.join();
        }
        nat_service.stop();
        stats_server.stop();
        server.stop();
    };

    try {
        downloader.run();

        fs::create_directories(output_dir);
        fs::path output = output_dir / p2p::safe_filename(meta.filename);
        store.merge_to(output);

        StoreState save;
        save.completed = runtime.completed_copy();
        save.peer_failures = downloader.peer_failures_copy();
        store.save_state(save);

        std::cout << "[download] verified and saved: " << output << '\n';

        if (stay) {
            std::cout << "[download] staying online as seeder, Ctrl+C stop\n";
            static std::atomic<bool> interrupted{false};
            std::signal(SIGINT, [](int) { interrupted = true; });
            while (!interrupted.load()) {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }
        shutdown();
    } catch (...) {
        shutdown();
        throw;
    }
}

void run_status(const ParsedArgs &args) {
    fs::path meta_path = get_opt(args, "--meta");
    if (meta_path.empty()) {
        throw std::runtime_error("status requires --meta");
    }
    auto meta = load_metadata(meta_path);
    fs::path data_dir = fs::absolute(get_opt(args, "--data-dir", ".p2p"));
    fs::path base = data_dir / meta.meta_id;
    ChunkStore store(meta, base, std::nullopt);
    auto state = store.load_state();

    double pct = meta.chunk_count() > 0 ? (100.0 * static_cast<double>(state.completed.size()) / static_cast<double>(meta.chunk_count())) : 100.0;
    std::cout << "[status] file=" << meta.filename << '\n';
    std::cout << "[status] completed=" << state.completed.size() << '/' << meta.chunk_count() << " (" << std::fixed
              << std::setprecision(1) << pct << "%)\n";
    std::cout << "[status] peer_failures=";
    bool first = true;
    for (const auto &[id, cnt] : state.peer_failures) {
        if (!first) {
            std::cout << ';';
        }
        std::cout << id << ':' << cnt;
        first = false;
    }
    std::cout << '\n';
}

void print_usage() {
    std::cout << "Usage:\n";
    std::cout << "  p2p_node create-meta --file <path> [--chunk-size 262144] [--out <meta>] [--meta-secret <secret>]\n";
    std::cout << "  p2p_node seed --file <path> [--meta <meta>] [--tracker 127.0.0.1:6881] [--tracker-udp-port 6881] [--host 0.0.0.0] [--advertise-ip 127.0.0.1] [--port 6882] [--udp-port 6882] [--stats-port 8080] [--max-connections 256] --auth-key <key> [--meta-secret <secret>] [--corrupt-rate 0.0] [--tls true] [--tls-verify-peer true] [--cert-file cert.pem] [--key-file key.pem] [--ca-file ca.pem]\n";
    std::cout << "  p2p_node download --meta <meta> [--tracker 127.0.0.1:6881] [--tracker-udp-port 6881] [--workers 4] [--idle-timeout 45] [--port 6883] [--udp-port 6883] [--stay] [--stats-port 8081] [--max-connections 256] --auth-key <key> [--meta-secret <secret>] [--tls true] [--tls-verify-peer true] [--cert-file cert.pem] [--key-file key.pem] [--ca-file ca.pem]\n";
    std::cout << "  p2p_node status --meta <meta> [--data-dir .p2p]\n";
}

} // namespace

int main(int argc, char **argv) {
    try {
        auto args = parse_args(argc, argv);
        if (args.subcmd == "create-meta") {
            run_create_meta(args);
        } else if (args.subcmd == "seed") {
            run_seed(args);
        } else if (args.subcmd == "download") {
            run_download(args);
        } else if (args.subcmd == "status") {
            run_status(args);
        } else {
            print_usage();
            return 1;
        }
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "[p2p_node] error: " << ex.what() << '\n';
        print_usage();
        return 1;
    }
}
