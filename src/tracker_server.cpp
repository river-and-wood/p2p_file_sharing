#include "common.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <ctime>
#include <deque>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

struct PeerRecord {
    std::string id;
    std::string ip;
    int port{0};
    int udp_port{0};
    std::string observed_tcp_ip;
    std::string observed_udp_ip;
    int observed_udp_port{0};
    std::string stun_token;
    std::unordered_set<std::string> files;
    std::time_t last_seen{0};
};

bool parse_bool_str(const std::string &v) {
    return v == "1" || v == "true" || v == "TRUE" || v == "yes" || v == "on";
}

class TrackerState {
public:
    explicit TrackerState(int ttl_seconds) : ttl_seconds_(ttl_seconds) {}

    void register_peer(
        const std::string &id,
        const std::string &ip,
        int port,
        int udp_port,
        const std::string &observed_tcp_ip,
        const std::vector<std::string> &files) {
        std::lock_guard<std::mutex> lk(mu_);
        auto &ref = peers_[id];
        ref.id = id;
        ref.ip = ip;
        ref.port = port;
        ref.udp_port = udp_port > 0 ? udp_port : port;
        if (!observed_tcp_ip.empty()) {
            ref.observed_tcp_ip = observed_tcp_ip;
        }
        if (ref.observed_udp_ip.empty()) {
            ref.observed_udp_ip = ref.ip;
        }
        if (ref.observed_udp_port <= 0) {
            ref.observed_udp_port = ref.udp_port;
        }
        if (ref.stun_token.empty()) {
            ref.stun_token = p2p::random_hex(16);
        }
        ref.files.clear();
        for (const auto &f : files) {
            if (!f.empty()) {
                ref.files.insert(f);
            }
        }
        ref.last_seen = std::time(nullptr);
    }

    bool observe_udp(const std::string &id, const std::string &stun_token, const std::string &udp_ip, int udp_port) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(id);
        if (it == peers_.end()) {
            return false;
        }
        if (stun_token.empty() || it->second.stun_token != stun_token) {
            return false;
        }
        it->second.observed_udp_ip = udp_ip;
        it->second.observed_udp_port = udp_port;
        it->second.last_seen = std::time(nullptr);
        return true;
    }

    std::string stun_token_of(const std::string &id) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(id);
        if (it == peers_.end()) {
            return {};
        }
        return it->second.stun_token;
    }

    bool ping(const std::string &id, const std::string &observed_tcp_ip) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = peers_.find(id);
        if (it == peers_.end()) {
            return false;
        }
        if (!observed_tcp_ip.empty()) {
            it->second.observed_tcp_ip = observed_tcp_ip;
        }
        it->second.last_seen = std::time(nullptr);
        return true;
    }

    std::vector<PeerRecord> get_peers(const std::string &exclude_id, const std::string &meta_id, int limit) {
        std::lock_guard<std::mutex> lk(mu_);
        cleanup_locked();
        std::vector<PeerRecord> out;
        out.reserve(static_cast<std::size_t>(limit));
        for (const auto &[id, peer] : peers_) {
            if (id == exclude_id) {
                continue;
            }
            if (!meta_id.empty() && peer.files.find(meta_id) == peer.files.end()) {
                continue;
            }
            out.push_back(peer);
            if (static_cast<int>(out.size()) >= limit) {
                break;
            }
        }
        return out;
    }

    void cleanup() {
        std::lock_guard<std::mutex> lk(mu_);
        cleanup_locked();
    }

private:
    void cleanup_locked() {
        std::time_t now = std::time(nullptr);
        std::vector<std::string> stale;
        for (const auto &[id, peer] : peers_) {
            if (now - peer.last_seen > ttl_seconds_) {
                stale.push_back(id);
            }
        }
        for (const auto &id : stale) {
            peers_.erase(id);
        }
    }

    int ttl_seconds_;
    std::mutex mu_;
    std::unordered_map<std::string, PeerRecord> peers_;
};

std::atomic<bool> g_stop{false};

void signal_handler(int) {
    g_stop = true;
}

void handle_client(
    int cfd,
    TrackerState &state,
    std::atomic<int> &active_connections,
    bool tls_enabled,
    SSL_CTX *ssl_ctx) {
    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    std::string remote_ip;
    sockaddr_in peer_addr{};
    socklen_t peer_len = sizeof(peer_addr);
    if (getpeername(cfd, reinterpret_cast<sockaddr *>(&peer_addr), &peer_len) == 0) {
        char peer_ip_buf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &peer_addr.sin_addr, peer_ip_buf, sizeof(peer_ip_buf)) != nullptr) {
            remote_ip = peer_ip_buf;
        }
    }

    SSL *ssl = nullptr;
    if (tls_enabled) {
        ssl = p2p::tls_accept(cfd, ssl_ctx);
        if (ssl == nullptr) {
            p2p::close_fd(cfd);
            active_connections.fetch_sub(1, std::memory_order_relaxed);
            return;
        }
    }

    auto recv_line_any = [&](std::string &line, std::size_t max_len) -> bool {
        if (tls_enabled) {
            return p2p::recv_line_ssl(ssl, line, max_len);
        }
        return p2p::recv_line(cfd, line, max_len);
    };
    auto send_line_any = [&](const std::string &line) -> bool {
        if (tls_enabled) {
            return p2p::send_line_ssl(ssl, line);
        }
        return p2p::send_line(cfd, line);
    };

    std::string line;
    while (recv_line_any(line, 1024 * 1024)) {
        std::istringstream iss(line);
        std::string cmd;
        iss >> cmd;
        if (cmd.empty()) {
            send_line_any("ERR empty command");
            continue;
        }

        if (cmd == "REGISTER") {
            std::string id;
            std::string ip;
            int port = 0;
            std::string files_csv;
            int udp_port = 0;
            iss >> id >> ip >> port >> files_csv;
            if (id.empty() || ip.empty() || port <= 0 || files_csv.empty()) {
                send_line_any("ERR invalid REGISTER usage");
                continue;
            }
            if (!(iss >> udp_port)) {
                udp_port = port;
            }
            auto files = p2p::split(files_csv, ',');
            state.register_peer(id, ip, port, udp_port, remote_ip, files);
            const auto token = state.stun_token_of(id);
            send_line_any("OK " + token);
            continue;
        }

        if (cmd == "PING") {
            std::string id;
            iss >> id;
            bool ok = state.ping(id, remote_ip);
            send_line_any(ok ? "OK" : "ERR unknown peer");
            continue;
        }

        if (cmd == "GET_PEERS") {
            std::string exclude_id;
            std::string meta_id;
            int limit = 20;
            iss >> exclude_id >> meta_id >> limit;
            if (exclude_id.empty() || meta_id.empty() || limit <= 0) {
                send_line_any("ERR invalid GET_PEERS usage");
                continue;
            }
            limit = std::min(limit, 200);
            auto peers = state.get_peers(exclude_id, meta_id, limit);
            std::vector<std::string> encoded;
            encoded.reserve(peers.size());
            for (const auto &p : peers) {
                const std::string udp_ip = p.observed_udp_ip.empty() ? p.ip : p.observed_udp_ip;
                const int udp_port = p.observed_udp_port > 0 ? p.observed_udp_port : p.udp_port;
                encoded.push_back(
                    p.id + "," + p.ip + "," + std::to_string(p.port) + "," + udp_ip + "," + std::to_string(udp_port));
            }
            send_line_any("PEERS " + std::to_string(encoded.size()) + " " + p2p::join(encoded, ';'));
            continue;
        }

        send_line_any("ERR unknown command");
    }
    p2p::close_ssl(ssl);
    p2p::close_fd(cfd);
    active_connections.fetch_sub(1, std::memory_order_relaxed);
}

struct Options {
    std::string host{"0.0.0.0"};
    int port{6881};
    int udp_port{6881};
    int ttl{60};
    int max_connections{512};
    bool tls{false};
    bool tls_verify_peer{false};
    std::string cert_file{};
    std::string key_file{};
    std::string ca_file{};
};

Options parse_args(int argc, char **argv) {
    Options opt;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) {
                throw std::runtime_error("missing value for " + a);
            }
            return argv[++i];
        };
        if (a == "--host") {
            opt.host = next();
        } else if (a == "--port") {
            opt.port = std::stoi(next());
        } else if (a == "--udp-port") {
            opt.udp_port = std::stoi(next());
        } else if (a == "--ttl") {
            opt.ttl = std::stoi(next());
        } else if (a == "--max-connections") {
            opt.max_connections = std::stoi(next());
        } else if (a == "--tls") {
            opt.tls = parse_bool_str(next());
        } else if (a == "--tls-verify-peer") {
            opt.tls_verify_peer = parse_bool_str(next());
        } else if (a == "--cert-file") {
            opt.cert_file = next();
        } else if (a == "--key-file") {
            opt.key_file = next();
        } else if (a == "--ca-file") {
            opt.ca_file = next();
        } else {
            throw std::runtime_error("unknown arg: " + a);
        }
    }
    return opt;
}

int start_udp_listener(const std::string &host, int port) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    timeval tv{};
    tv.tv_sec = 0;
    tv.tv_usec = 200 * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        p2p::close_fd(fd);
        return -1;
    }

    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        p2p::close_fd(fd);
        return -1;
    }
    return fd;
}

void handle_udp(int ufd, TrackerState &state) {
    std::array<char, 1024> buf{};
    while (!g_stop.load()) {
        sockaddr_in src{};
        socklen_t slen = sizeof(src);
        int n = recvfrom(ufd, buf.data(), static_cast<int>(buf.size() - 1), 0, reinterpret_cast<sockaddr *>(&src), &slen);
        if (n <= 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (g_stop.load()) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            continue;
        }
        std::string msg(buf.data(), static_cast<std::size_t>(n));
        std::istringstream iss(msg);
        std::string cmd;
        iss >> cmd;
        if (cmd != "STUN_REQUEST") {
            continue;
        }

        std::string id;
        std::string token;
        iss >> id >> token;

        char src_ip_buf[INET_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET, &src.sin_addr, src_ip_buf, sizeof(src_ip_buf)) == nullptr) {
            continue;
        }
        const std::string src_ip(src_ip_buf);
        const int src_port = static_cast<int>(ntohs(src.sin_port));
        if (!id.empty()) {
            if (!state.observe_udp(id, token, src_ip, src_port)) {
                continue;
            }
        }

        const std::string resp = "STUN_RESPONSE " + src_ip + " " + std::to_string(src_port);
        sendto(ufd, resp.data(), resp.size(), 0, reinterpret_cast<sockaddr *>(&src), slen);
    }
}

} // namespace

int main(int argc, char **argv) {
    try {
        auto opt = parse_args(argc, argv);
        if (opt.udp_port <= 0) {
            opt.udp_port = opt.port;
        }

        TrackerState state(opt.ttl);

        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);

        SSL_CTX *ssl_ctx = nullptr;
        if (opt.tls) {
            if (opt.cert_file.empty() || opt.key_file.empty()) {
                throw std::runtime_error("TLS enabled but --cert-file/--key-file missing");
            }
            ssl_ctx = p2p::create_server_ssl_ctx(opt.cert_file, opt.key_file, opt.ca_file, opt.tls_verify_peer);
            if (ssl_ctx == nullptr) {
                throw std::runtime_error("failed to create tracker TLS context");
            }
        }

        int lfd = p2p::listen_tcp(opt.host, opt.port, 128);
        if (lfd < 0) {
            p2p::free_ssl_ctx(ssl_ctx);
            std::cerr << "[tracker] failed to listen on " << opt.host << ':' << opt.port << '\n';
            return 1;
        }
        int ufd = start_udp_listener(opt.host, opt.udp_port);
        if (ufd < 0) {
            p2p::close_fd(lfd);
            p2p::free_ssl_ctx(ssl_ctx);
            std::cerr << "[tracker] failed to listen UDP on " << opt.host << ':' << opt.udp_port << '\n';
            return 1;
        }

        std::thread cleaner([&]() {
            while (!g_stop.load()) {
                std::this_thread::sleep_for(std::chrono::seconds(5));
                state.cleanup();
            }
        });
        std::thread udp_worker(handle_udp, ufd, std::ref(state));

        std::cout << "[tracker] Listening TCP " << opt.host << ':' << opt.port << " / UDP " << opt.host << ':' << opt.udp_port;
        if (opt.tls) {
            std::cout << " [TLS]";
        }
        std::cout << '\n';
        std::atomic<int> active_connections{0};
        const int max_connections = std::max(1, opt.max_connections);
        struct WorkerRec {
            std::thread th;
            std::shared_ptr<std::atomic<bool>> done;
        };
        std::mutex workers_mu;
        std::deque<WorkerRec> workers;
        auto reap_finished_workers = [&]() {
            std::lock_guard<std::mutex> lk(workers_mu);
            for (auto it = workers.begin(); it != workers.end();) {
                if (!it->done->load(std::memory_order_acquire)) {
                    ++it;
                    continue;
                }
                if (it->th.joinable()) {
                    it->th.join();
                }
                it = workers.erase(it);
            }
        };
        auto join_all_workers = [&]() {
            std::deque<WorkerRec> local;
            {
                std::lock_guard<std::mutex> lk(workers_mu);
                local.swap(workers);
            }
            for (auto &w : local) {
                if (w.th.joinable()) {
                    w.th.join();
                }
            }
        };

        while (!g_stop.load()) {
            reap_finished_workers();
            sockaddr_in caddr{};
            socklen_t clen = sizeof(caddr);
            int cfd = accept(lfd, reinterpret_cast<sockaddr *>(&caddr), &clen);
            if (cfd < 0) {
                if (errno == EINTR) {
                    continue;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            if (active_connections.load(std::memory_order_relaxed) >= max_connections) {
                p2p::close_fd(cfd);
                continue;
            }
            active_connections.fetch_add(1, std::memory_order_relaxed);
            auto done = std::make_shared<std::atomic<bool>>(false);
            WorkerRec rec;
            rec.done = done;
            rec.th = std::thread([&, cfd, done]() {
                handle_client(cfd, state, active_connections, opt.tls, ssl_ctx);
                done->store(true, std::memory_order_release);
            });
            std::lock_guard<std::mutex> lk(workers_mu);
            workers.push_back(std::move(rec));
        }

        p2p::close_fd(lfd);
        p2p::close_fd(ufd);
        cleaner.join();
        udp_worker.join();
        join_all_workers();
        p2p::free_ssl_ctx(ssl_ctx);
        std::cout << "[tracker] stopped\n";
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "[tracker] fatal: " << ex.what() << '\n';
        return 1;
    }
}
