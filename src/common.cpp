#include "common.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <mutex>

namespace p2p {

std::string trim(const std::string &s) {
    std::size_t l = 0;
    std::size_t r = s.size();
    while (l < r && std::isspace(static_cast<unsigned char>(s[l])) != 0) {
        ++l;
    }
    while (r > l && std::isspace(static_cast<unsigned char>(s[r - 1])) != 0) {
        --r;
    }
    return s.substr(l, r - l);
}

std::vector<std::string> split(const std::string &s, char delim) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == delim) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

std::string join(const std::vector<std::string> &items, char delim) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            oss << delim;
        }
        oss << items[i];
    }
    return oss.str();
}

std::string hex_encode(const std::vector<std::uint8_t> &data) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (auto b : data) {
        oss << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

std::vector<std::uint8_t> hex_decode(const std::string &hex) {
    if ((hex.size() % 2) != 0) {
        throw std::runtime_error("hex length must be even");
    }
    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        std::string byte_str = hex.substr(i, 2);
        unsigned int v = 0;
        std::istringstream iss(byte_str);
        iss >> std::hex >> v;
        if (iss.fail()) {
            throw std::runtime_error("invalid hex input");
        }
        out.push_back(static_cast<std::uint8_t>(v));
    }
    return out;
}

static std::string sha256_raw(const std::uint8_t *data, std::size_t len) {
    std::uint8_t out[SHA256_DIGEST_LENGTH];
    SHA256(data, len, out);
    std::vector<std::uint8_t> v(out, out + SHA256_DIGEST_LENGTH);
    return hex_encode(v);
}

std::string sha256_bytes(const std::vector<std::uint8_t> &data) {
    return sha256_raw(data.data(), data.size());
}

std::string sha256_string(const std::string &data) {
    return sha256_raw(reinterpret_cast<const std::uint8_t *>(data.data()), data.size());
}

std::string sha256_file(const std::filesystem::path &path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("failed to open file for hash: " + path.string());
    }
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    std::vector<char> buf(1024 * 1024);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = in.gcount();
        if (got > 0) {
            SHA256_Update(&ctx, buf.data(), static_cast<std::size_t>(got));
        }
    }
    std::uint8_t digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &ctx);
    std::vector<std::uint8_t> out(digest, digest + SHA256_DIGEST_LENGTH);
    return hex_encode(out);
}

std::string hmac_sha256_hex(const std::string &key, const std::string &data) {
    unsigned int out_len = EVP_MAX_MD_SIZE;
    unsigned char out[EVP_MAX_MD_SIZE];
    auto *ret = HMAC(
        EVP_sha256(),
        reinterpret_cast<const unsigned char *>(key.data()),
        static_cast<int>(key.size()),
        reinterpret_cast<const unsigned char *>(data.data()),
        data.size(),
        out,
        &out_len);
    if (ret == nullptr) {
        throw std::runtime_error("hmac computation failed");
    }
    std::vector<std::uint8_t> v(out, out + out_len);
    return hex_encode(v);
}

std::string random_hex(std::size_t bytes_len) {
    std::vector<std::uint8_t> data(bytes_len);
    if (!data.empty()) {
        if (RAND_bytes(data.data(), static_cast<int>(data.size())) != 1) {
            std::random_device rd;
            for (auto &b : data) {
                b = static_cast<std::uint8_t>(rd());
            }
        }
    }
    return hex_encode(data);
}

std::int64_t unix_timestamp_sec() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

std::string safe_filename(const std::string &name) {
    std::string out;
    out.reserve(name.size());
    for (char c : name) {
        if (c == '/' || c == '\\') {
            continue;
        }
        out.push_back(c);
    }
    while (out.find("..") != std::string::npos) {
        out.replace(out.find(".."), 2, "");
    }
    if (out.empty()) {
        return "downloaded_file";
    }
    return out;
}

bool atomic_write_file(const std::filesystem::path &path, const std::vector<std::uint8_t> &data) {
    try {
        std::filesystem::create_directories(path.parent_path());
        std::filesystem::path tmp = path;
        tmp += ".tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) {
                return false;
            }
            out.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
            out.flush();
            if (!out) {
                return false;
            }
        }
        std::filesystem::rename(tmp, path);
        return true;
    } catch (...) {
        return false;
    }
}

int connect_tcp(const std::string &ip, int port, int timeout_ms) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        ::close(fd);
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        ::close(fd);
        return -1;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return -1;
    }

    int rc = ::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    rc = select(fd + 1, nullptr, &wfds, nullptr, &tv);
    if (rc <= 0) {
        ::close(fd);
        return -1;
    }

    int err = 0;
    socklen_t len = sizeof(err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
        ::close(fd);
        return -1;
    }

    if (fcntl(fd, F_SETFL, flags) < 0) {
        ::close(fd);
        return -1;
    }

    timeval rcv{};
    rcv.tv_sec = timeout_ms / 1000;
    rcv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &rcv, sizeof(rcv));

    return fd;
}

int listen_tcp(const std::string &host, int port, int backlog) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            ::close(fd);
            return -1;
        }
    }

    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    if (listen(fd, backlog) < 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool send_line(int fd, const std::string &line) {
    std::string payload = line + "\n";
    const char *ptr = payload.data();
    std::size_t left = payload.size();
    while (left > 0) {
        ssize_t sent = send(fd, ptr, left, 0);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (sent == 0) {
            return false;
        }
        ptr += sent;
        left -= static_cast<std::size_t>(sent);
    }
    return true;
}

bool recv_line(int fd, std::string &line, std::size_t max_len) {
    line.clear();
    line.reserve(256);
    while (line.size() < max_len) {
        char c = '\0';
        ssize_t n = recv(fd, &c, 1, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            return !line.empty();
        }
        if (c == '\n') {
            return true;
        }
        line.push_back(c);
    }
    return false;
}

void close_fd(int fd) {
    if (fd >= 0) {
        ::close(fd);
    }
}

namespace {
std::once_flag g_ssl_once;

void ensure_ssl_init() {
    std::call_once(g_ssl_once, []() {
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_ssl_algorithms();
    });
}

bool ssl_write_all(SSL *ssl, const char *buf, std::size_t len) {
    std::size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(ssl, buf + sent, static_cast<int>(len - sent));
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            continue;
        }
        return false;
    }
    return true;
}

bool configure_tls_verify_target(SSL *ssl, const std::string &peer) {
    if (ssl == nullptr || peer.empty()) {
        return false;
    }
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (param == nullptr) {
        return false;
    }
    X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);

    in_addr v4{};
    in6_addr v6{};
    if (inet_pton(AF_INET, peer.c_str(), &v4) == 1 || inet_pton(AF_INET6, peer.c_str(), &v6) == 1) {
        return X509_VERIFY_PARAM_set1_ip_asc(param, peer.c_str()) == 1;
    }
    return X509_VERIFY_PARAM_set1_host(param, peer.c_str(), 0) == 1;
}
} // namespace

bool send_line_ssl(SSL *ssl, const std::string &line) {
    if (ssl == nullptr) {
        return false;
    }
    std::string payload = line + "\n";
    return ssl_write_all(ssl, payload.data(), payload.size());
}

bool recv_line_ssl(SSL *ssl, std::string &line, std::size_t max_len) {
    line.clear();
    line.reserve(256);
    if (ssl == nullptr) {
        return false;
    }
    while (line.size() < max_len) {
        char c = '\0';
        int n = SSL_read(ssl, &c, 1);
        if (n > 0) {
            if (c == '\n') {
                return true;
            }
            line.push_back(c);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            continue;
        }
        if (err == SSL_ERROR_ZERO_RETURN) {
            return !line.empty();
        }
        return false;
    }
    return false;
}

SSL_CTX *create_server_ssl_ctx(
    const std::string &cert_file,
    const std::string &key_file,
    const std::string &ca_file,
    bool verify_peer) {
    ensure_ssl_init();
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_file(ctx, cert_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (!ca_file.empty()) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }
    if (verify_peer) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }
    return ctx;
}

SSL_CTX *create_client_ssl_ctx(
    const std::string &ca_file,
    bool verify_peer,
    const std::string &cert_file,
    const std::string &key_file) {
    ensure_ssl_init();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) {
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (!cert_file.empty()) {
        if (SSL_CTX_use_certificate_file(ctx, cert_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }
    if (!key_file.empty()) {
        if (SSL_CTX_use_PrivateKey_file(ctx, key_file.c_str(), SSL_FILETYPE_PEM) != 1) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }
    if (verify_peer) {
        if (ca_file.empty()) {
            SSL_CTX_set_default_verify_paths(ctx);
        } else if (SSL_CTX_load_verify_locations(ctx, ca_file.c_str(), nullptr) != 1) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }
    return ctx;
}

void free_ssl_ctx(SSL_CTX *ctx) {
    if (ctx != nullptr) {
        SSL_CTX_free(ctx);
    }
}

SSL *tls_accept(int fd, SSL_CTX *ctx) {
    if (ctx == nullptr || fd < 0) {
        return nullptr;
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl == nullptr) {
        return nullptr;
    }
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) {
        SSL_free(ssl);
        return nullptr;
    }
    return ssl;
}

SSL *tls_connect(int fd, SSL_CTX *ctx, const std::string &sni_host) {
    if (ctx == nullptr || fd < 0) {
        return nullptr;
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl == nullptr) {
        return nullptr;
    }
    SSL_set_fd(ssl, fd);
    if (!sni_host.empty()) {
        SSL_set_tlsext_host_name(ssl, sni_host.c_str());
    }
    if (SSL_get_verify_mode(ssl) != SSL_VERIFY_NONE && !sni_host.empty()) {
        if (!configure_tls_verify_target(ssl, sni_host)) {
            SSL_free(ssl);
            return nullptr;
        }
    }
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        return nullptr;
    }
    if (SSL_get_verify_mode(ssl) != SSL_VERIFY_NONE && SSL_get_verify_result(ssl) != X509_V_OK) {
        SSL_free(ssl);
        return nullptr;
    }
    return ssl;
}

void close_ssl(SSL *ssl) {
    if (ssl != nullptr) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
}

std::optional<std::pair<std::string, int>> parse_endpoint(const std::string &value) {
    auto pos = value.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= value.size()) {
        return std::nullopt;
    }
    std::string host = value.substr(0, pos);
    int port = 0;
    try {
        port = std::stoi(value.substr(pos + 1));
    } catch (...) {
        return std::nullopt;
    }
    if (port <= 0 || port > 65535) {
        return std::nullopt;
    }
    return std::make_pair(host, port);
}

TokenBucket::TokenBucket(std::size_t rate_bytes_per_sec)
    : rate_(std::max<std::size_t>(1, rate_bytes_per_sec)),
      capacity_(static_cast<double>(rate_)),
      tokens_(static_cast<double>(rate_)),
      last_(std::chrono::steady_clock::now()) {}

void TokenBucket::acquire(std::size_t amount) {
    if (amount == 0) {
        return;
    }
    while (true) {
        double sleep_seconds = 0.0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto now = std::chrono::steady_clock::now();
            double elapsed = std::chrono::duration<double>(now - last_).count();
            last_ = now;
            tokens_ = std::min(capacity_, tokens_ + elapsed * static_cast<double>(rate_));
            if (tokens_ >= static_cast<double>(amount)) {
                tokens_ -= static_cast<double>(amount);
                return;
            }
            sleep_seconds = (static_cast<double>(amount) - tokens_) / static_cast<double>(rate_);
        }
        if (sleep_seconds > 0.0) {
            std::this_thread::sleep_for(std::chrono::duration<double>(sleep_seconds));
        }
    }
}

} // namespace p2p
