#ifndef P2P_COMMON_HPP
#define P2P_COMMON_HPP

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <openssl/ssl.h>

namespace p2p {

std::string trim(const std::string &s);
std::vector<std::string> split(const std::string &s, char delim);
std::string join(const std::vector<std::string> &items, char delim);

std::string hex_encode(const std::vector<std::uint8_t> &data);
std::vector<std::uint8_t> hex_decode(const std::string &hex);

std::string sha256_bytes(const std::vector<std::uint8_t> &data);
std::string sha256_string(const std::string &data);
std::string sha256_file(const std::filesystem::path &path);
std::string hmac_sha256_hex(const std::string &key, const std::string &data);
std::string random_hex(std::size_t bytes_len);
std::int64_t unix_timestamp_sec();

std::string safe_filename(const std::string &name);
bool atomic_write_file(const std::filesystem::path &path, const std::vector<std::uint8_t> &data);

int connect_tcp(const std::string &ip, int port, int timeout_ms);
int listen_tcp(const std::string &host, int port, int backlog);
bool send_line(int fd, const std::string &line);
bool recv_line(int fd, std::string &line, std::size_t max_len);
void close_fd(int fd);
bool send_line_ssl(SSL *ssl, const std::string &line);
bool recv_line_ssl(SSL *ssl, std::string &line, std::size_t max_len);

SSL_CTX *create_server_ssl_ctx(
    const std::string &cert_file,
    const std::string &key_file,
    const std::string &ca_file,
    bool verify_peer);
SSL_CTX *create_client_ssl_ctx(
    const std::string &ca_file,
    bool verify_peer,
    const std::string &cert_file,
    const std::string &key_file);
void free_ssl_ctx(SSL_CTX *ctx);
SSL *tls_accept(int fd, SSL_CTX *ctx);
SSL *tls_connect(int fd, SSL_CTX *ctx, const std::string &sni_host);
void close_ssl(SSL *ssl);

std::optional<std::pair<std::string, int>> parse_endpoint(const std::string &value);

class TokenBucket {
public:
    explicit TokenBucket(std::size_t rate_bytes_per_sec);
    void acquire(std::size_t amount);

private:
    std::size_t rate_;
    double capacity_;
    double tokens_;
    std::chrono::steady_clock::time_point last_;
    std::mutex mu_;
};

struct Stats {
    std::atomic<std::uint64_t> bytes_sent{0};
    std::atomic<std::uint64_t> bytes_received{0};
    std::atomic<std::uint64_t> errors{0};
    std::atomic<int> active_peers{0};
};

} // namespace p2p

#endif
