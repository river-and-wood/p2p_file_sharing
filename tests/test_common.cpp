#include "common.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void expect(bool cond, const std::string &msg) {
    if (!cond) {
        throw std::runtime_error(msg);
    }
}

} // namespace

int main() {
    try {
        expect(p2p::trim("  a b  ") == "a b", "trim failed");

        auto parts = p2p::split("a,b,c", ',');
        expect(parts.size() == 3 && parts[1] == "b", "split failed");
        expect(p2p::join(parts, ',') == "a,b,c", "join failed");

        auto ep = p2p::parse_endpoint("127.0.0.1:6881");
        expect(ep.has_value() && ep->first == "127.0.0.1" && ep->second == 6881, "parse_endpoint failed");
        expect(!p2p::parse_endpoint("bad").has_value(), "parse_endpoint should reject invalid value");

        expect(p2p::safe_filename("../../etc/passwd") == "etcpasswd", "safe_filename failed");

        const auto h = p2p::sha256_string("abc");
        expect(h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 mismatch");

        const auto hm = p2p::hmac_sha256_hex("key", "The quick brown fox jumps over the lazy dog");
        expect(hm == "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8", "hmac mismatch");

        const auto nonce = p2p::random_hex(12);
        expect(nonce.size() == 24, "random_hex length mismatch");

        std::cout << "test_common: OK\n";
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "test_common: FAIL: " << ex.what() << '\n';
        return 1;
    }
}
