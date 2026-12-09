#pragma once

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace paymos {

namespace detail {

inline constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

inline constexpr uint32_t rotr(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline std::array<uint8_t, 32> sha256_raw(std::string_view msg) {
    const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    const size_t rem = (msg.size() + 9) % 64;
    const size_t pad_len = (rem == 0) ? (msg.size() + 9) : (msg.size() + 9 + (64 - rem));

    std::vector<uint8_t> buf(pad_len, 0);
    for (size_t i = 0; i < msg.size(); ++i) {
        buf[i] = static_cast<uint8_t>(msg[i]);
    }
    buf[msg.size()] = 0x80u;
    for (int i = 0; i < 8; ++i) {
        buf[pad_len - 8 + static_cast<size_t>(i)] =
            static_cast<uint8_t>((bit_len >> ((7 - i) * 8)) & 0xffu);
    }

    std::array<uint32_t, 8> h = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    std::array<uint32_t, 64> w{};
    for (size_t offset = 0; offset < pad_len; offset += 64) {
        for (size_t i = 0; i < 16; ++i) {
            const size_t p = offset + i * 4;
            w[i] = (static_cast<uint32_t>(buf[p]) << 24) |
                   (static_cast<uint32_t>(buf[p + 1]) << 16) |
                   (static_cast<uint32_t>(buf[p + 2]) << 8) |
                   static_cast<uint32_t>(buf[p + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];

        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> out{};
    for (size_t i = 0; i < 8; ++i) {
        out[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xffu);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xffu);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xffu);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xffu);
    }
    return out;
}

inline std::string to_hex(const std::array<uint8_t, 32>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(64, '0');
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2] = kHex[(bytes[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0fu];
    }
    return out;
}

inline std::string trim(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

inline std::string escape_json(std::string_view sv) {
    std::ostringstream oss;
    oss << '"';
    for (unsigned char c : sv) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<int>(c) << std::dec;
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    oss << '"';
    return oss.str();
}

inline std::string base64_encode(const uint8_t* data, size_t len) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0u;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0u;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kAlphabet[(triple >> 18) & 0x3Fu]);
        out.push_back(kAlphabet[(triple >> 12) & 0x3Fu]);
        out.push_back((i + 1 < len) ? kAlphabet[(triple >> 6) & 0x3Fu] : '=');
        out.push_back((i + 2 < len) ? kAlphabet[triple & 0x3Fu] : '=');
    }
    return out;
}

inline std::array<uint8_t, 32> hmac_sha256_raw(std::string_view key, std::string_view msg) {
    std::array<uint8_t, 64> block{};
    if (key.size() > 64) {
        const auto hashed = sha256_raw(key);
        std::copy(hashed.begin(), hashed.end(), block.begin());
    } else {
        for (size_t i = 0; i < key.size(); ++i) {
            block[i] = static_cast<uint8_t>(key[i]);
        }
    }

    std::string inner_input(64 + msg.size(), '\0');
    std::string outer_input(64 + 32, '\0');
    for (size_t i = 0; i < 64; ++i) {
        inner_input[i] = static_cast<char>(block[i] ^ 0x36u);
        outer_input[i] = static_cast<char>(block[i] ^ 0x5cu);
    }
    std::copy(msg.begin(), msg.end(), inner_input.begin() + 64);
    const auto inner_hash = sha256_raw(inner_input);
    for (size_t i = 0; i < 32; ++i) {
        outer_input[64 + i] = static_cast<char>(inner_hash[i]);
    }
    return sha256_raw(outer_input);
}

inline bool has_crlf_or_nul(std::string_view sv) noexcept {
    for (char c : sv) {
        if (c == '\r' || c == '\n' || c == '\0') {
            return true;
        }
    }
    return false;
}

inline std::string ascii_lower(std::string_view sv) {
    std::string out(sv.size(), '\0');
    for (size_t i = 0; i < sv.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(sv[i]);
        out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    }
    return out;
}

inline bool ends_with(std::string_view sv, std::string_view suffix) noexcept {
    return sv.size() >= suffix.size() && sv.substr(sv.size() - suffix.size()) == suffix;
}

inline void validate_port(std::string_view port_str) {
    if (port_str.empty() || port_str.size() > 5) {
        throw std::invalid_argument("Paymos base_url port must be a number in range 1..65535.");
    }
    uint32_t port = 0;
    for (char c : port_str) {
        if (c < '0' || c > '9') {
            throw std::invalid_argument("Paymos base_url port must be numeric.");
        }
        port = port * 10u + static_cast<uint32_t>(c - '0');
    }
    if (port < 1u || port > 65535u) {
        throw std::invalid_argument("Paymos base_url port out of range 1..65535.");
    }
}

inline bool is_numeric_or_hex_label(std::string_view label) noexcept {
    if (label.empty()) {
        return false;
    }
    if (label.size() > 2 && label[0] == '0' && (label[1] == 'x' || label[1] == 'X')) {
        for (size_t i = 2; i < label.size(); ++i) {
            const char c = label[i];
            const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
    for (char c : label) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

inline bool is_non_public_or_noncanonical_ipv4(std::string_view host) {
    std::vector<std::string_view> labels;
    size_t start = 0;
    while (start <= host.size()) {
        const size_t dot = host.find('.', start);
        if (dot == std::string_view::npos) {
            labels.push_back(host.substr(start));
            break;
        }
        labels.push_back(host.substr(start, dot - start));
        start = dot + 1;
    }
    if (labels.empty()) {
        return true;
    }
    bool all_numeric = true;
    for (std::string_view label : labels) {
        if (!is_numeric_or_hex_label(label)) {
            all_numeric = false;
            break;
        }
    }
    if (!all_numeric) {
        return false;
    }
    if (labels.size() != 4) {
        return true;
    }
    std::array<uint8_t, 4> octets{};
    for (size_t i = 0; i < 4; ++i) {
        const std::string_view part = labels[i];
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part[0] == '0')) {
            return true;
        }
        uint32_t val = 0;
        for (char c : part) {
            if (c < '0' || c > '9') {
                return true;
            }
            val = val * 10u + static_cast<uint32_t>(c - '0');
        }
        if (val > 255u) {
            return true;
        }
        octets[i] = static_cast<uint8_t>(val);
    }
    const uint8_t b0 = octets[0];
    const uint8_t b1 = octets[1];
    return b0 == 0u || b0 == 10u || (b0 == 100u && (b1 & 0xC0u) == 64u) || b0 == 127u ||
           (b0 == 169u && b1 == 254u) || (b0 == 172u && b1 >= 16u && b1 <= 31u) ||
           (b0 == 192u && b1 == 168u) || (b0 == 198u && (b1 == 18u || b1 == 19u)) || b0 >= 224u;
}

inline bool parse_ipv6_groups(std::string_view host, std::array<uint16_t, 8>& out) noexcept {
    if (host.empty() || host.find('.') != std::string_view::npos || host.find('%') != std::string_view::npos) {
        return false;
    }
    auto parse_part = [](std::string_view part, std::array<uint16_t, 8>& dst, size_t& count) noexcept -> bool {
        count = 0;
        if (part.empty()) {
            return true;
        }
        size_t pos = 0;
        while (pos <= part.size()) {
            if (count >= 8) {
                return false;
            }
            const size_t colon = part.find(':', pos);
            const std::string_view seg = (colon == std::string_view::npos) ? part.substr(pos) : part.substr(pos, colon - pos);
            if (seg.empty() || seg.size() > 4) {
                return false;
            }
            uint16_t val = 0;
            for (char c : seg) {
                uint16_t digit = 0;
                if (c >= '0' && c <= '9') {
                    digit = static_cast<uint16_t>(c - '0');
                } else if (c >= 'a' && c <= 'f') {
                    digit = static_cast<uint16_t>(10 + (c - 'a'));
                } else if (c >= 'A' && c <= 'F') {
                    digit = static_cast<uint16_t>(10 + (c - 'A'));
                } else {
                    return false;
                }
                val = static_cast<uint16_t>((val << 4) | digit);
            }
            dst[count++] = val;
            if (colon == std::string_view::npos) {
                break;
            }
            pos = colon + 1;
        }
        return true;
    };

    const size_t dbl = host.find("::");
    std::array<uint16_t, 8> left{};
    std::array<uint16_t, 8> right{};
    size_t left_count = 0;
    size_t right_count = 0;
    if (dbl == std::string_view::npos) {
        if (!parse_part(host, left, left_count) || left_count != 8) {
            return false;
        }
        out = left;
        return true;
    }
    if (host.find("::", dbl + 2) != std::string_view::npos) {
        return false;
    }
    if (!parse_part(host.substr(0, dbl), left, left_count) ||
        !parse_part(host.substr(dbl + 2), right, right_count)) {
        return false;
    }
    if (left_count + right_count >= 8) {
        return false;
    }
    out.fill(0);
    for (size_t i = 0; i < left_count; ++i) {
        out[i] = left[i];
    }
    const size_t offset = 8 - right_count;
    for (size_t i = 0; i < right_count; ++i) {
        out[offset + i] = right[i];
    }
    return true;
}

inline bool is_non_public_ipv6_groups(const std::array<uint16_t, 8>& g) noexcept {
    const bool first4_zero = g[0] == 0u && g[1] == 0u && g[2] == 0u && g[3] == 0u;
    if (first4_zero && g[4] == 0u && (g[5] == 0u || g[5] == 0xFFFFu)) {
        return true; // ::, ::1, IPv4-compatible, IPv4-mapped
    }
    if (first4_zero && g[4] == 0xFFFFu && g[5] == 0u) {
        return true; // IPv4-translated
    }
    if (g[0] == 0x0064u && g[1] == 0xFF9Bu) {
        return true; // NAT64
    }
    if ((g[0] & 0xFFC0u) == 0xFE80u || (g[0] & 0xFFC0u) == 0xFEC0u) {
        return true; // link-local / site-local
    }
    if ((g[0] & 0xFE00u) == 0xFC00u || (g[0] & 0xFF00u) == 0xFF00u) {
        return true; // ULA / multicast
    }
    if (g[0] == 0x2001u && g[1] == 0x0DB8u) {
        return true; // documentation
    }
    if (g[0] == 0x0100u && g[1] == 0u && g[2] == 0u && g[3] == 0u) {
        return true; // discard-only
    }
    return false;
}

inline std::string validate_base_url(std::string_view raw, const char* default_url) {
    if (has_crlf_or_nul(raw)) {
        throw std::invalid_argument("Paymos base_url must not contain CR, LF, or NUL characters.");
    }
    std::string url = trim(raw);
    if (url.empty()) {
        return std::string(default_url);
    }
    for (unsigned char c : url) {
        if (c <= 0x20u || c == 0x7Fu || c == '?' || c == '#' || c == '@' || c == '\\') {
            throw std::invalid_argument(
                "Paymos base_url must not contain whitespace, control characters, userinfo, query, fragment, or backslashes.");
        }
    }
    while (!url.empty() && url.back() == '/') {
        url.pop_back();
    }
    constexpr std::string_view kHttpsPrefix = "https://";
    if (url.size() <= kHttpsPrefix.size()) {
        throw std::invalid_argument("Paymos base_url must use the https:// scheme with a non-empty host.");
    }
    for (size_t i = 0; i < kHttpsPrefix.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(url[i]);
        const char lower = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
        if (lower != kHttpsPrefix[i]) {
            throw std::invalid_argument("Paymos base_url must use the https:// scheme.");
        }
    }
    const std::string_view rest(url.data() + kHttpsPrefix.size(), url.size() - kHttpsPrefix.size());
    const size_t slash = rest.find('/');
    const std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    if (authority.empty() || authority.front() == ':') {
        throw std::invalid_argument("Paymos base_url must include a non-empty host.");
    }
    if (authority.front() == '[') {
        const size_t close = authority.find(']');
        if (close == std::string_view::npos || close == 1) {
            throw std::invalid_argument("Paymos base_url contains an invalid IPv6 host literal.");
        }
        const std::string_view ipv6_host = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') {
                throw std::invalid_argument("Paymos base_url contains an invalid IPv6 authority.");
            }
            validate_port(authority.substr(close + 2));
        }
        std::array<uint16_t, 8> groups{};
        if (!parse_ipv6_groups(ipv6_host, groups) || is_non_public_ipv6_groups(groups)) {
            throw std::invalid_argument(
                "Paymos base_url must not target malformed, loopback, link-local, unique-local, multicast, or reserved IPv6 addresses.");
        }
    } else {
        std::string_view raw_host = authority;
        const size_t colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            if (authority.find(':') != colon) {
                throw std::invalid_argument("Paymos base_url contains malformed host/port.");
            }
            raw_host = authority.substr(0, colon);
            validate_port(authority.substr(colon + 1));
        }
        std::string host = ascii_lower(raw_host);
        while (!host.empty() && host.back() == '.') {
            host.pop_back();
        }
        if (host.empty()) {
            throw std::invalid_argument("Paymos base_url must include a non-empty host.");
        }
        if (host == "localhost" || host == "metadata" || host == "metadata.google.internal" ||
            ends_with(host, ".localhost") || ends_with(host, ".local") ||
            ends_with(host, ".localdomain") || ends_with(host, ".internal")) {
            throw std::invalid_argument("Paymos base_url must not target localhost or internal host names.");
        }
        if (is_non_public_or_noncanonical_ipv4(host)) {
            throw std::invalid_argument(
                "Paymos base_url must not target loopback, private, link-local, non-canonical, or reserved IPv4 addresses.");
        }
    }
    return url;
}

inline std::string validate_invoice_id(std::string_view raw) {
    if (has_crlf_or_nul(raw)) {
        throw std::invalid_argument("Paymos invoice_id must not contain CR, LF, or NUL characters.");
    }
    const std::string id = trim(raw);
    if (id.empty() || id.size() > 128 || id == "." || id == ".." ||
        id.find("..") != std::string::npos) {
        throw std::invalid_argument("Paymos invoice_id has an invalid format.");
    }
    for (unsigned char c : id) {
        if (c <= 0x20u || c == 0x7Fu || c == '/' || c == '\\' || c == '?' || c == '#' || c == '%') {
            throw std::invalid_argument("Paymos invoice_id contains disallowed path characters.");
        }
        const bool is_alnum = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        if (!is_alnum && c != '_' && c != '-') {
            throw std::invalid_argument("Paymos invoice_id has an invalid format.");
        }
    }
    return id;
}

inline std::optional<int64_t> parse_strict_timestamp(std::string_view sv) noexcept {
    if (sv.empty() || sv.size() > 12) {
        return std::nullopt;
    }
    if (sv.size() > 1 && sv.front() == '0') {
        return std::nullopt;
    }
    int64_t value = 0;
    for (char ch : sv) {
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        value = value * 10 + static_cast<int64_t>(ch - '0');
    }
    return value;
}

inline bool is_ascii_hex64(std::string_view sv) noexcept {
    if (sv.size() != 64) {
        return false;
    }
    for (char ch : sv) {
        const bool ok = (ch >= '0' && ch <= '9') ||
                        (ch >= 'a' && ch <= 'f') ||
                        (ch >= 'A' && ch <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

}  // namespace detail

inline std::string sha256_hex(std::string_view msg) {
    return detail::to_hex(detail::sha256_raw(msg));
}

inline std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
    return detail::to_hex(detail::hmac_sha256_raw(key, msg));
}

inline std::string hmac_sha256_base64(std::string_view key, std::string_view msg) {
    const auto digest = detail::hmac_sha256_raw(key, msg);
    return detail::base64_encode(digest.data(), digest.size());
}

inline bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        const unsigned char cur = diff;
        diff = static_cast<unsigned char>(
            cur | (static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i])));
    }
    return diff == 0;
}

inline std::string build_string_to_sign(std::string_view timestamp,
                                        std::string_view method,
                                        std::string_view path,
                                        std::string_view query = "",
                                        std::string_view body = "") {
    std::string upper_method(method);
    std::transform(upper_method.begin(), upper_method.end(), upper_method.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    const std::string body_hash = body.empty() ? std::string() : sha256_hex(body);
    std::string out;
    out.reserve(timestamp.size() + upper_method.size() + path.size() + query.size() + body_hash.size() + 4);
    out.append(timestamp);
    out.push_back('\n');
    out.append(upper_method);
    out.push_back('\n');
    out.append(path);
    out.push_back('\n');
    out.append(query);
    out.push_back('\n');
    out.append(body_hash);
    return out;
}

inline std::string authorization_header(std::string_view api_key,
                                        std::string_view api_secret,
                                        std::string_view timestamp,
                                        std::string_view method,
                                        std::string_view path,
                                        std::string_view query = "",
                                        std::string_view body = "") {
    const std::string msg = build_string_to_sign(timestamp, method, path, query, body);
    return "HMAC-SHA256 " + std::string(api_key) + ":" + hmac_sha256_base64(api_secret, msg);
}

struct Config {
    std::string api_key;
    std::string api_secret;
    std::string base_url;

    // Sandbox (pk_test_*) and Production (pk_live_*) share https://api.paymos.io.
    static constexpr const char* kDefaultBaseUrl = "https://api.paymos.io";

    static Config make(std::string api_key,
                       std::string api_secret,
                       std::string base_url_override = "") {
        if (detail::has_crlf_or_nul(api_key) || detail::has_crlf_or_nul(api_secret)) {
            throw std::invalid_argument("Paymos api_key and api_secret must not contain CR, LF, or NUL characters.");
        }
        Config cfg;
        cfg.api_key = detail::trim(api_key);
        cfg.api_secret = detail::trim(api_secret);
        cfg.base_url = detail::validate_base_url(base_url_override, kDefaultBaseUrl);
        return cfg;
    }

    std::vector<std::pair<std::string, std::string>> signed_headers(
        std::string_view timestamp,
        std::string_view method,
        std::string_view path,
        std::string_view query = "",
        std::string_view body = "") const {
        std::vector<std::pair<std::string, std::string>> headers = {
            {"Authorization", authorization_header(api_key, api_secret, timestamp, method, path, query, body)},
            {"X-Request-Timestamp", std::string(timestamp)},
            {"Accept", "application/json"},
            {"User-Agent", "paymos-cpp/1.0.2"}
        };
        if (!body.empty()) {
            headers.emplace_back("Content-Type", "application/json");
        }
        return headers;
    }

    std::string time_url() const { return base_url + "/v1/time"; }
    std::string invoices_url() const { return base_url + "/v1/invoices"; }
    std::string invoice_url(std::string_view id) const {
        return base_url + "/v1/invoices/" + detail::validate_invoice_id(id);
    }
    std::string payment_channels_url() const { return base_url + "/v1/payment-channels"; }
    std::string refunds_url() const { return base_url + "/v1/refunds"; }
    std::string withdrawals_url() const { return base_url + "/v1/withdrawals"; }
    std::string balances_url() const { return base_url + "/v1/balances"; }
};

class WebhookVerifier {
public:
    static constexpr int64_t kDefaultToleranceSeconds = 300;

    static std::string sign(int64_t timestamp, std::string_view raw_body, std::string_view secret) {
        const std::string signed_payload = std::to_string(timestamp) + "." + std::string(raw_body);
        return "t=" + std::to_string(timestamp) + ",v1=" + hmac_sha256_hex(secret, signed_payload);
    }

    static bool verify(std::string_view raw_body,
                       std::string_view signature_header,
                       std::string_view secret,
                       int64_t now_unix,
                       int64_t tolerance_seconds = kDefaultToleranceSeconds) {
        if (tolerance_seconds <= 0) {
            return false;
        }
        const std::string clean_secret = detail::trim(secret);
        const std::string clean_header = detail::trim(signature_header);
        if (clean_secret.empty() || clean_header.empty()) {
            return false;
        }

        std::optional<int64_t> timestamp;
        std::vector<std::string> signatures;

        size_t pos = 0;
        while (pos <= clean_header.size()) {
            size_t comma = clean_header.find(',', pos);
            if (comma == std::string::npos) {
                comma = clean_header.size();
            }
            const std::string_view part(clean_header.data() + pos, comma - pos);
            const size_t eq = part.find('=');
            if (eq != std::string_view::npos) {
                const std::string k = detail::trim(part.substr(0, eq));
                const std::string v = detail::trim(part.substr(eq + 1));
                if (k == "t") {
                    if (timestamp.has_value()) {
                        return false;
                    }
                    const auto parsed = detail::parse_strict_timestamp(v);
                    if (!parsed.has_value()) {
                        return false;
                    }
                    timestamp = *parsed;
                } else if (k == "v1" && detail::is_ascii_hex64(v)) {
                    if (signatures.size() >= 16) {
                        return false;
                    }
                    std::string lower = v;
                    for (char& ch : lower) {
                        if (ch >= 'A' && ch <= 'F') {
                            ch = static_cast<char>(ch - 'A' + 'a');
                        }
                    }
                    signatures.push_back(std::move(lower));
                }
            }
            pos = comma + 1;
        }

        if (!timestamp.has_value() || signatures.empty()) {
            return false;
        }

        const uint64_t delta = (now_unix >= *timestamp)
            ? (static_cast<uint64_t>(now_unix) - static_cast<uint64_t>(*timestamp))
            : (static_cast<uint64_t>(*timestamp) - static_cast<uint64_t>(now_unix));
        if (delta > static_cast<uint64_t>(tolerance_seconds)) {
            return false;
        }

        const std::string expected =
            hmac_sha256_hex(clean_secret, std::to_string(*timestamp) + "." + std::string(raw_body));
        for (const auto& candidate : signatures) {
            if (constant_time_equal(expected, candidate)) {
                return true;
            }
        }
        return false;
    }
};

struct CreateInvoiceRequest {
    std::string project_id;
    std::string amount;
    std::string currency = "USD";
    std::string external_order_id;
    std::string network;
    std::string client_id;

    std::string to_json() const {
        std::string cur = detail::trim(currency);
        std::transform(cur.begin(), cur.end(), cur.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        std::string net = detail::trim(network);
        std::transform(net.begin(), net.end(), net.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        std::vector<std::pair<std::string_view, std::string>> fields = {
            {"project_id", detail::trim(project_id)},
            {"amount", detail::trim(amount)},
            {"currency", cur},
            {"external_order_id", detail::trim(external_order_id)},
            {"network", net},
            {"client_id", detail::trim(client_id)}
        };
        std::ostringstream oss;
        oss << '{';
        bool first = true;
        for (const auto& [k, v] : fields) {
            if (v.empty()) {
                continue;
            }
            if (!first) {
                oss << ',';
            }
            first = false;
            oss << detail::escape_json(k) << ':' << detail::escape_json(v);
        }
        oss << '}';
        return oss.str();
    }
};

}  // namespace paymos
