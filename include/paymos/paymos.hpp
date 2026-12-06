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

}  // namespace detail

inline std::string sha256_hex(std::string_view msg) {
    return detail::to_hex(detail::sha256_raw(msg));
}

inline std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
    std::array<uint8_t, 64> block{};
    if (key.size() > 64) {
        const auto hashed = detail::sha256_raw(key);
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
    const auto inner_hash = detail::sha256_raw(inner_input);
    for (size_t i = 0; i < 32; ++i) {
        outer_input[64 + i] = static_cast<char>(inner_hash[i]);
    }
    return detail::to_hex(detail::sha256_raw(outer_input));
}

inline bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

enum class Environment { Production, Sandbox };

struct Config {
    std::string api_key;
    Environment environment = Environment::Production;
    std::string base_url;

    static constexpr const char* kProductionBaseUrl = "https://api.paymos.io";
    static constexpr const char* kSandboxBaseUrl = "https://sandbox-api.paymos.io";

    static Config make(std::string api_key, Environment env = Environment::Production,
                       std::string base_url_override = "") {
        Config cfg;
        cfg.api_key = detail::trim(api_key);
        cfg.environment = env;
        std::string url = detail::trim(base_url_override);
        if (url.empty()) {
            url = (env == Environment::Production) ? kProductionBaseUrl : kSandboxBaseUrl;
        }
        while (!url.empty() && url.back() == '/') {
            url.pop_back();
        }
        cfg.base_url = std::move(url);
        return cfg;
    }

    std::vector<std::pair<std::string, std::string>> auth_headers() const {
        return {
            {"X-Api-Key", api_key},
            {"Accept", "application/json"},
            {"Content-Type", "application/json"},
            {"User-Agent", "paymos-cpp/1.0.0"}
        };
    }

    std::string invoices_url() const { return base_url + "/api/v1/invoices"; }
    std::string invoice_url(std::string_view id) const { return base_url + "/api/v1/invoices/" + std::string(id); }
    std::string payment_channels_url() const { return base_url + "/api/v1/payment-channels"; }
    std::string refunds_url() const { return base_url + "/api/v1/refunds"; }
    std::string withdrawals_url() const { return base_url + "/api/v1/withdrawals"; }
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
                if (k == "t" && !v.empty() &&
                    std::all_of(v.begin(), v.end(), [](unsigned char c) { return std::isdigit(c) != 0; })) {
                    try {
                        timestamp = std::stoll(v);
                    } catch (...) {
                        return false;
                    }
                } else if (k == "v1" && v.size() == 64 &&
                           std::all_of(v.begin(), v.end(), [](unsigned char c) { return std::isxdigit(c) != 0; })) {
                    std::string lower = v;
                    std::transform(lower.begin(), lower.end(), lower.begin(),
                                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                    signatures.push_back(std::move(lower));
                }
            }
            pos = comma + 1;
        }

        if (!timestamp.has_value() || signatures.empty()) {
            return false;
        }

        const int64_t delta = (now_unix >= *timestamp) ? (now_unix - *timestamp) : (*timestamp - now_unix);
        if (tolerance_seconds > 0 && delta > tolerance_seconds) {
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
    std::string amount;
    std::string currency = "USD";
    std::string external_order_id;
    std::string description;
    std::string success_url;
    std::string cancel_url;
    std::string customer_email;

    std::string to_json() const {
        std::string cur = detail::trim(currency);
        std::transform(cur.begin(), cur.end(), cur.begin(),
                       [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        std::vector<std::pair<std::string_view, std::string>> fields = {
            {"amount", detail::trim(amount)},
            {"currency", cur},
            {"externalOrderId", detail::trim(external_order_id)},
            {"description", detail::trim(description)},
            {"successUrl", detail::trim(success_url)},
            {"cancelUrl", detail::trim(cancel_url)},
            {"customerEmail", detail::trim(customer_email)}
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
