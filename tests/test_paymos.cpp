#include <paymos/paymos.hpp>

#include <cstdlib>
#include <iostream>
#include <string>

static int failures = 0;

static void check(bool cond, const std::string& name) {
    if (cond) {
        std::cout << "PASS: " << name << "\n";
    } else {
        std::cerr << "FAIL: " << name << "\n";
        ++failures;
    }
}

int main() {
    // 1. RFC 6234 SHA-256 vectors
    check(paymos::sha256_hex("") ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256 empty");
    check(paymos::sha256_hex("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256 abc");

    // 2. RFC 4231 HMAC-SHA256 vector #2
    check(paymos::hmac_sha256_hex("Jefe", "what do ya want for nothing?") ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
          "hmac_sha256 rfc4231");

    // 3. Canonical Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)
    check(paymos::authorization_header(
              "pk_test_key", "sk_test_secret", "1700000000",
              "POST", "/v1/invoices", "", R"({"amount":"10.00"})") ==
              "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
          "canonical post_signing vector");
    check(paymos::authorization_header(
              "pk_test_key", "sk_test_secret", "1700000000",
              "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "") ==
              "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
          "canonical post_empty_body_signing vector");
    check(paymos::authorization_header(
              "pk_test_key", "sk_test_secret", "1700000000",
              "GET", "/v1/invoices",
              "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", "") ==
              "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
          "canonical get_query_signing vector");

    // 4. Config URLs & signed headers (single canonical host https://api.paymos.io)
    auto cfg = paymos::Config::make("pk_test_key", "sk_test_secret");
    check(cfg.invoices_url() == "https://api.paymos.io/v1/invoices", "invoices_url");
    check(cfg.withdrawals_url() == "https://api.paymos.io/v1/withdrawals", "withdrawals_url");
    check(cfg.balances_url() == "https://api.paymos.io/v1/balances", "balances_url");
    const auto hdrs = cfg.signed_headers("1700000000", "POST", "/v1/invoices", "", R"({"amount":"10.00"})");
    check(hdrs.at(0).first == "Authorization" &&
              hdrs.at(0).second == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
          "signed Authorization header");
    check(hdrs.at(1).first == "X-Request-Timestamp" && hdrs.at(1).second == "1700000000",
          "X-Request-Timestamp header");

    // 5. Canonical dual-v1 webhook vector
    const std::string vec_body =
        R"({"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}})";
    const std::string vec_hdr =
        "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    check(paymos::WebhookVerifier::verify(vec_body, vec_hdr, "whsec_test_secret", 1700000000),
          "canonical dual-v1 webhook vector");
    check(!paymos::WebhookVerifier::verify(vec_body + " ", vec_hdr, "whsec_test_secret", 1700000000),
          "webhook tampered");
    check(!paymos::WebhookVerifier::verify(vec_body, vec_hdr, "whsec_test_secret", 1700000400),
          "webhook expired");
    check(!paymos::WebhookVerifier::verify(vec_body, "invalid", "whsec_test_secret", 1700000000),
          "webhook malformed");

    // 6. Canonical invoice JSON serialization
    paymos::CreateInvoiceRequest req;
    req.project_id = "prj_1";
    req.amount = "49.50";
    req.currency = "usd";
    req.external_order_id = "ORD-42";
    req.network = "trc20";
    req.client_id = "cust-\"42\"";
    check(req.to_json() ==
              R"({"project_id":"prj_1","amount":"49.50","currency":"USD","external_order_id":"ORD-42","network":"TRC20","client_id":"cust-\"42\""})",
          "invoice to_json");

    // 7. base_url percent-encoding & non-root path hardening (R10-A5-05)
    check(paymos::Config::make("pk_test_key", "sk_test_secret", "https://api.paymos.io").base_url ==
              "https://api.paymos.io",
          "base_url accepts bare root");
    check(paymos::Config::make("pk_test_key", "sk_test_secret", "https://api.paymos.io/").base_url ==
              "https://api.paymos.io",
          "base_url accepts single trailing slash");
    check(paymos::Config::make("pk_test_key", "sk_test_secret", "https://api.paymos.io:8443/").base_url ==
              "https://api.paymos.io:8443",
          "base_url accepts port with single trailing slash");
    check(paymos::Config::make("pk_test_key", "sk_test_secret", "https://[2606:4700:4700::1111]/").base_url ==
              "https://[2606:4700:4700::1111]",
          "base_url accepts public IPv6 with single trailing slash");

    const std::vector<std::string> bad_base_urls = {
        "https://%6c%6f%63%61%6c%68%6f%73%74",
        "https://%31%32%37.0.0.1",
        "https://api.paymos.io%2Fevil.example",
        "https://api.paymos.io/%2e%2e",
        "https://api.paymos.io/prefix",
        "https://api.paymos.io/v1",
        "https://api.paymos.io/v1/",
        "https://api.paymos.io//",
        "https://api.paymos.io///",
        "https:///",
        "https://[2606:4700:4700::1111]//",
        "https://[2606:4700:4700::1111]/v1"
    };
    for (const auto& bad : bad_base_urls) {
        bool threw = false;
        try {
            (void)paymos::Config::make("pk_test_key", "sk_test_secret", bad);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        check(threw, "base_url rejects " + bad);
    }

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
