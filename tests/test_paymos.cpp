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

    // 3. Config URLs & headers
    auto prod = paymos::Config::make("pm_live_abc", paymos::Environment::Production);
    auto sb = paymos::Config::make("pm_test_abc", paymos::Environment::Sandbox);
    check(prod.invoices_url() == "https://api.paymos.io/api/v1/invoices", "prod invoices_url");
    check(sb.invoices_url() == "https://sandbox-api.paymos.io/api/v1/invoices", "sandbox invoices_url");
    check(prod.auth_headers().at(0).first == "X-Api-Key" &&
              prod.auth_headers().at(0).second == "pm_live_abc",
          "auth header");

    // 4. Webhook verification
    const std::string secret = "whsec_cpp_test_01";
    const std::string body = R"({"eventId":"evt_1","eventType":"invoice.paid"})";
    const int64_t ts = 1796590000;
    const std::string sig = paymos::WebhookVerifier::sign(ts, body, secret);

    check(paymos::WebhookVerifier::verify(body, sig, secret, ts + 20), "webhook valid");
    const std::string old_hmac = paymos::hmac_sha256_hex("whsec_old", std::to_string(ts) + "." + body);
    const std::string cur_hmac = paymos::hmac_sha256_hex(secret, std::to_string(ts) + "." + body);
    const std::string dual = "t=" + std::to_string(ts) + ",v1=" + old_hmac + ",v1=" + cur_hmac;
    check(paymos::WebhookVerifier::verify(body, dual, secret, ts + 10), "webhook dual-v1 rotation");
    check(!paymos::WebhookVerifier::verify(body + " ", sig, secret, ts + 10), "webhook tampered");
    check(!paymos::WebhookVerifier::verify(body, sig, secret, ts + 400), "webhook expired");
    check(!paymos::WebhookVerifier::verify(body, "invalid", secret, ts), "webhook malformed");

    // 5. Invoice JSON serialization
    paymos::CreateInvoiceRequest req;
    req.amount = "49.50";
    req.currency = "usd";
    req.external_order_id = "ORD-42";
    req.description = "Pro \"Plan\"";
    req.success_url = "https://merchant.example/ok";
    check(req.to_json() ==
              R"({"amount":"49.50","currency":"USD","externalOrderId":"ORD-42","description":"Pro \"Plan\"","successUrl":"https://merchant.example/ok"})",
          "invoice to_json");

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
