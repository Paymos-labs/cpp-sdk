# Paymos C++17 SDK

Official zero-dependency header-only C++17 SDK for the [Paymos](https://paymos.io) crypto payment gateway API — accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet networks for deposits (11 networks for withdrawals; NEAR and Sui are deposit-only).

## Features

- Single-header C++17 library (`<paymos/paymos.hpp>`) with zero external dependencies
- Pure C++ RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, and Base64 encoder
- Canonical Merchant API request signing (`X-Request-Timestamp` + `Authorization: HMAC-SHA256 {api_key}:{base64}`) verified against `plugins/sdk-conformance/contract.json`
- Constant-time `X-Webhook-Signature` verification (`t=<unix>,v1=<hex>`) with dual-secret rotation and replay protection
- Single canonical base URL (`https://api.paymos.io`) shared by Sandbox (`pk_test_*`) and Production (`pk_live_*`) credentials
- Standard CMake `paymos::sdk` target

## Quick Start

```cpp
#include <paymos/paymos.hpp>

auto cfg = paymos::Config::make("pk_live_...", "sk_live_...");
paymos::CreateInvoiceRequest req;
req.project_id = "prj_001";
req.amount = "49.00";
req.currency = "USD";
req.external_order_id = "ORDER-1042";
std::string json_body = req.to_json();
auto headers = cfg.signed_headers("1700000000", "POST", "/v1/invoices", "", json_body);

bool ok = paymos::WebhookVerifier::verify(raw_body, sig_header, "whsec_...", now_unix);
```

## Building & Testing

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Documentation & Links

- [Paymos Website](https://paymos.io)
- [Server SDKs Documentation](https://paymos.io/docs/server-sdks)
- [API Overview](https://paymos.io/docs/overview)

## License

MIT — see [LICENSE](LICENSE).
