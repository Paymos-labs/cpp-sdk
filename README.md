# Paymos C++17 SDK

Official zero-dependency header-only C++17 SDK for the [Paymos](https://paymos.io) non-custodial stablecoin payment API (USDT, USDC, USD1, DAI, and gold-backed XAUT across 13 blockchain networks).

## Features

- Single-header C++17 library (`<paymos/paymos.hpp>`) with zero external dependencies
- Pure C++ RFC 6234 SHA-256 and RFC 2104 HMAC-SHA256
- Constant-time `X-Webhook-Signature` verification (`t=<unix>,v1=<hex>`) with dual-secret rotation and 300-second replay protection
- Production (`api.paymos.io`) and Sandbox (`sandbox-api.paymos.io`) configuration & JSON invoice request builders
- Standard CMake `paymos::sdk` target

## Quick Start

```cpp
#include <paymos/paymos.hpp>

auto cfg = paymos::Config::make("pm_live_...", paymos::Environment::Production);
paymos::CreateInvoiceRequest req;
req.amount = "49.00";
req.currency = "USD";
req.external_order_id = "ORDER-1042";
std::string json_body = req.to_json();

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
