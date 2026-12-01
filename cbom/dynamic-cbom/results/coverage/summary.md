# Coverage of the scoped source

Lines executed by the same programs as the traced experiments, run once without tracing.

| scope | lines | E1 lines run | E2 lines run | E3 lines run | branches | E3 branches run |
|---|---|---|---|---|---|---|
| vanetza/security | 3071 | 83% | 22% | 84% | 1846 | 80% |
| tools/certify | 545 | 0% | 70% | 70% | 767 | 63% |

## Files that include OpenSSL or Crypto++ headers

| file | lines | E1 run | E2 run | E3 run |
|---|---|---|---|---|
| tools/certify/commands/generate-key.cpp | 34 | 0% | 79% | 79% |
| tools/certify/commands/generate-ticket.cpp | 90 | 0% | 78% | 78% |
| vanetza/security/backend_cryptopp.cpp | 92 | 96% | 28% | 96% |
| vanetza/security/backend_openssl.cpp | 87 | 94% | 13% | 94% |
| vanetza/security/openssl_wrapper.hpp | 12 | 100% | 0% | 100% |
| vanetza/security/persistence.cpp | 44 | 0% | 80% | 80% |
| vanetza/security/sha.cpp | 5 | 100% | 100% | 100% |
