# Experiments

| id | experiment | components | evidence | question |
|---|---|---|---|---|
| E1 | E1-baseline | 2 | 3 | OpenSSL + Crypto++ + OpenSSL 1.1.1. The reference result. |
| E2 | E2-legacy | 2 | 3 | OpenSSL + Crypto++ + OpenSSL 1.0. Does OPENSSL_API_COMPAT change the CBOM? |
| E3 | E3-sanity-defines | 2 | 2 | Crypto++ + OpenSSL 1.1.1, no OpenSSL define. Sanity check: do the defines do anything? |

# Evidence found per experiment

| component | location | api call | E1 | E2 | E3 |
|---|---|---|---|---|---|
| ECDSA | vanetza/security/backend_openssl.cpp:32 | ECDSA_do_sign | yes | yes | yes |
| SHA-256 | vanetza/security/backend_openssl.cpp:144 | SHA256_Init | yes | yes | yes |
| SHA-256 | vanetza/security/sha.cpp:20 | SHA256_Init | yes | yes | - |
