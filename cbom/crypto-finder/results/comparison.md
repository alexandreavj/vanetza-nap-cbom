# Experiments

| id | experiment | findings | CBOM components | CBOM evidence | question |
|---|---|---|---|---|---|
| E1 | E1-baseline | 5 | 2 | 5 | Default settings plus --no-dedup (like every experiment). The reference result. |
| E2 | E2-no-default-exclusions | 5 | 2 | 5 | Turn off the built-in folder exclusions (vendor, build output, generated code ...). Do they hide findings? |
| E3 | E3-include-tests | 5 | 2 | 5 | Also scan test sources, skipped by default (tests/ folders, test_*.cpp, *_test.cpp ...). Do they add findings? |

# Findings per experiment

| rule | location | match | E1 | E2 | E3 |
|---|---|---|---|---|---|
| openssl.algorithm.signature.ecdsa.c.openssl.algorithm.signature.ecdsa.low-level | vanetza/security/backend_openssl.cpp:39 | `ECDSA_SIG_get0(signature, &sig_r, &sig_s);` | yes | yes | yes |
| openssl.algorithm.key-agree.ecdh.c.openssl.algorithm.key-agree.ecdh.low-level | vanetza/security/backend_openssl.cpp:160 | `openssl::check(EC_POINT_mul(group, pub, prv, nullp` | yes | yes | yes |
| openssl.algorithm.signature.ecdsa.c.openssl.algorithm.signature.ecdsa.low-level | vanetza/security/openssl_wrapper.cpp:90 | `Signature::Signature(const EcdsaSignature& ecdsa) ` | yes | yes | yes |
| openssl.algorithm.signature.ecdsa.c.openssl.algorithm.signature.ecdsa.low-level | vanetza/security/openssl_wrapper.cpp:101 | `ECDSA_SIG_set0(signature, bn_r.move(), bn_s.move()` | yes | yes | yes |
| openssl.algorithm.key-agree.ecdh.c.openssl.algorithm.key-agree.ecdh.low-level | vanetza/security/openssl_wrapper.cpp:115 | `Key::Key(int nid) : eckey(EC_KEY_new_by_curve_name` | yes | yes | yes |
