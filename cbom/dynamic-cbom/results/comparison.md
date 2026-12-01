# Experiments

| id | experiment | traced programs | with events | trace events | components | what it runs |
|---|---|---|---|---|---|---|
| E0 | E0-sanity | 1 | 1 | 29 | 8 | DynamicCBOM's own OpenSSL test program. Checks that the probes work on this machine. |
| E1 | E1-security-tests | 25 | 1 | 81 | 4 | Every unit test of vanetza/security, each run on its own (only a few of them call a crypto backend). |
| E2 | E2-certify | 9 | - | 0 | 0 | The certify tool: three keys, a root, an authorization authority and a ticket certificate. |
| E3 | E3-combined | - | - | 81 | 4 | E1 and E2 merged into one CBOM: everything the run-time tracing saw. |

# Components per experiment

| name | primitive | function | E0 | E1 | E3 |
|---|---|---|---|---|---|
| CTR-DRBG | rng | - | yes | yes | yes |
| CTR-DRBG | stream-cipher | - | yes | yes | yes |
| ID-AES256-GCM | ae | decrypt, encrypt | yes | - | - |
| RSA | pke | decrypt, encrypt | yes | - | - |
| RSA | signature | decrypt, encrypt | yes | - | - |
| SEED-SRC | rng | - | yes | yes | yes |
| SHA1 | hash | - | yes | - | - |
| SHA256 | hash | - | yes | - | - |
| SHA512 | hash | - | - | yes | yes |
