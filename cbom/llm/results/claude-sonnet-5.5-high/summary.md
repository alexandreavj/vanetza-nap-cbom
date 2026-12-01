# LLM runs from a web chat

Label `claude-sonnet-5.5-high`, prompt SHA-256 `df09cfecf215401b`, input SHA-256 `5dfc62131df5f17d`, 5 runs. The answers were pasted by hand from a chat: model settings, system prompt of the app and tools are those of the app and are not known to the script. See notes.txt if there is one.

| run | JSON | components | occurrences exact | shifted | unverified | characters |
|---|---|---|---|---|---|---|
| 1 | ok | 3 | 15 | 0 | 0 | 2604 |
| 2 | ok | 3 | 17 | 0 | 0 | 2825 |
| 3 | ok | 3 | 12 | 0 | 0 | 2262 |
| 4 | ok | 3 | 12 | 0 | 0 | 2262 |
| 5 | ok | 3 | 11 | 0 | 0 | 2137 |

## Assets across runs

An asset is the normalised name plus primitive. A run counts when it reported the asset with at least one verified occurrence.

| asset | primitive | run 1 | run 2 | run 3 | run 4 | run 5 | runs |
|---|---|---|---|---|---|---|---|
| AutoSeededRandomPool | drbg | x | x | x | x | x | 5/5 |
| ECDSA | signature | x | x | x | x | x | 5/5 |
| SHA-256 | hash | x | x | x | x | x | 5/5 |

## Verified locations across runs

| location | run 1 | run 2 | run 3 | run 4 | run 5 | runs |
|---|---|---|---|---|---|---|
| tools/certify/commands/generate-key.cpp:50 | x | x | x | x | x | 5/5 |
| tools/certify/commands/generate-key.cpp:53 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_cryptopp.cpp:32 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_cryptopp.cpp:59 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_cryptopp.cpp:138 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_openssl.cpp:32 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_openssl.cpp:71 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_openssl.cpp:144 | x | x | x | x | x | 5/5 |
| vanetza/security/persistence.cpp:16 | x | x | x | x | x | 5/5 |
| vanetza/security/sha.cpp:20 | x | x | x | x | x | 5/5 |
| vanetza/security/sha.cpp:26 | x | x | x | x | x | 5/5 |
| vanetza/security/backend_cryptopp.hpp:62 | - | x | x | x | - | 3/5 |
| vanetza/security/backend_openssl.cpp:145 | x | x | - | - | - | 2/5 |
| vanetza/security/backend_openssl.cpp:146 | x | x | - | - | - | 2/5 |
| vanetza/security/sha.cpp:21 | x | x | - | - | - | 2/5 |
| vanetza/security/sha.cpp:22 | x | x | - | - | - | 2/5 |
| vanetza/security/sha.cpp:25 | - | x | - | - | - | 1/5 |

Locations found in at least k runs: k=1: 17, k=2: 16, k=3: 12, k=4: 11, k=5: 11.  (k=1 is the union of the runs, k=5 is the intersection.)
Mean pairwise Jaccard overlap of the location sets: 0.79 (min 0.65, max 1.00).
