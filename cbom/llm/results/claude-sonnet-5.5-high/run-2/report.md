# Run 2: occurrences checked against the source

This report only reads the answer. The CBOM of this run is `response.txt` (the answer as pasted from the chat) and `cbom.json` (the same components, unchanged). In them, `line` counts from the first non-empty line of each file; the column *file line* converts it to the real line of the file.

Exact: 17, shifted: 0, unverified: 0.  JSON: ok.

| component | primitive | file | model line | file line | check | the real source line |
|---|---|---|---|---|---|---|
| ECDSA | signature | vanetza/security/backend_cryptopp.cpp | 32 | 32 | exact | `auto signature_length = signer.SignMessage(m_prng, data.data(), data.size(), signature.dat` |
| ECDSA | signature | vanetza/security/backend_cryptopp.cpp | 59 | 59 | exact | `return verifier.VerifyMessage(msg.data(), msg.size(), sig.data(), sig.size());` |
| ECDSA | signature | vanetza/security/backend_cryptopp.cpp | 138 | 138 | exact | `private_key.Initialize(m_prng, oid);` |
| ECDSA | signature | vanetza/security/backend_openssl.cpp | 32 | 32 | exact | `openssl::Signature signature { ECDSA_do_sign(digest.data(), digest.size(), priv_key) };` |
| ECDSA | signature | vanetza/security/backend_openssl.cpp | 71 | 71 | exact | `return (ECDSA_do_verify(digest.data(), digest.size(), signature, pub) == 1);` |
| ECDSA | signature | tools/certify/commands/generate-key.cpp | 53 | 53 | exact | `private_key.Initialize(rng, oid);` |
| SHA-256 | hash | vanetza/security/backend_openssl.cpp | 144 | 144 | exact | `SHA256_Init(&ctx);` |
| SHA-256 | hash | vanetza/security/backend_openssl.cpp | 145 | 145 | exact | `SHA256_Update(&ctx, data.data(), data.size());` |
| SHA-256 | hash | vanetza/security/backend_openssl.cpp | 146 | 146 | exact | `SHA256_Final(digest.data(), &ctx);` |
| SHA-256 | hash | vanetza/security/sha.cpp | 20 | 20 | exact | `SHA256_Init(&ctx);` |
| SHA-256 | hash | vanetza/security/sha.cpp | 21 | 21 | exact | `SHA256_Update(&ctx, data, len);` |
| SHA-256 | hash | vanetza/security/sha.cpp | 22 | 22 | exact | `SHA256_Final(digest.data(), &ctx);` |
| SHA-256 | hash | vanetza/security/sha.cpp | 25 | 25 | exact | `CryptoPP::SHA256 hash;` |
| SHA-256 | hash | vanetza/security/sha.cpp | 26 | 26 | exact | `hash.CalculateDigest(digest.data(), data, len);` |
| AutoSeededRandomPool | drbg | tools/certify/commands/generate-key.cpp | 50 | 50 | exact | `AutoSeededRandomPool rng;` |
| AutoSeededRandomPool | drbg | vanetza/security/persistence.cpp | 16 | 16 | exact | `CryptoPP::AutoSeededRandomPool rng;` |
| AutoSeededRandomPool | drbg | vanetza/security/backend_cryptopp.hpp | 62 | 62 | exact | `CryptoPP::AutoSeededRandomPool m_prng;` |
