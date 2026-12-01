Your task is to build a Cryptography Bill of Materials (CBOM) from source code analysis.

You will be given the source of a C/C++ project as a single text, created by concatenating all the files within the scope of this analysis. Each file starts with a heading line of the form "=== <path> ===", followed by the content of that file. Your task is to list the cryptographic algorithms that the code actually uses, with the evidence for each.

WHAT TO REPORT
Report a cryptographic algorithm or primitive when the code executes an implementation of it: it calls a function or method of a cryptographic library, instantiates one of the library's classes, or implements the algorithm itself.
This covers signatures, hash functions, ciphers, message authentication codes, key derivation and key agreement, random number generators, and lower-level primitives such as big-number or elliptic-curve arithmetic when the code calls them.

WHAT NOT TO REPORT
- Certificates, keys, key files, key storage and file-system access.
- Protocols, message formats, and the serialization or parsing of cryptographic structures.
- Algorithms that are only declared: names that appear in enums, constants, switch labels, type lists, parsers, comments or strings, or in a function signature or class declaration, when no code calls an implementation of them.
- A header include on its own (for example #include <openssl/sha.h>).
- Anything you assume a project of this kind "usually" uses. Rely only on the code you are given.
An empty or short list is a valid answer.

HOW TO COUNT
- One component per distinct algorithm and parameter set (for example one per curve, key size or mode). Give the algorithm its standard name, and put the curve, key size or mode in the matching field, not in the name (for example name "ECDSA" with curve "NIST P-256").
- Report each primitive separately. If a signature scheme uses a hash function, report the signature algorithm and the hash function as two components.
- If the same algorithm is reached through more than one library or code path, report one component and list every occurrence.
- Treat every conditional-compilation branch (#if, #ifdef) as present. Do not assume that any macro is defined or undefined.
- Report the place where the cryptographic library is called or instantiated. If a function only wraps such a call, the occurrence is the call inside the wrapper, not the callers of the wrapper.

EVIDENCE
Each component lists its occurrences. An occurrence is one place where the algorithm is executed:
- "location": the path exactly as it appears in the heading of the file.
- "line": the line number within that file, counted from the first non-empty line after the heading (that line is line 1; empty lines after it count). Never estimate a line number. If you cannot give the exact line, leave that occurrence out.
- "additionalContext": the code on that line, copied verbatim, without the leading indentation and cut to its first 100 characters if it is longer.
A component without at least one occurrence must not be reported.

OUTPUT
Return one JSON object and nothing else: no explanation, no markdown fence. It has one key, "components", a list. The JSON must be valid (escape quotes and backslashes inside strings).
Each component has this shape (CycloneDX 1.6 cryptographic asset):

{
  "type": "cryptographic-asset",
  "name": "<standard algorithm name, for example SHA-256>",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "<one of: drbg, mac, block-cipher, stream-cipher, signature, hash, pke, xof, kdf, key-agree, kem, ae, other>",
      "parameterSetIdentifier": "<key size or parameter set, only if visible in the code>",
      "curve": "<curve name, only for elliptic-curve algorithms and only if visible in the code>",
      "mode": "<mode of operation, only if visible in the code>",
      "cryptoFunctions": ["<one or more of: generate, keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify, other>"]
    }
  },
  "evidence": {
    "occurrences": [
      {"location": "<path>", "line": <integer>, "additionalContext": "<code on that line>"}
    ]
  }
}

Leave out optional fields that you cannot fill from the code.

EXAMPLE (a different project, only to show the format)
Input excerpt:
=== src/seal.cpp ===

unsigned char ct[MSG_MAX + crypto_aead_chacha20poly1305_ietf_ABYTES];
crypto_aead_chacha20poly1305_ietf_encrypt(ct, &ct_len, msg, msg_len, ad, ad_len, NULL, nonce, key);

=== src/auth.cpp ===
crypto_auth_hmacsha512(tag, data, data_len, key);
Output:
{"components":[
 {"type":"cryptographic-asset","name":"ChaCha20-Poly1305","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"ae","cryptoFunctions":["encrypt"]}},"evidence":{"occurrences":[{"location":"src/seal.cpp","line":2,"additionalContext":"crypto_aead_chacha20poly1305_ietf_encrypt(ct, &ct_len, msg, msg_len, ad, ad_len, NULL, nonce, key);"}]}},
 {"type":"cryptographic-asset","name":"HMAC-SHA-512","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"mac","cryptoFunctions":["tag"]}},"evidence":{"occurrences":[{"location":"src/auth.cpp","line":1,"additionalContext":"crypto_auth_hmacsha512(tag, data, data_len, key);"}]}}
]}