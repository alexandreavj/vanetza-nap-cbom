# CBOM Benchmark for Vanetza

## Index

- [Objectives](#objectives)
- [What is Vanetza and why it was chosen](#what-is-vanetza-and-why-it-was-chosen)
- [Scope of the analysis](#scope-of-the-analysis)
- [Structure of the CBOM part](#structure-of-the-cbom-part)
- [Installation and run script](#installation-and-run-script)
- [Implemented tools](#implemented-tools)
  - [sonar-cryptography](#sonar-cryptography)
  - [crypto-finder](#crypto-finder)
  - [DynamicCBOM](#dynamiccbom)

## Objectives

The goal of this project is to benchmark different tools that analyse a software system and generate its
Cryptography Bill of Materials (CBOM). All tools are run on the same target, Vanetza, and their results are compared.

The benchmark covers four kinds of tools:

- **Source analysis tools**, which read the source code.
- **Binary analysis tools**, which inspect compiled programs and libraries.
- **Run-time analysis tools**, which observe the program while it runs.
- **LLM-assisted generation**, where a language model produces the CBOM from the code.

## What is Vanetza and why it was chosen

Vanetza is a C++ implementation of an ETSI C-ITS (V2X) stack, the communication software used by connected vehicles
and roadside units. This repository contains the Vanetza-NAP version of it.

It was chosen because:

- Its security code signs and verifies messages with ECDSA (NIST P-256) and SHA-256, a small cryptographic surface
  that can be inventoried by hand and used as a reference.
- It has two interchangeable cryptographic backends, OpenSSL and Crypto++, selected at build time. A tool that only
  knows one library will miss the other.
- Part of the code depends on build configuration (preprocessor `#if` branches), which a tool may or may not take
  into account.
- It contains a large amount of generated ASN.1 code without cryptographic primitives, which tools must cope with.
  It is excluded from the scope.

## Scope of the analysis

All tools analyse the same source code: `vanetza/security` and `tools/certify`. These two folders hold the
cryptographic code: the two backends (OpenSSL and Crypto++), the signing and verification services, and the
certificate tool.

Left out of the scope:

- `vanetza/asn1/**`: generated ASN.1 code without cryptographic primitives.
- `tools/socktap`: it contains no calls to a cryptographic library of its own, it only uses the `vanetza/security`
  API. It also needs several third-party libraries (Zenoh, Fast-DDS, prometheus-cpp, mosquitto, libgps), so it is
  not built for the run-time experiments either.

## Structure of the CBOM part

The benchmark lives in the `cbom/` folder. Each tool has its own folder with a script that installs the tool and
runs its experiments.

```text
cbom/
  <tool>/
    run.py          installs the tool and runs the experiments
    results/
      <experiment>/cbom.json
    work/           downloads, builds and logs (not committed)
```

Every tool follows the same rules:

- The script is `run.py`, with the commands `all`, `setup` and `experiments` (DynamicCBOM adds `coverage`).
- Everything the script installs goes into `work/`, and nothing is written into the Vanetza source tree.
- Each experiment writes its CBOM to `results/<experiment>/cbom.json`. Some tools add more files next to it.
- Versions are pinned or recorded, and no passwords or tokens are stored.

## Installation and run script

Each tool's script takes care of the installation and of running the experiments.

```bash
cd cbom/<tool>
chmod +x run.py
INSTALL_DEPS=1 ./run.py              # install everything, then run all experiments
./run.py setup                       # install only
./run.py experiments                 # experiments only
```

`INSTALL_DEPS=1` installs the missing system packages with `apt`:

| Tool | Packages installed by `INSTALL_DEPS=1` | Must already be installed |
|---|---|---|
| sonar-cryptography | git, unzip, openjdk-21-jdk, maven, libssl-dev, libcrypto++-dev | Docker with the Compose plugin |
| crypto-finder | git, make, golang-go | nothing |
| DynamicCBOM | git, make, cmake, build-essential, bpftrace, python3-venv, libssl-dev, libcrypto++-dev, libboost-dev, libboost-date-time-dev, libboost-program-options-dev, libgeographiclib-dev | Python 3.12 or newer, OpenSSL 3, `sudo` rights |

`ONLY=<experiment>,<experiment>` runs a subset of the experiments, and `NO_COLOR=1` gives plain output.

## Implemented tools

Two source analysis tools and one run-time tool are implemented so far.

### sonar-cryptography

#### What the script does

`cbom/sonar-cryptography/run.py`:

1. Checks the prerequisites and optionally installs the missing packages.
2. Clones the plugin, fetches pull request #377 (C/C++ support) and checks out a pinned commit.
3. Builds the plugin with Maven.
4. Starts SonarQube with Docker Compose and waits until it is ready.
5. Downloads the SonarScanner CLI for the machine's CPU.
6. Creates a C/C++ quality profile with the rule `sonar-cpp-crypto:Inventory`.
7. Runs each experiment and saves its `cbom.json`, the scanner settings and the scanner log.
8. Prints the evidence found by each experiment (component, file, line) and writes `results/evidence.csv` and
   `results/comparison.md`.

#### Why this tool

- It is open source and developed in the CBOMkit project.
- It produces standard CycloneDX CBOMs with file and line evidence.
- Its C/C++ support (pull request #377) targets the kind of system used in this benchmark.

#### Experiments and why

The tool analyses C/C++ through a preprocessor, so the result can depend on the defines. All three experiments
scan the same files and change only the defines.

| Experiment | Files scanned | Defines | Why |
|---|---|---|---|
| E1-baseline | `vanetza/security`, `tools/certify` | OpenSSL, Crypto++, `OPENSSL_API_COMPAT 0x10101000L` | The reference result with a realistic build configuration (OpenSSL 1.1.1, as in the Docker image). |
| E2-legacy | same | OpenSSL, Crypto++, `OPENSSL_API_COMPAT 0x10000000L` | Does `OPENSSL_API_COMPAT` (OpenSSL 1.0 versus 1.1 code paths) change the CBOM? |
| E3-sanity-defines | same | Crypto++, `0x10101000L` (no OpenSSL define) | Sanity check: do the defines change what is analysed? Only `sha.cpp` should differ from E1. |

#### Sources

- sonar-cryptography: <https://github.com/cbomkit/sonar-cryptography> (C/C++ support: pull request #377)
- SonarQube Community Build, started with Docker Compose from the plugin repository: <https://hub.docker.com/_/sonarqube> ([docs](https://docs.sonarsource.com/sonarqube-community-build))
- SonarScanner CLI 8.5.0.16571, from `binaries.sonarsource.com`
- CycloneDX CBOM: <https://cyclonedx.org/capabilities/cbom/>

### crypto-finder

#### What the script does

`cbom/crypto-finder/run.py`:

1. Checks the prerequisites (git, make, Go 1.21 or newer) and optionally installs the missing packages.
2. Clones the open-crypto-rules repository.
3. Clones crypto-finder and builds it with `make build`. An older Go downloads the Go 1.26 toolchain it needs.
4. Downloads the OpenGrep 1.22.0 binary for the machine's CPU.
5. Copies the scanned folders into `work/input/`.
6. For each experiment, runs `crypto-finder scan` (raw findings in `findings.json`), then `crypto-finder convert`
   (the CycloneDX `cbom.json`).
7. Prints the findings of each experiment (rule, file, line) and writes `results/findings.csv`,
   `results/comparison.md` and `results/versions.txt` (tool, rules and OpenGrep versions).

By default the open-crypto-rules are used offline and no account is needed. With a SCANOSS API key, the remote
ruleset is used instead and the results go to `results-remote/`:

```bash
SCANOSS_API_KEY=<key> ./run.py       # or: ./run.py --api-key <key>
```

#### Why this tool

- It is open source and made by SCANOSS, and its output is a CycloneDX CBOM.
- It works by pattern matching (OpenGrep rules), not by building the code, so it needs no build configuration. It
  complements sonar-cryptography, which needs a preprocessor setup.
- Its offline rules are public, so every result can be reproduced without an API key.

#### Limits to keep in mind

- OpenGrep has no preprocessor. It reads every `#if` branch, including `#if 0`, so there are no defines
  experiments.
- The offline C rules cover OpenSSL and NSS. There are no rules for Crypto++.
- `convert` only keeps assets with complete metadata, so the CBOM can have fewer entries than the raw findings.
  Both are saved and compared.

#### Experiments and why

All experiments scan the same files as sonar-cryptography and use `--no-dedup`, which keeps every match instead of
one per line. They change one setting each.

| Experiment | Extra flag | Why |
|---|---|---|
| E1-baseline | none | The reference result. |
| E2-no-default-exclusions | `--no-default-exclusions` | The tool skips some folders by default (vendor, build output, generated code). Do these exclusions hide findings in the scanned folders? |
| E3-include-tests | `--include-tests` | Test sources are skipped by default (`tests/` folders and files such as `test_*.cpp` and `*_test.cpp`). Do they add findings? |

#### Sources

- crypto-finder: <https://github.com/scanoss/crypto-finder>
- open-crypto-rules: <https://github.com/scanoss/open-crypto-rules>
- OpenGrep 1.22.0: <https://github.com/opengrep/opengrep/releases/tag/v1.22.0>
- CycloneDX CBOM: <https://cyclonedx.org/capabilities/cbom/>

### DynamicCBOM

#### What the script does

`cbom/dynamic-cbom/run.py`:

1. Checks the prerequisites (Python 3.12 or newer, OpenSSL 3, build tools, bpftrace) and optionally installs the
   missing packages.
2. Clones DynamicCBOM, installs it in a Python virtual environment and builds its bpftrace probe script.
3. Builds Vanetza from a copy of the source tree (see below): `certify` and the 25 security unit tests.
4. Asks for the `sudo` password once, because eBPF tracing needs root.
5. Runs each experiment. Every program is traced on its own: `dynamic-cbom run-new-target` starts it under bpftrace
   and records the OpenSSL calls the probes see. The traces are then converted by `dynamic-cbom parse-log` into a
   CycloneDX 1.6 `cbom.json`.
6. Measures how much of the scoped source the same programs execute (see Coverage below).
7. Prints the components found by each experiment and writes `results/components.csv`, `results/comparison.md`
   and `results/versions.txt`.

Besides `cbom.json`, each experiment folder keeps the raw `trace.log` and one log per program.
`./run.py coverage` runs only the coverage step. It needs no `sudo`.

#### How it works

DynamicCBOM attaches bpftrace uprobes to functions of `libcrypto` (the OpenSSL library) while the program runs. It
records which algorithms are fetched, and for some calls the key size. A set of regular-expression rules
(`cbom_rules.yaml`) then classifies each algorithm name into a primitive (hash, signature, rng, and so on).

#### Why this tool

- It is open source (MIT), published by the SEG-UNIBE group on GitHub. Its output is a CycloneDX CBOM.
- It needs no source code and no change to the program, so it complements the source analysis tools: it sees what
  actually executes, not what the code could do.
- It is the only run-time CBOM generator included in the benchmark so far.

#### How Vanetza is built for this tool

- The build uses a copy of the source tree in `work/vanetza-src`; the original is never modified.
- The line `add_subdirectory(tools/socktap)` is removed from the copy. Socktap is out of scope and needs libraries
  (Zenoh, Fast-DDS and others) that are not relevant here.
- `VANETZA_WITH_OPENSSL=ON`. By default Vanetza uses only Crypto++, which this tool cannot see. With both backends
  compiled, OpenSSL is the default one.
- GoogleTest 1.10.0, which Vanetza downloads, does not compile with a current GCC. The build adds
  `-include cstdint`, which fixes it without changing any source file.
- DynamicCBOM would download its own bpftrace binary (version 0.24.1, a single file that does not say which CPU it
  is for). The script uses the bpftrace from `apt`, which matches the machine.
- With that bpftrace (0.25.0), DynamicCBOM's combined probe script aborts while compiling. The file `tls.bt` is the
  cause, so the script builds the probe script without it. Vanetza uses no TLS, so those probes could not fire.

#### Experiments and why

| Experiment | What is traced | Why |
|---|---|---|
| E0-sanity | DynamicCBOM's own OpenSSL test program | Checks that the probes work on this machine. The script stops if nothing is recorded. |
| E1-security-tests | The 25 unit tests of `vanetza/security`, each traced separately | The project's own tests, run unchanged. Only a few of them call a crypto backend. |
| E2-certify | Nine `certify` commands: three keys, public key extraction, a root, an authorization authority and a ticket certificate, extraction from a certificate, and showing a certificate | Exercises the certificate tool. These commands were chosen for this benchmark; they are not part of Vanetza's tests. |
| E3-combined | The traces of E1 and E2 merged | Everything the run-time tracing saw. |

#### Coverage of the scoped source

A run-time tool can only report code that runs. To know how much of the scoped source the experiments reach, the script
builds Vanetza a second time with `gcc --coverage` and no optimisation (`work/vanetza-build-coverage`), runs the same
programs without tracing, and reports the result with `gcovr`.

- The measured code is `vanetza/security` and `tools/certify`. The test sources in `vanetza/security/tests` are not
  measured, because they are what does the executing.
- It is reported separately for E1, E2 and E3 (both merged): lines, branches and functions per file. Branch counts
  leave out exception-handling paths.
- A separate table lists the files that include OpenSSL or Crypto++ headers, which is where the library calls are
  written.
- Files: `results/coverage/summary.md`, `files.csv`, and per experiment `coverage.txt` (with the lines that never ran)
  and `html/index.html`.

#### Limits to keep in mind

- The probes cover the high-level OpenSSL functions (`EVP_*_fetch`, `EVP_PKEY_*_init`, `EVP_PKEY_CTX_new` and a few
  others). Vanetza's OpenSSL backend calls low-level functions (`SHA256_Init`, `ECDSA_do_sign`, `EC_KEY_*`), which
  the probes do not hook.
- Only `libcrypto` is traced. Crypto++ code and statically linked libraries are not seen, and four of the six
  `certify` commands use Crypto++ only.
- The CBOM has no source locations. It names algorithms, not the places in the code that use them.
- The conversion classifies by algorithm name with rules that do not stop at the first match, so one event can
  appear as several components (for example `CTR-DRBG` as both `rng` and `stream-cipher`).
- Only code that runs is reported. The coverage tables give the upper limit of what the experiments can find.
- In this environment (aarch64, Ubuntu 26.04), five test cases in two of the 25 test programs fail
  (`SecuredMessage` and `SecurityEntity`). They fail the same way in the normal and in the coverage build, so the
  failure is not caused by the instrumentation. The script keeps going when a program fails, and the failing cases stop early.
- bpftrace runs the traced program as root, so the script needs `sudo` and the paths must not contain spaces.

#### Sources

- DynamicCBOM: <https://github.com/SEG-UNIBE/DynamicCBOM>
- bpftrace: <https://github.com/bpftrace/bpftrace>
- gcovr: <https://gcovr.com>
- CycloneDX CBOM: <https://cyclonedx.org/capabilities/cbom/>