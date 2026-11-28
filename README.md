# CBOM Benchmark for Vanetza

## Index

- [Objectives](#objectives)
- [What is Vanetza and why it was chosen](#what-is-vanetza-and-why-it-was-chosen)
- [Structure of the CBOM part](#structure-of-the-cbom-part)
- [Installation and run script](#installation-and-run-script)
- [Implemented tools](#implemented-tools)
  - [sonar-cryptography](#sonar-cryptography)
  - [crypto-finder](#crypto-finder)

## Objectives

The goal of this project is to benchmark different tools that analyse a software system and generate its
Cryptography Bill of Materials (CBOM). All tools are run on the same target, Vanetza, and their results are compared.

The benchmark covers four kinds of tools:

- **Source analysis tools**, which read the source code.
- **Binary analysis tools**, which inspect compiled programs and libraries.
- **Syscall interception tools**, which observe the program while it runs.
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

- The script is `run.py`, with the commands `all`, `setup` and `experiments`.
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

`ONLY=<experiment>,<experiment>` runs a subset of the experiments, and `NO_COLOR=1` gives plain output.

## Implemented tools

Two source analysis tools are implemented so far.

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
| E1-baseline | `vanetza/security`, `tools/certify`, `tools/socktap` | OpenSSL, Crypto++, `OPENSSL_API_COMPAT 0x10101000L` | The reference result with a realistic build configuration (OpenSSL 1.1.1, as in the Docker image). |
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