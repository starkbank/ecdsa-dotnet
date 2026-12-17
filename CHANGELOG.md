# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [2.0.0] - 2026-12-17
### Breaking
- Binary-breaking signatures: assemblies compiled against 1.x throw `MissingMethodException` until recompiled against 2.0.0. Source code compiles unchanged because every new parameter is optional
  - `Ecdsa.sign` and `Ecdsa.verify` gained an optional `hashfunc` parameter; when it is omitted the hash follows the key's curve (SHA-384 on secp384r1, SHA-256 otherwise)
  - `Signature` constructor gained an optional `recoveryId` parameter
  - `Signature.toDer`, `Signature.toBase64`, `Signature.fromDer` and `Signature.fromBase64` gained an optional boolean parameter (recovery id)
  - `CurveFp` constructor gained an optional `glvParams` parameter
- The assembly name is now `StarkBankEcdsa` (1.3.3 shipped `StarkbankEcdsa`) and `AssemblyVersion` moves from 1.0.0.0 to 2.0.0.0: recompile against 2.0.0. The package id is still `starkbank-ecdsa`
- The assembly is no longer strong-named; .NET Framework consumers that are themselves strong-named must reference it without a strong-name requirement

### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
- `Signature.recoveryId`, `PublicKey.fromCompressed`, `PublicKey.toCompressed`, `PrivateKey.fromString(byte[], CurveFp)` and `PublicKey.fromString(byte[], CurveFp, bool)`
- `PrivateKey(CurveFp, BigInteger?)`, `CurveFp.y`, `Curves.add` and `Curves.getByOid`
- `CurveFp.NBitLength`, `CurveFp.glvParams` and the `GLVParams` type

### Changed
- Target frameworks are now netstandard2.0 and net10.0. netstandard1.3, net40 and net452 were dropped in #30, and netstandard2.1 (shipped in 1.3.3) is no longer a separate asset: net10.0 gets the net10.0 build, and netstandard2.1 consumers resolve the netstandard2.0 build
- Signatures are now non-deterministic (hedged RFC 6979: fresh random entropy is mixed into the deterministic nonce) and low-S normalized (`s` is replaced by `n - s` when `s > n/2`). Signing the same message with the same key no longer returns the same signature, so do not compare or cache signatures expecting equality; verification is unaffected
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default
- `Ecdsa.verify` returns false for a public key whose point is not on its curve
- An unsupported `hashfunc` throws `ArgumentException`

### Fixed
- Private key DER now wraps the public point in a BIT STRING, as OpenSSL does

## [1.3.3] - 2021-11-09
### Fixed
- point at infinity verification in signature and public key

## [1.3.2] - 2021-11-04
### Fixed
- Signature r and s range check

## [1.3.1] - 2021-04-06
### Fixed
- swapped hex names (hex129, hex160, hex128) in der utils

## [1.3.0] - 2021-01-26
### Added
- assembly signing configs

## [1.2.1] - 2020-09-27
### Fixed
- short circuit logic

## [1.2.0] - 2020-06-23
### Added 
- support for netstandard1.3, net40, and net452

## [1.1.0] - 2020-05-12
### Added
- .NET Standard 2.0 compatibility

## [1.0.0] - 2020-04-14
### Added
- first official version