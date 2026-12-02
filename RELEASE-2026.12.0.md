# 2026.12.0 Release Notes

2026.12.0 adds LMS verification for the SHA-256/192 parameter sets, tightens key and signature checks in HSS, LMS, ML-KEM, X-Wing, Ed25519, DSA and ElGamal, and fixes several build issues.

* **HSS** - `HSSVerifier` now rejects a public key whose level count differs from the verifier's configured level count. Previously the level count in the key was not read. See GHSA-6qf9-4jf4-4hpg.
* **LMS** - `LMSVerifier` and `LMSPublicKey` now support the 20 SHA-256/192 LMS and LM-OTS parameter pairs of RFC 9858, checked against NIST ACVP vectors. This release supports verification only for these sets: signing and key generation for them do not compile (#164). The verifier now rejects a public key whose LMS or LM-OTS typecode does not match its parameter set. Previously a key of the right length that named another parameter set was accepted (#162).
* **ML-KEM** - Importing a decapsulation key now runs the FIPS 203 Section 7.3 hash check. If the stored hash differs from the hash of the embedded encapsulation key, `SetPrivateKey` and `BERDecode` throw `InvalidArgument` and leave the existing key unchanged. `Validate` checks the hash from level 1. `Decapsulate` throws `InvalidArgument` if no private key has been set (#161). `SetPublicKey` and the public `BERDecode` run the FIPS 203 Section 7.2 modulus check and throw `InvalidArgument` if it fails; previously the check ran in `Encapsulate` only (#163).
* **X-Wing** - Decapsulating a small-order X25519 share now computes X25519 unconditionally, as the X-Wing draft specifies, so the share contributes 32 zero bytes to the combiner. Previously the combiner hashed uninitialised bytes (#157). Default-constructed `XWingPrivateKey` and `XWingPublicKey` objects now have zeroed key buffers (#160). `Decapsulate` throws `InvalidArgument` if no private key has been set (#161).
* **Ed25519** - The verifier now rejects small-order public keys, with either sign bit (#151). Signatures must be exactly 64 bytes: `VerifyStream` previously read 64 bytes regardless of the supplied length. Null signatures are rejected, and restarting the accumulator discards the previous signature (#158).
* **DSA** - `DSAConvertSignatureFormat` now returns `0` and leaves the destination buffer untouched if a P1363 length is empty or odd, either component is negative or too wide for the target format, or the output does not fit. Previously it could truncate `r` or `s`, or write a partial encoding into a short buffer. Check the return value before using the buffer (#159).
* **ElGamal** - Encryption now throws `InvalidArgument` for a message longer than `FixedMaxPlaintextLength()`. Previously such a message could produce a ciphertext that does not decrypt, or cause an out-of-bounds write. A modulus shorter than three bytes is rejected as well (#152). See GHSA-9h6m-rc67-h3j9.
* **BLAKE2** - Digest sizes above the maximum are now bounded before the conversion to int (#148).
* **CMake** - The XLC `-O2` workaround now finds `sm3.cpp` and no longer passes a stray argument to the Donna sources (#156). `CMakePresets.json` declares CMake 3.25, which its schema version needs; the library itself still configures with CMake 3.20 (#153).
* **Removed scripts** - `GNUmakefile-cross`, `TestScripts/configure.sh` and the Android, iOS and setenv scripts are removed. They were never ported to the `src/` and `include/cryptopp/` layout. Android builds use the CMake presets (#154).
* **Tests** - The HSS and ML-DSA allocation recovery tests now run under GCC LTO. Both could be reported as skipped in 2026.11.1 (#146).

**Compatibility:** Binary compatible with 2026.11.1, checked on x86-64 Linux. The SONAME remains `libcryptopp.so.9`.

* Rebuild applications to pick up the Ed25519 and X-Wing changes: the Ed25519 verifier's `InputSignature` and `Restart` and the X-Wing key default constructors are defined in the headers.
* Code that defines its own LMS parameter struct and uses it with `LMSSigner` or `LMSPrivateKey` must add `CRYPTOPP_CONSTANT(SIGNING_SUPPORTED = 1)` to the struct.
* X-Wing decapsulation performs one extra SHA3-256 over the ML-KEM encapsulation key per call.
