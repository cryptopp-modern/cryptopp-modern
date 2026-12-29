# 2026.12.1 Release Notes

2026.12.1 is a security release with two fixes: an identity check in Diffie-Hellman and ECDH with cofactor multiplication, and the GCM counter for one class of IVs. Both affect 2025.11.0 through 2026.12.0, and both were reported by [21HoKim](https://github.com/21HoKim).

* **Key agreement** - Diffie-Hellman and ECDH with cofactor multiplication now refuse a peer public key that gives the identity as the agreed element: `Agree` returns `false`. Previously a public key whose order divides the cofactor was accepted, and the agreed value did not depend on the private key. `ECDH<ECP>` and `ECDH<EC2N>` use cofactor multiplication by default. Curves with cofactor 1 are not affected; those include the NIST prime curves, secp256k1 and the Brainpool curves. The binary curves, secp112r2 and secp128r2 have a larger cofactor. ECIES with `CompatibleCofactorMultiplication` no longer decrypts a ciphertext built on such a key; ECIES and DLIES use no cofactor multiplication by default and are unchanged. See GHSA-qcc6-4gh5-mpph.
* **GCM** - An IV that is not 96 bits long, and whose initial counter block ends in `ffffffff`, no longer carries into the upper 96 bits of the counter on the first increment. SP 800-38D increments the low 32 bits only. The ciphertext for such an IV differed from other implementations, and the authentication tag did not show the difference. 96-bit IVs are unaffected.

**GCM compatibility warning**

Data encrypted by an earlier release with an affected IV will still pass authentication after upgrading, but will decrypt to incorrect plaintext. There is no fallback to the previous behaviour.

**Compatibility:** Binary compatible with 2026.12.0, checked on x86-64 Linux. The SONAME remains `libcryptopp.so.9`.

* The key agreement fix changes a header-defined template. Applications and dependent libraries must be rebuilt against the corrected headers. Updating the shared library alone is not sufficient.
* The GCM fix is in the compiled library. Dynamically linked applications need only the updated shared library. Statically linked applications must be relinked.
* With `NoCofactorMultiplication` this release changes nothing. That option relies on validation of the peer public key, which `Agree` performs unless the caller turns it off.
