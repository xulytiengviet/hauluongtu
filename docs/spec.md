# B27-PQC-128 / envelope v1
Research prototype, not production protocol. NIST FIPS 203 ML-KEM-512 (category 1), FIPS 204 ML-DSA-44 (category 2). HKDF-SHA256 and AES-256-GCM. No FIPS 140-3 validation.
DNA = SHA3-256(JSON UTF-8 array ["CVNSS-DNA-v1", codec version, SHA3-256 of converter bytes, Base27 of UTF-8 CVSS]). Original bytes are separately hashed and preserved inside AEAD; NFC is applied to codec input only. Hash is not secret; never derive keys from text.
Wire Base27 alphabet 0-9A-Q. Each 4-byte unsigned big-endian block becomes 7 digits; final 1/2/3 bytes become 2/4/6 digits. Reject overflows and noncanonical input. Trit mapping index d -> [floor(d/9)-1, floor(d/3)%3-1, d%3-1]. Ring108 CRT is research only; GF(27) differs from Z/27Z.
Envelope is a fixed ordered JSON array of version, profile, codec, codecHash, recipient, sender, kem, nonce, ciphertext, tag, signature. Binary fields base64 canonical. Header and transcript are domain separated; header is authenticated as AAD, signature covers header/ciphertext/tag. Keys from OpenSSL, ephemeral demo only. Trusted public keys must be provisioned externally.
Threat model: tampered wire, wrong keys, altered metadata. Not yet addressed: replay, key lifecycle, multi-user trust, side channels, secure deletion, supply-chain audit, ACVP, formal proofs. Private keys and secrets pass through temporary files; do not use for sensitive data. No TLWE security claim.
Roadmap: binary framing, Rust/WASM, interoperability, ACVP, independent cryptanalysis, FPGA/ESP32-S3. No proprietary converter redistribution.
References: https://csrc.nist.gov/pubs/fips/203/final ; https://csrc.nist.gov/pubs/fips/204/final .

## Đặc tả và chuẩn hóa 0.1.2
See [algorithm profile](algorithm.md) and [NIST compliance matrix](nist-compliance.md). No changes to wire v1 or cryptographic implementation in this documentation revision. Minimum fixed overhead 768+2420+12+16=3216 bytes (before framing, metadata and payload). Raw key sizes are distinct from PEM/DER.
