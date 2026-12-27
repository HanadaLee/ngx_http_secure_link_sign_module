# Changelog

## 1.1.0

- Add `secure_link_sign_public_key_cache` for per-worker LRU/TTL caching of variable public keys.
- Reject duplicate directive definitions consistently.

## 1.0.1

- Avoid copying null-terminated public key paths before opening files.

## 1.0.0

- Add public-key verification for RSA PKCS#1 v1.5, RSA-PSS, ECDSA and Ed25519.
- Support PEM files, inline PEM data and variables for public keys.
- Add signature encodings, time validation and optional `when` configuration.
- Add CloudFront and Google Media CDN signed URL examples.
