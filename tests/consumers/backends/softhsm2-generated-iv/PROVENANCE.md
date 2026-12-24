# SoftHSM generated-IV patch provenance

`0001-simulate-aes-gcm-generated-iv.patch` applies to
[SoftHSMv2](https://github.com/softhsm/SoftHSMv2), tag `2.7.0`. It makes
`C_EncryptInit` generate the AES-GCM IV and write it to the caller's buffer, as
some HSMs do. `scripts/build-softhsm2-generated-iv.sh` downloads the source,
checks its SHA-256, applies the patch and builds the library.

The patch comes unchanged from
[pkcs11-check](https://github.com/mingulov/pkcs11-check), tag `v0.1.0`
(Apache-2.0, same author as this project). Its git blob is
`ec98a8c29a53d69354f0a4e6a51e06b89f5dcfe1`.

The upstream source is under its
[BSD-style two-clause license](https://github.com/softhsm/SoftHSMv2/blob/2.7.0/LICENSE),
reproduced here as [LICENSE-SoftHSM](LICENSE-SoftHSM). The patch and the library
are test material and are not part of any crate or release bundle.
