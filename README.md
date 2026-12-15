# PAAS API
[![Crates.io](https://img.shields.io/crates/v/paas-api.svg)](https://crates.io/crates/paas-api)
[![Downloads](https://img.shields.io/crates/d/paas-api.svg)](https://crates.io/crates/paas-api)
[![License](https://img.shields.io/crates/l/paas-api.svg)](https://crates.io/crates/paas-api)
[![Documentation](https://docs.rs/paas-api/badge.svg)](https://docs.rs/paas-api)
[![Dependencies](https://deps.rs/repo/github/NOLAI/paas-api/status.svg)](https://deps.rs/repo/github/NOLAI/paas-api)

This project contains the API specification for PAAS, the PEP Authorisation API Service (or _Pseudonymization as a Service_).
It specifies interaction between [PAAS servers](https://github.com/NOLAI/paas-server) and [PAAS clients](https://github.com/NOLAI/paas-client-rs).

PAAS forms a REST API around [`libpep`](https://github.com/NOLAI/libpep) for homomorphic pseudonymization.
Using multiple PAAS transcryptors, it is possible to blindly convert encrypted pseudonyms, encrypted by clients, into different encrypted pseudonyms for different clients, in a distributed manner.
As long as 1 transcryptor is not compromised, the pseudonymization is secure, meaning that nobody can link pseudonyms of different clients together.

Each transcryptor is able to enforce access control policies, such as only allowing pseudonymization for certain domains or contexts.
This way, using PAAS, you can enforce central monitoring and control over unlinkable data processing in different domains or contexts.

## Compatibility

The version of this crate is the version of the protocol. Servers and clients refuse each other if they are not compatible.

Version 0.15 is not compatible with earlier versions:
- Data is sent with the public key it is encrypted under, because transcryptors rerandomize everything they transcrypt. Transcryptors return the key for their result, to pass on to the next one. A batch is the JSON of an `EncryptedBatch` of `libpep`, which contains its key. It is sent as a `JsonBatch`, so that a client can pass it from one transcryptor to the next without decoding it.
- Transcryptors derive other factors, so **pseudonyms change**. Pseudonyms that were stored with an earlier version have to be converted.
