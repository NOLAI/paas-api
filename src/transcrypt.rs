//! Requests and responses for transcryption.
//!
//! A transcryptor rerandomizes everything it transcrypts, for which it needs the public key the data is
//! encrypted under. That is the session public key of the sender at first. Every transcryptor returns
//! the key for its result, to send along to the next one. Batches carry their key themselves; see
//! [`EncryptedBatch`](libpep::data::batch::EncryptedBatch).

use libpep::contexts::{EncryptionContext, PseudonymizationDomain};
use libpep::data::batch::EncryptedBatch;
use libpep::data::traits::{
    Encryptable, Encrypted, HasStructure, Pseudonymizable, Rekeyable, Transcryptable,
};
use serde::{Deserialize, Serialize};

/// The public key that data of type `T` is encrypted under: the pseudonym or the attribute session key,
/// or both for records and JSON.
pub type PublicKeyOf<T> = <<T as Encrypted>::UnencryptedType as Encryptable>::PublicKeyType;

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to transcrypt an encrypted pseudonym.
pub struct PseudonymizationRequest<T: Pseudonymizable> {
    /// The encrypted pseudonym.
    pub encrypted: T,
    /// The public key the pseudonym is encrypted under.
    pub public_key: PublicKeyOf<T>,
    /// The domain of the encrypted pseudonym.
    pub domain_from: PseudonymizationDomain,
    /// The domain to transcrypt the pseudonym to.
    pub domain_to: PseudonymizationDomain,
    /// The session the pseudonym was encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the pseudonym should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct PseudonymizationResponse<T: Pseudonymizable> {
    /// The transcrypted pseudonym.
    pub result: T,
    /// The public key the result is encrypted under.
    pub public_key: PublicKeyOf<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to transcrypt a batch of encrypted pseudonyms.
pub struct PseudonymizationBatchRequest<T: Pseudonymizable + HasStructure> {
    /// The encrypted pseudonyms, with the public key they are encrypted under.
    pub encrypted: EncryptedBatch<T>,
    /// The domain of the encrypted pseudonyms.
    pub domain_from: PseudonymizationDomain,
    /// The domain to transcrypt the pseudonyms to.
    pub domain_to: PseudonymizationDomain,
    /// The session the pseudonyms were encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the pseudonyms should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct PseudonymizationBatchResponse<T: Pseudonymizable + HasStructure> {
    /// The transcrypted pseudonyms, with the public key they are encrypted under.
    /// Watch out: the order may be randomly permuted to break linkability.
    pub result: EncryptedBatch<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to rekey an encrypted attribute.
pub struct RekeyRequest<T: Rekeyable> {
    /// The encrypted data.
    pub encrypted: T,
    /// The public key the data is encrypted under.
    pub public_key: PublicKeyOf<T>,
    /// The session the attribute was encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the attribute should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct RekeyResponse<T: Rekeyable> {
    /// The rekeyed attribute.
    pub result: T,
    /// The public key the result is encrypted under.
    pub public_key: PublicKeyOf<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to rekey a batch of encrypted attributes.
pub struct RekeyBatchRequest<T: Rekeyable + HasStructure> {
    /// The encrypted data, with the public key it is encrypted under.
    pub encrypted: EncryptedBatch<T>,
    /// The session the attributes were encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the attributes should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct RekeyBatchResponse<T: Rekeyable + HasStructure> {
    /// The rekeyed attributes, with the public key they are encrypted under.
    /// Watch out: the order may be randomly permuted to break linkability.
    pub result: EncryptedBatch<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to transcrypt encrypted data.
pub struct TranscryptionRequest<T: Transcryptable> {
    /// The encrypted data.
    pub encrypted: T,
    /// The public key the data is encrypted under.
    pub public_key: PublicKeyOf<T>,
    /// The domain of the encrypted pseudonyms.
    pub domain_from: PseudonymizationDomain,
    /// The domain to transcrypt the pseudonyms to.
    pub domain_to: PseudonymizationDomain,
    /// The session the messages were encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the messages should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct TranscryptionResponse<T: Transcryptable> {
    /// The transcrypted data.
    pub result: T,
    /// The public key the result is encrypted under.
    pub public_key: PublicKeyOf<T>,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
/// An API request to transcrypt a batch of encrypted data.
pub struct TranscryptionBatchRequest<T: Transcryptable + HasStructure> {
    /// The encrypted data, with the public key it is encrypted under.
    pub encrypted: EncryptedBatch<T>,
    /// The domain of the encrypted pseudonyms.
    pub domain_from: PseudonymizationDomain,
    /// The domain to transcrypt the pseudonyms to.
    pub domain_to: PseudonymizationDomain,
    /// The session the messages were encrypted in associated with this server.
    pub session_from: EncryptionContext,
    /// The session the messages should be decryptable in associated with this server.
    pub session_to: EncryptionContext,
}

#[derive(Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: Serialize, PublicKeyOf<T>: Serialize",
    deserialize = "T: Deserialize<'de>, PublicKeyOf<T>: Deserialize<'de>"
))]
pub struct TranscryptionBatchResponse<T: Transcryptable + HasStructure> {
    /// The transcrypted data, with the public key it is encrypted under.
    /// Watch out: the order may be randomly permuted to break linkability.
    pub result: EncryptedBatch<T>,
}
