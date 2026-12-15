//! What a client and two transcryptors do with the messages, with nothing exchanged but JSON.

use libpep::client::Distributed;
use libpep::data::batch::EncryptedBatch;
use libpep::data::json::{EncryptedPepJsonValue, PepJsonBuilder};
use libpep::factors::{PseudonymizationSecret, RekeyingSecret};
use libpep::keys::distribution::make_distributed_global_keys;
use libpep::keys::{RekeyPublicKey, SessionPublicKeys};
use libpep::prelude::*;
use paas_api::status::VersionInfo;
use paas_api::transcrypt::*;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

fn send<T: Serialize, U: DeserializeOwned>(message: &T) -> U {
    serde_json::from_str(&serde_json::to_string(message).unwrap()).unwrap()
}

struct Setup {
    transcryptors: Vec<DistributedTranscryptor>,
    sender: Client,
    receiver: Client,
}

fn domains() -> (PseudonymizationDomain, PseudonymizationDomain) {
    ("domain-a".into(), "domain-b".into())
}

fn sessions() -> (EncryptionContext, EncryptionContext) {
    ("session-a".into(), "session-b".into())
}

fn setup() -> Setup {
    let (_, blinded, factors) = make_distributed_global_keys(2, &mut rand::rng());
    let transcryptors: Vec<_> = factors
        .into_iter()
        .enumerate()
        .map(|(i, factor)| {
            DistributedTranscryptor::new(
                PseudonymizationSecret::from(format!("pseudonymization {i}").into_bytes()),
                RekeyingSecret::from(format!("rekeying {i}").into_bytes()),
                factor,
            )
        })
        .collect();
    let client = |session: &EncryptionContext| {
        let shares: Vec<_> = transcryptors
            .iter()
            .map(|t| t.session_key_shares(session))
            .collect();
        Client::from_shares(blinded, &shares)
    };
    let (from, to) = sessions();
    Setup {
        sender: client(&from),
        receiver: client(&to),
        transcryptors,
    }
}

/// The pseudonym of `user` in domain b, computed from the factors.
fn expected(setup: &Setup, user: &Pseudonym) -> String {
    let ((a, b), (from, to)) = (domains(), sessions());
    setup
        .transcryptors
        .iter()
        .fold(*user.value(), |point, t| {
            t.transcryption_info(&a, &b, &from, &to)
                .pseudonym
                .s
                .scalar()
                * point
        })
        .to_hex()
}

#[test]
fn batch_of_json_through_two_transcryptors() {
    let setup = setup();
    let rng = &mut rand::rng();
    let users: Vec<Pseudonym> = (0..5).map(|_| Pseudonym::random(rng)).collect();
    let records: Vec<_> = users
        .iter()
        .enumerate()
        .map(|(n, user)| {
            PepJsonBuilder::from_json(&json!({ "n": n }), &[])
                .unwrap()
                .pseudonym_hex("user", &user.to_hex())
                .unwrap()
                .build()
        })
        .collect();

    let ((domain_from, domain_to), (session_from, session_to)) = (domains(), sessions());
    let mut batch = setup.sender.encrypt_batch(&records, rng).unwrap();
    for transcryptor in &setup.transcryptors {
        let mut request: TranscryptionBatchRequest<EncryptedPepJsonValue> =
            send(&TranscryptionBatchRequest {
                encrypted: batch,
                domain_from: domain_from.clone(),
                domain_to: domain_to.clone(),
                session_from: session_from.clone(),
                session_to: session_to.clone(),
            });
        let info = transcryptor.transcryption_info(
            &request.domain_from,
            &request.domain_to,
            &request.session_from,
            &request.session_to,
        );
        request.encrypted.transcrypt(&info, rng);
        let response: TranscryptionBatchResponse<EncryptedPepJsonValue> =
            send(&TranscryptionBatchResponse {
                result: request.encrypted,
            });
        batch = response.result;
    }

    assert_eq!(*batch.public_key(), setup.receiver.keys().public());
    let decrypted = setup.receiver.decrypt_batch(&batch).unwrap();
    let mut seen: Vec<_> = decrypted
        .iter()
        .map(|record| record.to_value().unwrap())
        .map(|v: Value| {
            (
                v["n"].as_u64().unwrap(),
                v["user"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    seen.sort();
    let wanted: Vec<_> = (0..)
        .zip(users.iter().map(|u| expected(&setup, u)))
        .collect();
    assert_eq!(seen, wanted);
}

#[test]
fn pseudonym_through_two_transcryptors() {
    let setup = setup();
    let rng = &mut rand::rng();
    let user = Pseudonym::random(rng);
    let ((domain_from, domain_to), (session_from, session_to)) = (domains(), sessions());

    let mut encrypted = setup.sender.encrypt(&user, rng);
    let mut public_key = setup.sender.keys().pseudonym.public;
    for transcryptor in &setup.transcryptors {
        let request: PseudonymizationRequest<EncryptedPseudonym> = send(&PseudonymizationRequest {
            encrypted,
            public_key,
            domain_from: domain_from.clone(),
            domain_to: domain_to.clone(),
            session_from: session_from.clone(),
            session_to: session_to.clone(),
        });
        let info = transcryptor.pseudonymization_info(
            &request.domain_from,
            &request.domain_to,
            &request.session_from,
            &request.session_to,
        );
        let response: PseudonymizationResponse<EncryptedPseudonym> =
            send(&PseudonymizationResponse {
                result: transcryptor.pseudonymize(
                    &request.encrypted,
                    &info,
                    &request.public_key,
                    rng,
                ),
                public_key: info.rekey_public_key(&request.public_key),
            });
        (encrypted, public_key) = (response.result, response.public_key);
    }
    assert_eq!(public_key, setup.receiver.keys().pseudonym.public);
    let decrypted = setup.receiver.decrypt(&encrypted);
    assert_eq!(decrypted.to_hex(), expected(&setup, &user));
}

/// The identity as public key would undo the rerandomization, which protects the receiver's
/// pseudonyms against a malicious sender.
#[test]
fn rejects_the_identity_as_public_key() {
    let setup = setup();
    let batch = setup
        .sender
        .encrypt_batch(&[Pseudonym::random(&mut rand::rng())], &mut rand::rng())
        .unwrap();
    let mut value = serde_json::to_value(&batch).unwrap();
    assert!(serde_json::from_value::<EncryptedBatch<EncryptedPseudonym>>(value.clone()).is_ok());
    value["public_key"] = json!("0".repeat(64));
    assert!(serde_json::from_value::<EncryptedBatch<EncryptedPseudonym>>(value).is_err());

    let mut keys = serde_json::to_value(setup.sender.keys().public()).unwrap();
    keys["attribute"] = json!("0".repeat(64));
    assert!(serde_json::from_value::<SessionPublicKeys>(keys).is_err());
}

/// Requests of older clients have no public key, and the factors are derived differently.
#[test]
fn is_incompatible_with_older_versions() {
    let older: VersionInfo = serde_json::from_value(
        json!({"protocol_version": "0.13.0", "min_supported_version": "0.9.0"}),
    )
    .unwrap();
    let current = VersionInfo::new();
    assert!(current.is_compatible_with(&VersionInfo::new()));
    assert!(!current.is_compatible_with(&older));
    assert!(!older.is_compatible_with(&current));

    let setup = setup();
    let rng = &mut rand::rng();
    let ((domain_from, domain_to), (session_from, session_to)) = (domains(), sessions());
    let pseudonyms = [Pseudonym::random(rng)];
    let mut request = serde_json::to_value(PseudonymizationBatchRequest {
        encrypted: setup.sender.encrypt_batch(&pseudonyms, rng).unwrap(),
        domain_from,
        domain_to,
        session_from,
        session_to,
    })
    .unwrap();
    type Request = PseudonymizationBatchRequest<EncryptedPseudonym>;
    assert!(serde_json::from_value::<Request>(request.clone()).is_ok());
    request["encrypted"] = request["encrypted"]["items"].take();
    assert!(serde_json::from_value::<Request>(request).is_err());
}
