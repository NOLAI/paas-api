//! What a client and two transcryptors do with the messages, with nothing exchanged but JSON.

use libpep::client::Distributed;
use libpep::data::batch::EncryptedBatch;
use libpep::data::json::{EncryptedPepJsonValue, PepJsonBuilder};
use libpep::factors::{PseudonymizationSecret, RekeyingSecret};
use libpep::keys::distribution::make_distributed_global_keys;
use libpep::keys::{RekeyPublicKey, SessionPublicKeys};
use libpep::prelude::*;
use paas_api::json_batch::JsonBatch;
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
    let batch = setup.sender.encrypt_batch(&records, rng).unwrap();
    let mut json = JsonBatch::encode(&batch).unwrap();
    assert_eq!(json.len().unwrap(), 5);
    for transcryptor in &setup.transcryptors {
        let request: TranscryptionBatchRequest<EncryptedPepJsonValue> =
            send(&TranscryptionBatchRequest {
                encrypted: json,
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
        let mut batch = request.encrypted.decode().unwrap();
        batch.transcrypt(&info, rng);
        let response: TranscryptionBatchResponse<EncryptedPepJsonValue> =
            send(&TranscryptionBatchResponse {
                result: JsonBatch::encode(&batch).unwrap(),
            });
        json = response.result;
    }
    let batch = json.decode().unwrap();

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
        encrypted: JsonBatch::encode(&setup.sender.encrypt_batch(&pseudonyms, rng).unwrap())
            .unwrap(),
        domain_from,
        domain_to,
        session_from,
        session_to,
    })
    .unwrap();
    type Request = PseudonymizationBatchRequest<EncryptedPseudonym>;
    let decode = |request: &Value| {
        serde_json::from_str::<Request>(&request.to_string())
            .and_then(|request| request.encrypted.decode())
    };
    assert!(decode(&request).is_ok());
    request["encrypted"] = request["encrypted"]["items"].take();
    assert!(decode(&request).is_err());
}

/// Nothing changes for whoever reads or writes the batch in another way.
#[test]
fn json_batch_is_the_json_of_the_batch() {
    let setup = setup();
    let pseudonyms = [1, 2, 3].map(|_| Pseudonym::random(&mut rand::rng()));
    let batch = setup
        .sender
        .encrypt_batch(&pseudonyms, &mut rand::rng())
        .unwrap();
    let json = JsonBatch::encode(&batch).unwrap();
    assert_eq!(
        serde_json::to_value(&json).unwrap(),
        serde_json::to_value(&batch).unwrap()
    );
    let decoded = json.decode().unwrap();
    assert_eq!(decoded.as_items(), batch.as_items());
    assert_eq!(decoded.public_key(), batch.public_key());

    let empty: JsonBatch<EncryptedPseudonym> = serde_json::from_str(&format!(
        r#"{{"items":[],"public_key":{}}}"#,
        json!(batch.public_key())
    ))
    .unwrap();
    assert!(empty.is_empty().unwrap() && empty.decode().unwrap().is_empty());
}

/// Decoding checks the same as deserializing an `EncryptedBatch`.
#[test]
fn json_batch_rejects_invalid_items() {
    let decode = |items: Value, key: Value| {
        let json = json!({"items": items, "public_key": key}).to_string();
        serde_json::from_str::<JsonBatch<EncryptedPepJsonValue>>(&json)
            .and_then(|batch| batch.decode())
    };
    let setup = setup();
    let item = |value: Value| {
        let value = PepJsonBuilder::from_json(&value, &[]).unwrap().build();
        serde_json::to_value(setup.sender.encrypt(&value, &mut rand::rng())).unwrap()
    };
    let key = serde_json::to_value(setup.sender.keys().public()).unwrap();
    let (a, b) = (item(json!({"a": 1})), item(json!({"a": 2})));
    assert!(decode(json!([a, b]), key.clone()).is_ok());
    let other = item(json!({"a": 1, "b": 1}));
    assert!(decode(json!([a, other]), key.clone()).is_err(), "structure");
    let identity = json!({"pseudonym": key["pseudonym"], "attribute": "0".repeat(64)});
    assert!(decode(json!([a]), identity).is_err(), "identity as key");
    assert!(decode(json!([a, "x"]), key).is_err(), "not a ciphertext");
}
