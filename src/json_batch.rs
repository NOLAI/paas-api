use crate::transcrypt::PublicKeyOf;
use libpep::data::batch::EncryptedBatch;
use libpep::data::traits::{Encrypted, HasStructure};
use rayon::prelude::*;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use std::fmt::Debug;
use std::marker::PhantomData;

/// An [`EncryptedBatch`] in JSON, in which the items are not decoded yet.
///
/// Every ciphertext consists of group elements, and encoding and decoding those is expensive. Whoever
/// only passes a batch on, such as a client between two transcryptors, does not have to. The JSON is the
/// same as that of an [`EncryptedBatch`].
///
/// The contents are not checked before [`decode`](Self::decode).
pub struct JsonBatch<T> {
    json: Box<RawValue>,
    item: PhantomData<fn() -> T>,
}

/// The batch with every item still as JSON.
#[derive(Deserialize)]
struct Items<'a, K> {
    public_key: K,
    #[serde(borrow)]
    items: Vec<&'a RawValue>,
}

impl<T> JsonBatch<T> {
    /// The number of items in the batch.
    pub fn len(&self) -> Result<usize, serde_json::Error> {
        let batch: Items<&RawValue> = serde_json::from_str(self.json.get())?;
        Ok(batch.items.len())
    }

    /// Whether the batch has no items.
    pub fn is_empty(&self) -> Result<bool, serde_json::Error> {
        Ok(self.len()? == 0)
    }
}

impl<T> JsonBatch<T>
where
    T: Encrypted + HasStructure,
{
    /// Encode a batch, on multiple threads.
    pub fn encode(batch: &EncryptedBatch<T>) -> Result<Self, serde_json::Error>
    where
        T: Serialize,
        PublicKeyOf<T>: Serialize,
    {
        let items: Vec<String> = batch
            .as_items()
            .par_iter()
            .map(serde_json::to_string)
            .collect::<Result<_, _>>()?;
        let public_key = serde_json::to_string(batch.public_key())?;
        let json = format!(
            r#"{{"public_key":{public_key},"items":[{}]}}"#,
            items.join(",")
        );
        Ok(Self {
            json: RawValue::from_string(json)?,
            item: PhantomData,
        })
    }

    /// Decode the batch, on multiple threads. Fails if an item or the public key is invalid, or if the
    /// items do not all have the same structure.
    pub fn decode(&self) -> Result<EncryptedBatch<T>, serde_json::Error>
    where
        T: DeserializeOwned,
        PublicKeyOf<T>: DeserializeOwned,
    {
        let batch: Items<PublicKeyOf<T>> = serde_json::from_str(self.json.get())?;
        let items = batch
            .items
            .par_iter()
            .map(|item| serde_json::from_str(item.get()))
            .collect::<Result<_, _>>()?;
        EncryptedBatch::new(items, batch.public_key).map_err(serde_json::Error::custom)
    }
}

impl<T> Clone for JsonBatch<T> {
    fn clone(&self) -> Self {
        Self {
            json: self.json.clone(),
            item: PhantomData,
        }
    }
}

impl<T> Debug for JsonBatch<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JsonBatch({} bytes)", self.json.get().len())
    }
}

impl<T> Serialize for JsonBatch<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.json.serialize(serializer)
    }
}

impl<'de, T> Deserialize<'de> for JsonBatch<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self {
            json: Box::<RawValue>::deserialize(deserializer)?,
            item: PhantomData,
        })
    }
}
