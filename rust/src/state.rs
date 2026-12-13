//! Serialization of the complete client state to one byte blob.
//!
//! Layout: `MAGIC || version (u8) || PersistedClient (MLS TLS encoding)`.
//! The blob contains private keys. Apps must store it encrypted at rest.

use mls_rs_codec::{MlsDecode, MlsEncode, MlsSize};
use mls_rs_core::key_package::KeyPackageData;
use zeroize::Zeroizing;

use crate::error::MlsError;
use crate::storage::{Store, StoredEpoch, StoredGroup};

const MAGIC: &[u8; 5] = b"RNMLS";
const VERSION: u8 = 1;

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedClient {
    pub cipher_suite: u16,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub identity: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub signature_public_key: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub signature_secret_key: Vec<u8>,
    pub max_epoch_retention: u32,
    pub use_ratchet_tree_extension: bool,
    pub key_package_lifetime_seconds: u64,
    pub groups: Vec<PersistedGroup>,
    pub key_packages: Vec<PersistedKeyPackage>,
}

impl Drop for PersistedClient {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.signature_secret_key);
    }
}

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedGroup {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub id: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub state: Vec<u8>,
    pub epochs: Vec<StoredEpoch>,
}

impl Drop for PersistedGroup {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.state);
    }
}

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedKeyPackage {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub id: Vec<u8>,
    pub data: KeyPackageData,
}

/// Settings that are fixed when a client is created and survive restore.
#[derive(Clone, Copy)]
pub(crate) struct Settings {
    pub max_epoch_retention: u32,
    pub use_ratchet_tree_extension: bool,
    pub key_package_lifetime_seconds: u64,
}

pub(crate) struct ClientSecrets {
    pub cipher_suite: u16,
    pub identity: Vec<u8>,
    pub signature_public_key: Vec<u8>,
    pub signature_secret_key: Zeroizing<Vec<u8>>,
}

pub(crate) fn encode(
    secrets: &ClientSecrets,
    settings: Settings,
    store: &Store,
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let persisted = PersistedClient {
        cipher_suite: secrets.cipher_suite,
        identity: secrets.identity.clone(),
        signature_public_key: secrets.signature_public_key.clone(),
        signature_secret_key: secrets.signature_secret_key.to_vec(),
        max_epoch_retention: settings.max_epoch_retention,
        use_ratchet_tree_extension: settings.use_ratchet_tree_extension,
        key_package_lifetime_seconds: settings.key_package_lifetime_seconds,
        groups: store
            .groups
            .iter()
            .map(|(id, group)| PersistedGroup {
                id: id.clone(),
                state: group.state.to_vec(),
                epochs: group.epochs.clone(),
            })
            .collect(),
        key_packages: store
            .key_packages
            .iter()
            .map(|(id, data)| PersistedKeyPackage {
                id: id.clone(),
                data: data.clone(),
            })
            .collect(),
    };

    let mut out = Zeroizing::new(Vec::with_capacity(
        MAGIC.len() + 1 + persisted.mls_encoded_len(),
    ));
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    persisted.mls_encode(&mut out)?;
    Ok(out)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<(ClientSecrets, Settings, Store), MlsError> {
    let rest = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| MlsError::invalid_state("not a react-native-mls client state"))?;
    let (&version, mut rest) = rest
        .split_first()
        .ok_or_else(|| MlsError::invalid_state("truncated client state"))?;
    if version != VERSION {
        return Err(MlsError::invalid_state(format!(
            "unsupported client state version {version}"
        )));
    }

    let mut persisted = PersistedClient::mls_decode(&mut rest)
        .map_err(|e| MlsError::invalid_state(e.to_string()))?;
    if !rest.is_empty() {
        return Err(MlsError::invalid_state("trailing bytes after client state"));
    }

    let settings = Settings {
        max_epoch_retention: persisted.max_epoch_retention,
        use_ratchet_tree_extension: persisted.use_ratchet_tree_extension,
        key_package_lifetime_seconds: persisted.key_package_lifetime_seconds,
    };

    let mut store = Store::new(settings.max_epoch_retention as usize);
    for mut group in persisted.groups.drain(..) {
        store.groups.insert(
            std::mem::take(&mut group.id),
            StoredGroup {
                state: Zeroizing::new(std::mem::take(&mut group.state)),
                epochs: std::mem::take(&mut group.epochs),
            },
        );
    }
    for kp in persisted.key_packages.drain(..) {
        store.key_packages.insert(kp.id, kp.data);
    }

    let secrets = ClientSecrets {
        cipher_suite: persisted.cipher_suite,
        identity: std::mem::take(&mut persisted.identity),
        signature_public_key: std::mem::take(&mut persisted.signature_public_key),
        signature_secret_key: Zeroizing::new(std::mem::take(&mut persisted.signature_secret_key)),
    };

    Ok((secrets, settings, store))
}
