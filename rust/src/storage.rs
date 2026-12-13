//! In-process storage for group state and key packages.
//!
//! mls-rs writes group state and private key packages through storage
//! traits. This module implements those traits over one shared, in-memory
//! store, so that the whole client (signing key, key packages and every group)
//! can be exported as a single byte blob and handed to the app, which decides
//! where to keep it (Keychain / Keystore, MMKV, SQLite, a server backup, ...).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use mls_rs_codec::{MlsDecode, MlsEncode, MlsSize};
use mls_rs_core::group::{EpochRecord, GroupState, GroupStateStorage};
use mls_rs_core::key_package::{KeyPackageData, KeyPackageStorage};
use zeroize::Zeroizing;

use crate::error::StorageError;

#[derive(Clone, Default, MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct StoredEpoch {
    pub id: u64,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub data: Vec<u8>,
}

#[derive(Clone, Default)]
pub(crate) struct StoredGroup {
    pub state: Zeroizing<Vec<u8>>,
    /// Prior epochs, oldest first. Needed to decrypt messages that arrive
    /// after the group has moved to a newer epoch.
    pub epochs: Vec<StoredEpoch>,
}

pub(crate) struct Store {
    pub groups: BTreeMap<Vec<u8>, StoredGroup>,
    pub key_packages: BTreeMap<Vec<u8>, KeyPackageData>,
    pub max_epoch_retention: usize,
}

impl Store {
    pub fn new(max_epoch_retention: usize) -> Self {
        Self {
            groups: BTreeMap::new(),
            key_packages: BTreeMap::new(),
            max_epoch_retention,
        }
    }
}

impl Drop for StoredEpoch {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.data);
    }
}

/// Shared handle to the store. Cloned into every mls-rs config and group.
#[derive(Clone)]
pub(crate) struct SharedStore(Arc<Mutex<Store>>);

impl SharedStore {
    pub fn new(store: Store) -> Self {
        Self(Arc::new(Mutex::new(store)))
    }

    pub fn lock(&self) -> MutexGuard<'_, Store> {
        // A poisoned lock only means another thread panicked mid-operation;
        // the maps themselves are always left consistent.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl GroupStateStorage for SharedStore {
    type Error = StorageError;

    fn state(&self, group_id: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        Ok(self.lock().groups.get(group_id).map(|g| g.state.clone()))
    }

    fn epoch(
        &self,
        group_id: &[u8],
        epoch_id: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Self::Error> {
        Ok(self.lock().groups.get(group_id).and_then(|g| {
            g.epochs
                .iter()
                .find(|e| e.id == epoch_id)
                .map(|e| Zeroizing::new(e.data.clone()))
        }))
    }

    fn write(
        &mut self,
        state: GroupState,
        epoch_inserts: Vec<EpochRecord>,
        epoch_updates: Vec<EpochRecord>,
    ) -> Result<(), Self::Error> {
        let mut store = self.lock();
        let retention = store.max_epoch_retention;
        let group = store.groups.entry(state.id).or_default();
        group.state = state.data;

        for update in epoch_updates {
            let existing = group
                .epochs
                .iter_mut()
                .find(|e| e.id == update.id)
                .ok_or_else(|| StorageError(format!("epoch {} not found", update.id)))?;
            existing.data = update.data.to_vec();
        }

        for insert in epoch_inserts {
            group.epochs.push(StoredEpoch {
                id: insert.id,
                data: insert.data.to_vec(),
            });
        }

        group.epochs.sort_by_key(|e| e.id);
        if group.epochs.len() > retention {
            let excess = group.epochs.len() - retention;
            group.epochs.drain(..excess);
        }

        Ok(())
    }

    fn max_epoch_id(&self, group_id: &[u8]) -> Result<Option<u64>, Self::Error> {
        Ok(self
            .lock()
            .groups
            .get(group_id)
            .and_then(|g| g.epochs.last().map(|e| e.id)))
    }
}

impl KeyPackageStorage for SharedStore {
    type Error = StorageError;

    fn delete(&mut self, id: &[u8]) -> Result<(), Self::Error> {
        self.lock().key_packages.remove(id);
        Ok(())
    }

    fn insert(&mut self, id: Vec<u8>, pkg: KeyPackageData) -> Result<(), Self::Error> {
        self.lock().key_packages.insert(id, pkg);
        Ok(())
    }

    fn get(&self, id: &[u8]) -> Result<Option<KeyPackageData>, Self::Error> {
        Ok(self.lock().key_packages.get(id).cloned())
    }
}
