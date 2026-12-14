//! UniFFI surface of `react-native-mls`.
//!
//! A thin, stable wrapper over [mls-rs](https://github.com/awslabs/mls-rs)
//! with a crypto provider chosen at build time: RustCrypto (the default) or
//! AWS-LC (the `aws-lc` feature). Everything crosses the FFI as
//! bytes (TLS-serialized MLS messages), so the JavaScript side never depends
//! on mls-rs types, and the security of the protocol comes from mls-rs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use mls_rs::client_builder::{
    BaseConfig, IntoConfigOutput, WithCryptoProvider, WithGroupStateStorage, WithIdentityProvider,
    WithKeyPackageRepo, WithMlsRules,
};
use mls_rs::group::{CommitEffect, ReceivedMessage};
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules};
use mls_rs::{CipherSuite, CipherSuiteProvider, CryptoProvider, ExtensionList, MlsMessage};
use zeroize::Zeroizing;

mod error;
mod state;
mod storage;

pub use error::MlsError;
use state::{ClientSecrets, Settings};
use storage::{SharedStore, Store};

uniffi::setup_scaffolding!();

#[cfg(all(feature = "rustcrypto", feature = "aws-lc"))]
compile_error!("enable only one crypto provider: `rustcrypto` or `aws-lc`");
#[cfg(not(any(feature = "rustcrypto", feature = "aws-lc")))]
compile_error!("enable a crypto provider: `rustcrypto` or `aws-lc`");

/// The crypto provider this build uses.
#[cfg(feature = "aws-lc")]
type Provider = mls_rs_crypto_awslc::AwsLcCryptoProvider;
#[cfg(not(feature = "aws-lc"))]
type Provider = mls_rs_crypto_rustcrypto::RustCryptoProvider;

/// Name of the crypto provider this build uses.
#[cfg(feature = "aws-lc")]
const CRYPTO_PROVIDER: &str = "aws-lc";
#[cfg(not(feature = "aws-lc"))]
const CRYPTO_PROVIDER: &str = "rustcrypto";

type Config = IntoConfigOutput<
    WithMlsRules<
        DefaultMlsRules,
        WithIdentityProvider<
            BasicIdentityProvider,
            WithCryptoProvider<
                Provider,
                WithKeyPackageRepo<SharedStore, WithGroupStateStorage<SharedStore, BaseConfig>>,
            >,
        >,
    >,
>;

/// MLS cipher suite identifiers (RFC 9420, section 17.1).
pub mod cipher_suites {
    /// MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
    pub const CURVE25519_AES128: u16 = 1;
    /// MLS_128_DHKEMP256_AES128GCM_SHA256_P256
    pub const P256_AES128: u16 = 2;
    /// MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
    pub const CURVE25519_CHACHA: u16 = 3;
    /// MLS_256_DHKEMP521_AES256GCM_SHA512_P521
    pub const P521_AES256: u16 = 5;
    /// MLS_256_DHKEMP384_AES256GCM_SHA384_P384
    pub const P384_AES256: u16 = 7;
}

/// Cipher suites supported by this build.
#[uniffi::export]
pub fn supported_cipher_suites() -> Vec<u16> {
    Provider::default()
        .supported_cipher_suites()
        .into_iter()
        .map(u16::from)
        .collect()
}

/// The crypto provider this native library was built with: "rustcrypto" or "aws-lc".
#[uniffi::export]
pub fn crypto_provider() -> String {
    CRYPTO_PROVIDER.to_string()
}

/// Version of this native library.
#[uniffi::export]
pub fn native_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Options used when creating a new client. They are stored in the client
/// state and restored with it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClientOptions {
    /// Number of past epochs to keep, so late messages can still be
    /// decrypted after the group moved on. Default 3.
    #[uniffi(default = 3)]
    pub max_epoch_retention: u32,
    /// Embed the ratchet tree in Welcome messages. When false, the ratchet
    /// tree returned with each commit must be delivered to new members out of
    /// band. Default true.
    #[uniffi(default = true)]
    pub use_ratchet_tree_extension: bool,
    /// Validity of generated key packages, in seconds. Default 90 days.
    #[uniffi(default = 7776000)]
    pub key_package_lifetime_seconds: u64,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            max_epoch_retention: 3,
            use_ratchet_tree_extension: true,
            key_package_lifetime_seconds: 90 * 24 * 60 * 60,
        }
    }
}

/// A member of a group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Member {
    /// Leaf index of the member. Stable for as long as the member stays in
    /// the group.
    pub index: u32,
    /// The identity from the member's basic credential.
    pub identity: Vec<u8>,
    /// The member's signature public key.
    pub signature_key: Vec<u8>,
}

/// The result of a commit created by this client.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CommitBundle {
    /// The commit, to be sent to all current group members.
    pub commit: Vec<u8>,
    /// The Welcome message for added members, if any were added.
    pub welcome: Option<Vec<u8>>,
    /// The ratchet tree, present when the ratchet tree extension is disabled
    /// and new members need it to join.
    pub ratchet_tree: Option<Vec<u8>>,
    /// The group's state after creating the commit (it is pending until
    /// merged). Save it before sending the commit.
    pub group_state: Vec<u8>,
}

/// An encrypted application message and the group state that produced it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EncryptOutput {
    /// The message to send to the group.
    pub ciphertext: Vec<u8>,
    /// The group's new state. Save it before sending `ciphertext`.
    pub group_state: Vec<u8>,
}

/// A processed incoming message and the group's new state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProcessOutput {
    pub message: ProcessedMessage,
    /// The group's new state. Save it together with what you keep from
    /// `message` (e.g. the decrypted text).
    pub group_state: Vec<u8>,
}

/// A proposal and the group's new state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProposalOutput {
    /// The proposal, to be sent to the group.
    pub proposal: Vec<u8>,
    pub group_state: Vec<u8>,
}

/// The result of merging this client's pending commit.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MergeOutput {
    /// The group's new epoch.
    pub epoch: u64,
    pub group_state: Vec<u8>,
}

/// A new key package and the client's new state (it holds the private part
/// of the key package).
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyPackageOutput {
    /// The key package, serialized as an MLS message.
    pub key_package: Vec<u8>,
    /// The client's state without groups (see `export_client_state`).
    pub client_state: Vec<u8>,
}

/// What a processed incoming message turned out to be.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ProcessedMessage {
    /// A decrypted application message.
    Application {
        sender: Member,
        data: Vec<u8>,
        authenticated_data: Vec<u8>,
    },
    /// A commit from another member was applied; the group is now at `epoch`.
    Commit {
        committer_index: u32,
        epoch: u64,
        /// True if this commit removed the local member from the group.
        removed_self: bool,
    },
    /// A proposal was received and cached; it takes effect with the next
    /// commit.
    Proposal { sender_index: Option<u32> },
    /// Any other valid message (Welcome, KeyPackage, GroupInfo) that carries
    /// nothing for this group.
    Other,
}

fn decode_message(bytes: &[u8]) -> Result<MlsMessage, MlsError> {
    MlsMessage::from_bytes(bytes)
        .map_err(|e| MlsError::invalid_input(format!("not a valid MLS message: {e}")))
}

fn member_from(member: mls_rs::group::Member) -> Member {
    let identity = member
        .signing_identity
        .credential
        .as_basic()
        .map(|c| c.identifier().to_vec())
        .unwrap_or_default();
    Member {
        index: member.index,
        identity,
        signature_key: member.signing_identity.signature_key.to_vec(),
    }
}

/// An MLS client: one identity on one device. Creates key packages, creates
/// and joins groups, and holds the state of all of them.
#[derive(uniffi::Object)]
pub struct MlsClient {
    inner: mls_rs::Client<Config>,
    store: SharedStore,
    secrets: ClientSecrets,
    settings: Settings,
    /// The group objects currently alive, by group id. Every handle to a
    /// group must share one object: two independent copies would advance
    /// their key ratchets separately and reuse message keys.
    live_groups: Mutex<HashMap<Vec<u8>, Weak<MlsGroup>>>,
}

impl MlsClient {
    fn build(secrets: ClientSecrets, settings: Settings, store: Store) -> Result<Self, MlsError> {
        let cipher_suite = CipherSuite::from(secrets.cipher_suite);
        let store = SharedStore::new(store);

        let signing_identity = SigningIdentity::new(
            BasicCredential::new(secrets.identity.clone()).into_credential(),
            secrets.signature_public_key.clone().into(),
        );

        let commit_options = CommitOptions::default()
            .with_ratchet_tree_extension(settings.use_ratchet_tree_extension)
            .with_single_welcome_message(true)
            .with_path_required(true);

        let inner = mls_rs::Client::builder()
            .group_state_storage(store.clone())
            .key_package_repo(store.clone())
            .crypto_provider(Provider::default())
            .identity_provider(BasicIdentityProvider::new())
            .mls_rules(DefaultMlsRules::new().with_commit_options(commit_options))
            .key_package_lifetime(Duration::from_secs(settings.key_package_lifetime_seconds))
            .signing_identity(
                signing_identity,
                secrets.signature_secret_key.to_vec().into(),
                cipher_suite,
            )
            .build();

        Ok(Self {
            inner,
            store,
            secrets,
            settings,
            live_groups: Mutex::new(HashMap::new()),
        })
    }

    fn live_groups(&self) -> MutexGuard<'_, HashMap<Vec<u8>, Weak<MlsGroup>>> {
        self.live_groups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The live object for a group, if one exists.
    fn live_group(&self, group_id: &[u8]) -> Option<Arc<MlsGroup>> {
        let mut live = self.live_groups();
        let group = live.get(group_id).and_then(Weak::upgrade);
        if group.is_none() {
            live.remove(group_id);
        }
        group
    }

    fn wrap_group(&self, mut group: mls_rs::Group<Config>) -> Result<Arc<MlsGroup>, MlsError> {
        group.write_to_storage()?;
        let id = group.group_id().to_vec();
        let mut live = self.live_groups();
        if live.get(&id).and_then(Weak::upgrade).is_some() {
            return Err(MlsError::invalid_state(
                "a group with this id is already loaded",
            ));
        }
        let group = Arc::new(MlsGroup {
            inner: Mutex::new(group),
            id: id.clone(),
            store: self.store.clone(),
            owner: self.secrets.signature_public_key.clone(),
        });
        live.insert(id, Arc::downgrade(&group));
        Ok(group)
    }

    fn client_state(&self) -> Result<Vec<u8>, MlsError> {
        let store = self.store.lock();
        state::encode(&self.secrets, self.settings, &store, false).map(|b| b.to_vec())
    }
}

#[uniffi::export]
impl MlsClient {
    /// Create a new client with a fresh signature key pair.
    ///
    /// `identity` is placed in the client's basic credential and is what
    /// other members see (a user id, a device id, ...). MLS does not check
    /// it: your app must check that a credential belongs to who it claims,
    /// for example against your server's directory.
    #[uniffi::constructor(default(options = None))]
    pub fn create(
        identity: Vec<u8>,
        cipher_suite: u16,
        options: Option<ClientOptions>,
    ) -> Result<Arc<Self>, MlsError> {
        if identity.is_empty() {
            return Err(MlsError::invalid_input("identity must not be empty"));
        }
        let options = options.unwrap_or_default();

        let provider = Provider::default()
            .cipher_suite_provider(CipherSuite::from(cipher_suite))
            .ok_or(MlsError::UnsupportedCipherSuite { cipher_suite })?;
        let (secret_key, public_key) =
            provider
                .signature_key_generate()
                .map_err(|e| MlsError::Protocol {
                    message: format!("signature key generation failed: {e:?}"),
                })?;

        let secrets = ClientSecrets {
            cipher_suite,
            identity,
            signature_public_key: public_key.to_vec(),
            signature_secret_key: Zeroizing::new(secret_key.to_vec()),
        };
        let settings = Settings {
            max_epoch_retention: options.max_epoch_retention,
            use_ratchet_tree_extension: options.use_ratchet_tree_extension,
            key_package_lifetime_seconds: options.key_package_lifetime_seconds,
        };
        let store = Store::new(settings.max_epoch_retention as usize);
        Self::build(secrets, settings, store).map(Arc::new)
    }

    /// Restore a client from bytes returned by [`MlsClient::export_state`].
    #[uniffi::constructor]
    pub fn restore(state: Vec<u8>) -> Result<Arc<Self>, MlsError> {
        let state = Zeroizing::new(state);
        let (secrets, settings, store) = state::decode(&state)?;
        if Provider::default()
            .cipher_suite_provider(CipherSuite::from(secrets.cipher_suite))
            .is_none()
        {
            return Err(MlsError::UnsupportedCipherSuite {
                cipher_suite: secrets.cipher_suite,
            });
        }
        Self::build(secrets, settings, store).map(Arc::new)
    }

    /// Serialize the complete client: signature key, unused key packages and
    /// every group. The bytes contain private keys: store them encrypted.
    ///
    /// Group operations change this state (even encrypting or decrypting a
    /// message advances key ratchets), so export and save it after each
    /// operation, before acting on its result.
    pub fn export_state(&self) -> Result<Vec<u8>, MlsError> {
        let store = self.store.lock();
        state::encode(&self.secrets, self.settings, &store, true).map(|bytes| bytes.to_vec())
    }

    /// Serialize the client without its groups: signature key, settings and
    /// unused key packages. For storing each group separately: save this,
    /// and each group's [`MlsGroup::export_state`]; restore with
    /// [`MlsClient::restore`] and [`MlsClient::import_group`]. It changes when
    /// key packages are generated or used to join a group.
    pub fn export_client_state(&self) -> Result<Vec<u8>, MlsError> {
        self.client_state()
    }

    /// Add a group saved with [`MlsGroup::export_state`] to this client and
    /// return it. The group must belong to this client and must not be
    /// loaded already; it replaces any stored state for the same group.
    pub fn import_group(&self, group_state: Vec<u8>) -> Result<Arc<MlsGroup>, MlsError> {
        let group_state = Zeroizing::new(group_state);
        let (owner, id, group) = state::decode_group(&group_state)?;
        if owner != self.secrets.signature_public_key {
            return Err(MlsError::invalid_state(
                "this group state belongs to another client",
            ));
        }
        if self.live_group(&id).is_some() {
            return Err(MlsError::invalid_state(
                "this group is already loaded; import groups before using them",
            ));
        }
        self.store.lock().groups.insert(id.clone(), group);
        let group = self.inner.load_group(&id)?;
        self.wrap_group(group)
    }

    /// The identity this client was created with.
    pub fn identity(&self) -> Vec<u8> {
        self.secrets.identity.clone()
    }

    /// This client's signature public key.
    pub fn signature_public_key(&self) -> Vec<u8> {
        self.secrets.signature_public_key.clone()
    }

    /// The cipher suite this client uses.
    pub fn cipher_suite(&self) -> u16 {
        self.secrets.cipher_suite
    }

    /// Generate a new key package, serialized as an MLS message. Publish it
    /// (e.g. to your server) so others can add this client to groups. Each
    /// key package should be used once; the private part is kept in the
    /// client state until it is used to join a group.
    pub fn generate_key_package(&self) -> Result<KeyPackageOutput, MlsError> {
        let message = self.inner.generate_key_package_message(
            ExtensionList::new(),
            ExtensionList::new(),
            None,
        )?;
        Ok(KeyPackageOutput {
            key_package: message.to_bytes()?,
            client_state: self.client_state()?,
        })
    }

    /// Number of generated key packages that have not been used yet.
    pub fn key_package_count(&self) -> u32 {
        self.store.lock().key_packages.len() as u32
    }

    /// Create a new group with this client as its only member. When
    /// `group_id` is omitted a random 32-byte id is generated.
    #[uniffi::method(default(group_id = None))]
    pub fn create_group(&self, group_id: Option<Vec<u8>>) -> Result<Arc<MlsGroup>, MlsError> {
        let group = match group_id {
            Some(id) if id.is_empty() => {
                return Err(MlsError::invalid_input("group id must not be empty"))
            }
            Some(id) => self.inner.create_group_with_id(
                id,
                ExtensionList::new(),
                ExtensionList::new(),
                None,
            )?,
            None => self
                .inner
                .create_group(ExtensionList::new(), ExtensionList::new(), None)?,
        };
        self.wrap_group(group)
    }

    /// Join a group from a Welcome message. `ratchet_tree` is only needed
    /// when the group does not use the ratchet tree extension.
    #[uniffi::method(default(ratchet_tree = None))]
    pub fn join_group(
        &self,
        welcome: Vec<u8>,
        ratchet_tree: Option<Vec<u8>>,
    ) -> Result<Arc<MlsGroup>, MlsError> {
        let welcome = decode_message(&welcome)?;
        let tree = ratchet_tree
            .as_deref()
            .map(mls_rs::group::ExportedTree::from_bytes)
            .transpose()
            .map_err(|e| MlsError::invalid_input(format!("invalid ratchet tree: {e}")))?;
        let (group, _info) = self.inner.join_group(tree, &welcome, None)?;
        self.wrap_group(group)
    }

    /// Load a group this client is a member of. Returns the same object as
    /// long as one is alive, so every handle shares one state.
    pub fn load_group(&self, group_id: Vec<u8>) -> Result<Arc<MlsGroup>, MlsError> {
        if let Some(group) = self.live_group(&group_id) {
            return Ok(group);
        }
        if !self.store.lock().groups.contains_key(&group_id) {
            return Err(MlsError::GroupNotFound);
        }
        let group = self.inner.load_group(&group_id)?;
        self.wrap_group(group)
    }

    /// Ids of all groups held by this client.
    pub fn group_ids(&self) -> Vec<Vec<u8>> {
        self.store.lock().groups.keys().cloned().collect()
    }

    /// Delete a group's state, for example after leaving or being removed.
    /// Returns false if the group was not found.
    pub fn delete_group(&self, group_id: Vec<u8>) -> bool {
        self.live_groups().remove(&group_id);
        self.store.lock().groups.remove(&group_id).is_some()
    }
}

/// A group this client is a member of. Every operation that changes state
/// writes it back to the client, so `MlsClient::export_state` always
/// reflects the latest state.
#[derive(uniffi::Object)]
pub struct MlsGroup {
    inner: Mutex<mls_rs::Group<Config>>,
    id: Vec<u8>,
    store: SharedStore,
    /// Signature public key of the owning client.
    owner: Vec<u8>,
}

impl MlsGroup {
    fn lock(&self) -> MutexGuard<'_, mls_rs::Group<Config>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Write the group to the client's store and return its blob. Called
    /// with the group locked, so the blob matches the operation just done.
    fn save(&self, group: &mut mls_rs::Group<Config>) -> Result<Vec<u8>, MlsError> {
        group.write_to_storage()?;
        let store = self.store.lock();
        let stored = store.groups.get(&self.id).ok_or(MlsError::GroupNotFound)?;
        Ok(state::encode_group(&self.owner, &self.id, stored)?.to_vec())
    }

    fn commit_bundle(
        output: mls_rs::group::CommitOutput,
        group_state: Vec<u8>,
    ) -> Result<CommitBundle, MlsError> {
        Ok(CommitBundle {
            commit: output.commit_message.to_bytes()?,
            welcome: output
                .welcome_messages
                .first()
                .map(|w| w.to_bytes())
                .transpose()?,
            ratchet_tree: output.ratchet_tree.map(|t| t.to_bytes()).transpose()?,
            group_state,
        })
    }
}

#[uniffi::export]
impl MlsGroup {
    /// The group id.
    pub fn group_id(&self) -> Vec<u8> {
        self.id.clone()
    }

    /// Serialize this group on its own, for storing each group separately
    /// (see [`MlsClient::export_client_state`]). Every operation that changes
    /// the group also returns this blob. It contains private keys: store it
    /// encrypted.
    pub fn export_state(&self) -> Result<Vec<u8>, MlsError> {
        let mut group = self.lock();
        self.save(&mut group)
    }

    /// The current epoch. It increases by one with every applied commit.
    pub fn epoch(&self) -> u64 {
        self.lock().current_epoch()
    }

    /// The local member's leaf index.
    pub fn own_index(&self) -> u32 {
        self.lock().current_member_index()
    }

    /// All current members.
    pub fn members(&self) -> Vec<Member> {
        self.lock()
            .roster()
            .members()
            .into_iter()
            .map(member_from)
            .collect()
    }

    /// Encrypt an application message for the group.
    #[uniffi::method(default(authenticated_data = None))]
    pub fn encrypt(
        &self,
        plaintext: Vec<u8>,
        authenticated_data: Option<Vec<u8>>,
    ) -> Result<EncryptOutput, MlsError> {
        let mut group = self.lock();
        let message = group
            .encrypt_application_message(&plaintext, authenticated_data.unwrap_or_default())?;
        let group_state = self.save(&mut group)?;
        Ok(EncryptOutput {
            ciphertext: message.to_bytes()?,
            group_state,
        })
    }

    /// Process an incoming message: decrypt an application message, apply a
    /// commit from another member, or cache a proposal.
    pub fn process_message(&self, message: Vec<u8>) -> Result<ProcessOutput, MlsError> {
        let message = decode_message(&message)?;
        let mut group = self.lock();
        let received = group.process_incoming_message(message)?;

        let processed = match received {
            ReceivedMessage::ApplicationMessage(app) => {
                let sender = group
                    .member_at_index(app.sender_index)
                    .map(member_from)
                    .ok_or_else(|| MlsError::Protocol {
                        message: format!("unknown sender {}", app.sender_index),
                    })?;
                ProcessedMessage::Application {
                    sender,
                    data: app.data().to_vec(),
                    authenticated_data: app.authenticated_data,
                }
            }
            ReceivedMessage::Commit(commit) => {
                let (epoch, removed_self) = match &commit.effect {
                    CommitEffect::NewEpoch(new_epoch) => (new_epoch.epoch, false),
                    CommitEffect::Removed { new_epoch, .. } => (new_epoch.epoch, true),
                    CommitEffect::ReInit(_) => (group.current_epoch(), false),
                };
                ProcessedMessage::Commit {
                    committer_index: commit.committer,
                    epoch,
                    removed_self,
                }
            }
            ReceivedMessage::Proposal(proposal) => ProcessedMessage::Proposal {
                sender_index: match proposal.sender {
                    mls_rs::group::ProposalSender::Member(index) => Some(index),
                    _ => None,
                },
            },
            ReceivedMessage::GroupInfo(_)
            | ReceivedMessage::Welcome
            | ReceivedMessage::KeyPackage(_) => ProcessedMessage::Other,
        };

        let group_state = self.save(&mut group)?;
        Ok(ProcessOutput {
            message: processed,
            group_state,
        })
    }

    /// Commit the addition of members, given their key packages. Send
    /// `commit` to the group and `welcome` to the new members, then call
    /// `merge_pending_commit` once your delivery service accepted the
    /// commit (or `clear_pending_commit` if it was rejected).
    pub fn add_members(&self, key_packages: Vec<Vec<u8>>) -> Result<CommitBundle, MlsError> {
        if key_packages.is_empty() {
            return Err(MlsError::invalid_input("no key packages given"));
        }
        let mut group = self.lock();
        let mut builder = group.commit_builder();
        for key_package in key_packages {
            builder = builder.add_member(decode_message(&key_package)?)?;
        }
        let output = builder.build()?;
        let group_state = self.save(&mut group)?;
        Self::commit_bundle(output, group_state)
    }

    /// Commit the removal of members by leaf index. Merge it as for
    /// `add_members`.
    pub fn remove_members(&self, indexes: Vec<u32>) -> Result<CommitBundle, MlsError> {
        if indexes.is_empty() {
            return Err(MlsError::invalid_input("no members given"));
        }
        let mut group = self.lock();
        let mut builder = group.commit_builder();
        for index in indexes {
            builder = builder.remove_member(index)?;
        }
        let output = builder.build()?;
        let group_state = self.save(&mut group)?;
        Self::commit_bundle(output, group_state)
    }

    /// Commit any received proposals and refresh this member's keys (an
    /// "update" for post-compromise security). Merge it as for
    /// `add_members`.
    pub fn commit(&self) -> Result<CommitBundle, MlsError> {
        let mut group = self.lock();
        let output = group.commit(Vec::new())?;
        let group_state = self.save(&mut group)?;
        Self::commit_bundle(output, group_state)
    }

    /// Propose to leave the group. Another member has to commit it.
    pub fn propose_leave(&self) -> Result<ProposalOutput, MlsError> {
        let mut group = self.lock();
        let index = group.current_member_index();
        let proposal = group.propose_remove(index, Vec::new())?;
        let group_state = self.save(&mut group)?;
        Ok(ProposalOutput {
            proposal: proposal.to_bytes()?,
            group_state,
        })
    }

    /// True if a commit created by this client is waiting to be merged.
    pub fn has_pending_commit(&self) -> bool {
        self.lock().has_pending_commit()
    }

    /// Apply this client's pending commit, moving the group to the next
    /// epoch.
    pub fn merge_pending_commit(&self) -> Result<MergeOutput, MlsError> {
        let mut group = self.lock();
        group.apply_pending_commit()?;
        let group_state = self.save(&mut group)?;
        Ok(MergeOutput {
            epoch: group.current_epoch(),
            group_state,
        })
    }

    /// Discard this client's pending commit, e.g. after the delivery service
    /// rejected it because another commit won the race.
    /// Returns the group's new state.
    pub fn clear_pending_commit(&self) -> Result<Vec<u8>, MlsError> {
        let mut group = self.lock();
        group.clear_pending_commit();
        self.save(&mut group)
    }

    /// Derive a secret from the current epoch (MLS exporter), e.g. to key
    /// media encryption for a call.
    pub fn export_secret(
        &self,
        label: Vec<u8>,
        context: Vec<u8>,
        length: u32,
    ) -> Result<Vec<u8>, MlsError> {
        let secret = self
            .lock()
            .export_secret(&label, &context, length as usize)?;
        Ok(secret.as_bytes().to_vec())
    }

    /// A value that all members share in the current epoch. Compare it out
    /// of band (e.g. as a safety number) to detect a split group.
    pub fn epoch_authenticator(&self) -> Result<Vec<u8>, MlsError> {
        Ok(self.lock().epoch_authenticator()?.as_bytes().to_vec())
    }

    /// The ratchet tree, for adding members when the ratchet tree extension
    /// is disabled.
    pub fn export_ratchet_tree(&self) -> Result<Vec<u8>, MlsError> {
        Ok(self.lock().export_tree().to_bytes()?)
    }
}
