import { type BytesLike, toArrayBuffer, toBytes, utf8Decode } from './bytes';
import { call } from './errors';
import { getBindings, type NativeBindings } from './native';

type NativeClient = ReturnType<NativeBindings['MlsClient']['create']>;
type NativeGroup = ReturnType<NativeClient['createGroup']>;
type NativeMember = ReturnType<NativeGroup['members']>[number];

/** MLS cipher suites (RFC 9420, section 17.1) supported by react-native-mls. */
export const CipherSuite = {
  /** X25519, AES-128-GCM, SHA-256, Ed25519. The default. */
  MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519: 1,
  /** P-256, AES-128-GCM, SHA-256, ECDSA P-256. */
  MLS_128_DHKEMP256_AES128GCM_SHA256_P256: 2,
  /** X25519, ChaCha20-Poly1305, SHA-256, Ed25519. */
  MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519: 3,
  /** P-521, AES-256-GCM, SHA-512, ECDSA P-521. Only with AWS-LC (iOS, `cryptoProvider: 'aws-lc'`). */
  MLS_256_DHKEMP521_AES256GCM_SHA512_P521: 5,
  /** P-384, AES-256-GCM, SHA-384, ECDSA P-384. */
  MLS_256_DHKEMP384_AES256GCM_SHA384_P384: 7,
} as const;

export type CipherSuiteId = (typeof CipherSuite)[keyof typeof CipherSuite];

export const DEFAULT_CIPHER_SUITE: CipherSuiteId =
  CipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

export interface CreateClientOptions {
  /** Defaults to MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. */
  cipherSuite?: CipherSuiteId;
  /**
   * Past epochs to keep so late messages can still be decrypted.
   * Default 3.
   */
  maxEpochRetention?: number;
  /**
   * Put the ratchet tree in Welcome messages (default true). When false,
   * deliver `CommitBundle.ratchetTree` to new members yourself.
   */
  useRatchetTreeExtension?: boolean;
  /** Validity of generated key packages in seconds. Default 90 days. */
  keyPackageLifetimeSeconds?: number;
}

export interface Member {
  /** Leaf index; stable while the member stays in the group. */
  index: number;
  /** Identity from the member's credential, as given to `MlsClient.create`. */
  identity: Uint8Array;
  signatureKey: Uint8Array;
}

/**
 * The group's state after an operation (see `MlsGroup.exportState()`). It
 * contains private keys: store it encrypted, and save it before acting on
 * the operation's result (e.g. before sending a message you encrypted).
 */
export interface WithGroupState {
  groupState: Uint8Array;
}

export interface CommitBundle extends WithGroupState {
  /** Send to every current member of the group. */
  commit: Uint8Array;
  /** Send to the added members, if any. */
  welcome?: Uint8Array;
  /** Present when the ratchet tree extension is disabled. */
  ratchetTree?: Uint8Array;
}

export interface EncryptResult extends WithGroupState {
  /** Send to the group, after saving `groupState`. */
  ciphertext: Uint8Array;
}

export interface ProposalResult extends WithGroupState {
  /** Send to the group. */
  proposal: Uint8Array;
}

export interface MergeResult extends WithGroupState {
  /** The group's new epoch. */
  epoch: number;
}

/** A new group and its first state. */
export interface GroupResult extends WithGroupState {
  group: MlsGroup;
}

/** A joined group. Joining uses a key package, which changes the client. */
export interface JoinResult extends GroupResult {
  /** The client's new state, see `MlsClient.exportClientState()`. */
  clientState: Uint8Array;
}

export interface KeyPackagesResult {
  /** Upload to your server; each one is used once. */
  keyPackages: Uint8Array[];
  /**
   * The client's new state (it holds the private parts), see
   * `MlsClient.exportClientState()`. Save it before uploading.
   */
  clientState: Uint8Array;
}

export type ProcessedMessage =
  | {
      type: 'application';
      sender: Member;
      data: Uint8Array;
      authenticatedData: Uint8Array;
      /** `data` decoded as UTF-8. */
      text(): string;
    }
  | {
      type: 'commit';
      committerIndex: number;
      /** The group's epoch after applying the commit. */
      epoch: number;
      /** True if this commit removed the local member. */
      removedSelf: boolean;
    }
  | { type: 'proposal'; senderIndex?: number }
  | { type: 'other' };

/** A processed message and the group's new state. */
export type ProcessResult = ProcessedMessage & WithGroupState;

/** The cipher suites the native library supports. */
export function supportedCipherSuites(): number[] {
  const native = getBindings();
  return native.supportedCipherSuites();
}

/** Version of the native Rust library. */
export function nativeVersion(): string {
  return getBindings().nativeVersion();
}

/** The crypto provider the native library was built with. */
export type CryptoProvider = 'rustcrypto' | 'aws-lc';

/**
 * The crypto provider the native library was built with: `'aws-lc'` on iOS
 * when the app opts in with `cryptoProvider: 'aws-lc'`, otherwise
 * `'rustcrypto'`.
 */
export function cryptoProvider(): CryptoProvider {
  return getBindings().cryptoProvider() as CryptoProvider;
}

function member(m: NativeMember): Member {
  return {
    index: m.index,
    identity: toBytes(m.identity),
    signatureKey: toBytes(m.signatureKey),
  };
}

function bundle(b: {
  commit: ArrayBuffer;
  welcome?: ArrayBuffer;
  ratchetTree?: ArrayBuffer;
  groupState: ArrayBuffer;
}): CommitBundle {
  const out: CommitBundle = {
    commit: toBytes(b.commit),
    groupState: toBytes(b.groupState),
  };
  if (b.welcome !== undefined) out.welcome = toBytes(b.welcome);
  if (b.ratchetTree !== undefined) out.ratchetTree = toBytes(b.ratchetTree);
  return out;
}

function positiveInteger(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative integer`);
  }
  return value;
}

/**
 * An MLS client: one identity on one device. It owns its signature key, its
 * unused key packages and the state of every group it belongs to.
 *
 * Every operation that changes state returns the new state: save it before
 * acting on the result, e.g. before sending a message you just encrypted.
 * Either save each group's `groupState` and the client's `clientState`
 * separately (restore with `restore()` and `importGroup()`), or save
 * `exportState()`, which holds everything.
 *
 * Restore a saved state once per app run: two clients restored from the
 * same state would reuse message keys.
 */
export class MlsClient {
  private constructor(
    private readonly native: NativeBindings,
    private readonly inner: NativeClient
  ) {}

  /** Create a client with a new signature key pair. */
  static create(
    identity: BytesLike,
    options: CreateClientOptions = {}
  ): MlsClient {
    const native = getBindings();
    const lifetime = positiveInteger(
      'keyPackageLifetimeSeconds',
      options.keyPackageLifetimeSeconds ?? 90 * 24 * 60 * 60
    );
    const inner = call(native, () =>
      native.MlsClient.create(
        toArrayBuffer(identity),
        options.cipherSuite ?? DEFAULT_CIPHER_SUITE,
        {
          maxEpochRetention: positiveInteger(
            'maxEpochRetention',
            options.maxEpochRetention ?? 3
          ),
          useRatchetTreeExtension: options.useRatchetTreeExtension ?? true,
          keyPackageLifetimeSeconds: BigInt(lifetime),
        }
      )
    );
    return new MlsClient(native, inner);
  }

  /**
   * Restore a client saved with `exportState()` (with its groups) or
   * `exportClientState()` (then add groups with `importGroup()`).
   */
  static restore(state: BytesLike): MlsClient {
    const native = getBindings();
    const inner = call(native, () =>
      native.MlsClient.restore(toArrayBuffer(state))
    );
    return new MlsClient(native, inner);
  }

  /**
   * The complete client state. It contains private keys: keep it in
   * encrypted storage (Keychain / Keystore, or encrypt it before writing it
   * to MMKV, SQLite or files).
   */
  exportState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportState()));
  }

  /**
   * The client without its groups: signature key, settings and unused key
   * packages. For saving each group separately; `generateKeyPackage(s)`
   * and `joinGroup` return it as `clientState`.
   */
  exportClientState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportClientState()));
  }

  /**
   * Add a group saved from its `groupState` (or `MlsGroup.exportState()`).
   * Throws `INVALID_STATE` if it belongs to another client or is already
   * loaded: import saved groups once, right after `restore()`.
   */
  importGroup(groupState: BytesLike): MlsGroup {
    return new MlsGroup(
      this.native,
      call(this.native, () => this.inner.importGroup(toArrayBuffer(groupState)))
    );
  }

  get identity(): Uint8Array {
    return toBytes(this.inner.identity());
  }

  get signaturePublicKey(): Uint8Array {
    return toBytes(this.inner.signaturePublicKey());
  }

  get cipherSuite(): number {
    return this.inner.cipherSuite();
  }

  /**
   * Create a key package. Upload it to your server so other clients can
   * add this client to groups. Use each key package once.
   */
  generateKeyPackage(): { keyPackage: Uint8Array; clientState: Uint8Array } {
    const out = call(this.native, () => this.inner.generateKeyPackage());
    return {
      keyPackage: toBytes(out.keyPackage),
      clientState: toBytes(out.clientState),
    };
  }

  generateKeyPackages(count: number): KeyPackagesResult {
    positiveInteger('count', count);
    const keyPackages: Uint8Array[] = [];
    let clientState = this.exportClientState();
    for (let i = 0; i < count; i++) {
      const out = this.generateKeyPackage();
      keyPackages.push(out.keyPackage);
      clientState = out.clientState;
    }
    return { keyPackages, clientState };
  }

  /** Key packages generated but not yet used to join a group. */
  get keyPackageCount(): number {
    return this.inner.keyPackageCount();
  }

  /** Create a group with this client as the only member. */
  createGroup(groupId?: BytesLike): GroupResult {
    const id = groupId === undefined ? undefined : toArrayBuffer(groupId);
    const group = new MlsGroup(
      this.native,
      call(this.native, () => this.inner.createGroup(id))
    );
    return { group, groupState: group.exportState() };
  }

  /** Join a group from a Welcome message. */
  joinGroup(
    welcome: BytesLike,
    options: { ratchetTree?: BytesLike } = {}
  ): JoinResult {
    const tree =
      options.ratchetTree === undefined
        ? undefined
        : toArrayBuffer(options.ratchetTree);
    const group = new MlsGroup(
      this.native,
      call(this.native, () =>
        this.inner.joinGroup(toArrayBuffer(welcome), tree)
      )
    );
    return {
      group,
      groupState: group.exportState(),
      clientState: this.exportClientState(),
    };
  }

  /**
   * Load a group this client belongs to. Every handle to a group shares one
   * state, so loading a group twice is safe. Throws `GROUP_NOT_FOUND`.
   */
  loadGroup(groupId: BytesLike): MlsGroup {
    return new MlsGroup(
      this.native,
      call(this.native, () => this.inner.loadGroup(toArrayBuffer(groupId)))
    );
  }

  groupIds(): Uint8Array[] {
    return this.inner.groupIds().map(toBytes);
  }

  /** Forget a group, e.g. after leaving it. Returns false if unknown. */
  deleteGroup(groupId: BytesLike): boolean {
    return this.inner.deleteGroup(toArrayBuffer(groupId));
  }

  /**
   * Free the native object now instead of waiting for garbage collection.
   * The client must not be used afterwards.
   */
  dispose(): void {
    destroy(this.inner);
  }
}

/**
 * A group the client is a member of.
 *
 * Commits you create (`addMembers`, `removeMembers`, `update`) are pending
 * until you call `mergePendingCommit()`, which you should do once your
 * delivery service has accepted the commit. If it rejected it (another
 * member's commit won), call `clearPendingCommit()` and process the winning
 * commit instead.
 */
export class MlsGroup {
  /** @internal */
  constructor(
    private readonly native: NativeBindings,
    private readonly inner: NativeGroup
  ) {}

  get groupId(): Uint8Array {
    return toBytes(this.inner.groupId());
  }

  /**
   * This group's state on its own. Every operation that changes the group
   * returns it as `groupState`; restore it with `MlsClient.importGroup()`.
   * It contains private keys: store it encrypted.
   */
  exportState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportState()));
  }

  /** Increases by one with every applied commit. */
  get epoch(): number {
    return Number(this.inner.epoch());
  }

  /** The local member's leaf index. */
  get ownIndex(): number {
    return this.inner.ownIndex();
  }

  members(): Member[] {
    return this.inner.members().map(member);
  }

  /**
   * Encrypt an application message. Strings are UTF-8 encoded. Save
   * `groupState` before sending `ciphertext`.
   */
  encrypt(
    plaintext: BytesLike,
    options: { authenticatedData?: BytesLike } = {}
  ): EncryptResult {
    const aad =
      options.authenticatedData === undefined
        ? undefined
        : toArrayBuffer(options.authenticatedData);
    const out = call(this.native, () =>
      this.inner.encrypt(toArrayBuffer(plaintext), aad)
    );
    return {
      ciphertext: toBytes(out.ciphertext),
      groupState: toBytes(out.groupState),
    };
  }

  /**
   * Process a message received for this group: decrypt an application
   * message, apply another member's commit, or store a proposal. Save
   * `groupState` together with what you keep from the message (e.g. the
   * decrypted text): the message keys are gone once the new state is used.
   */
  processMessage(message: BytesLike): ProcessResult {
    const out = call(this.native, () =>
      this.inner.processMessage(toArrayBuffer(message))
    );
    return {
      ...this.processed(out.message),
      groupState: toBytes(out.groupState),
    };
  }

  private processed(
    result: ReturnType<NativeGroup['processMessage']>['message']
  ): ProcessedMessage {
    const Tags = this.native.ProcessedMessage_Tags;
    switch (result.tag) {
      case Tags.Application: {
        const inner = result.inner as {
          sender: NativeMember;
          data: ArrayBuffer;
          authenticatedData: ArrayBuffer;
        };
        const data = toBytes(inner.data);
        return {
          type: 'application',
          sender: member(inner.sender),
          data,
          authenticatedData: toBytes(inner.authenticatedData),
          text: () => utf8Decode(data),
        };
      }
      case Tags.Commit: {
        const inner = result.inner as {
          committerIndex: number;
          epoch: bigint;
          removedSelf: boolean;
        };
        return {
          type: 'commit',
          committerIndex: inner.committerIndex,
          epoch: Number(inner.epoch),
          removedSelf: inner.removedSelf,
        };
      }
      case Tags.Proposal: {
        const inner = result.inner as { senderIndex?: number };
        return inner.senderIndex === undefined
          ? { type: 'proposal' }
          : { type: 'proposal', senderIndex: inner.senderIndex };
      }
      default:
        return { type: 'other' };
    }
  }

  /** Add members from their key packages. */
  addMembers(keyPackages: BytesLike[]): CommitBundle {
    const kps = keyPackages.map(toArrayBuffer);
    return bundle(call(this.native, () => this.inner.addMembers(kps)));
  }

  /** Remove members by leaf index (see `members()`). */
  removeMembers(indexes: number[]): CommitBundle {
    indexes.forEach((i) => positiveInteger('index', i));
    return bundle(call(this.native, () => this.inner.removeMembers(indexes)));
  }

  /** Remove the members whose credential identity matches. */
  removeMembersByIdentity(identities: BytesLike[]): CommitBundle {
    const wanted = identities.map((i) => toBytes(toArrayBuffer(i)));
    const indexes = this.members()
      .filter((m) => wanted.some((w) => equal(w, m.identity)))
      .map((m) => m.index);
    return this.removeMembers(indexes);
  }

  /**
   * Commit pending proposals and refresh this member's own keys. Do this
   * regularly for post-compromise security.
   */
  update(): CommitBundle {
    return bundle(call(this.native, () => this.inner.commit()));
  }

  /** Ask to leave. Send the proposal to the group; another member commits it. */
  proposeLeave(): ProposalResult {
    const out = call(this.native, () => this.inner.proposeLeave());
    return {
      proposal: toBytes(out.proposal),
      groupState: toBytes(out.groupState),
    };
  }

  get hasPendingCommit(): boolean {
    return this.inner.hasPendingCommit();
  }

  /** Apply your own pending commit, moving the group to the next epoch. */
  mergePendingCommit(): MergeResult {
    const out = call(this.native, () => this.inner.mergePendingCommit());
    return { epoch: Number(out.epoch), groupState: toBytes(out.groupState) };
  }

  /** Throw away your own pending commit. */
  clearPendingCommit(): WithGroupState {
    return {
      groupState: toBytes(
        call(this.native, () => this.inner.clearPendingCommit())
      ),
    };
  }

  /**
   * Derive a secret from the current epoch (the MLS exporter), e.g. to key
   * call media encryption. All members get the same value.
   */
  exportSecret(
    label: BytesLike,
    context: BytesLike,
    length: number
  ): Uint8Array {
    positiveInteger('length', length);
    return toBytes(
      call(this.native, () =>
        this.inner.exportSecret(
          toArrayBuffer(label),
          toArrayBuffer(context),
          length
        )
      )
    );
  }

  /**
   * A value every member shares in the current epoch. Compare it out of
   * band (as a safety number) to detect a split or tampered group.
   */
  epochAuthenticator(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.epochAuthenticator()));
  }

  exportRatchetTree(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportRatchetTree()));
  }

  /** Free the native object now. The group must not be used afterwards. */
  dispose(): void {
    destroy(this.inner);
  }
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function destroy(obj: object): void {
  (obj as { uniffiDestroy?: () => void }).uniffiDestroy?.();
}
