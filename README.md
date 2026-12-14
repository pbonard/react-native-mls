# react-native-mls

[![npm](https://img.shields.io/npm/v/@react-native-mls/react-native-mls)](https://www.npmjs.com/package/@react-native-mls/react-native-mls)

[Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420) (MLS, RFC 9420) end-to-end encryption for React Native and Expo.

- **Native speed.** Runs [mls-rs](https://github.com/awslabs/mls-rs) (AWS's Rust implementation of MLS) as compiled code on iOS and Android, called directly through JSI. There is no WebView and no WASM.
- **No Rust needed.** The npm package ships prebuilt iOS and Android binaries. Install it and build, locally or with EAS Build.
- **Expo ready.** Add the config plugin and make a development build.
- **Your storage.** The library returns its state as bytes. Store them wherever your app keeps secrets.

> **Status: early.** The API may change before 1.0. The MLS protocol comes from mls-rs and the cryptography from the [RustCrypto](https://github.com/RustCrypto) crates, or optionally on iOS from [AWS-LC](https://github.com/aws/aws-lc) through [aws-lc-rs](https://github.com/aws/aws-lc-rs) (see [Crypto provider](#crypto-provider)). This package is a binding layer and has not been audited on its own.

## Requirements

| | Minimum |
| --- | --- |
| React Native | 0.76, with the New Architecture |
| Expo SDK | 52 (development build; Expo Go is not supported) |
| iOS | 15.1 |
| Android | API 24 (Android 7.0) |

## Installation

### Expo

```bash
npx expo install @react-native-mls/react-native-mls expo-dev-client
```

Add the plugin to `app.json` / `app.config.js`:

```json
{
  "expo": {
    "plugins": ["@react-native-mls/react-native-mls"]
  }
}
```

Then make a development build:

```bash
eas build --profile development --platform all
```

or build locally with `npx expo run:ios` / `npx expo run:android`.

The plugin never lowers a version. If your app explicitly sets an iOS deployment target below 15.1 or an Android `minSdkVersion` below 24, it raises them. Otherwise it leaves Expo's defaults alone, since they already meet these minimums. To require higher versions, pass options:

```json
["@react-native-mls/react-native-mls", { "ios": { "deploymentTarget": "16.0" }, "android": { "minSdkVersion": 26 } }]
```

#### Crypto provider

By default the cryptography comes from the pure-Rust [RustCrypto](https://github.com/RustCrypto) crates on every platform. On iOS you can use [AWS-LC](https://github.com/aws/aws-lc) instead, which is faster (especially for the P-256, P-384 and P-521 suites) and adds the P-521 cipher suite:

```json
["@react-native-mls/react-native-mls", { "ios": { "cryptoProvider": "aws-lc" } }]
```

Android always uses RustCrypto: AWS-LC crashes on x86_64 Android, a target aws-lc-rs does not test. Both providers speak the same MLS wire format, so an iOS app using AWS-LC and an Android app using RustCrypto can share groups. A client's saved state (`exportState()`) should be restored by a build with the same provider. `cryptoProvider()` returns the provider the app was built with.

> Expo Go can't load custom native code. The package imports without error there, but the first call throws an error that explains you need a development build. Use `isAvailable()` to check first.

### Bare React Native

```bash
npm install @react-native-mls/react-native-mls
cd ios && pod install
```

Autolinking handles the rest. To use AWS-LC on iOS (see [Crypto provider](#crypto-provider)), install pods with:

```bash
REACT_NATIVE_MLS_CRYPTO_PROVIDER=aws-lc pod install
```

or add `"react-native-mls.cryptoProvider": "aws-lc"` to `ios/Podfile.properties.json`.

## Usage

```ts
import { MlsClient } from '@react-native-mls/react-native-mls';

// Each device has its own client. The identity is what other members see.
const alice = MlsClient.create('alice@example.com');
const bob = MlsClient.create('bob@example.com');

// Bob publishes key packages to your server, so others can add him.
const { keyPackage } = bob.generateKeyPackage();

// Alice creates a group and adds Bob.
const { group } = alice.createGroup('chat-42');
const { commit, welcome } = group.addMembers([keyPackage]);
// A commit that adds members always comes with a Welcome for them.
if (!welcome) throw new Error('expected a Welcome for the new members');
// Send `welcome` to Bob and `commit` to the existing members (none yet).
// Once your server accepts the commit:
group.mergePendingCommit();

// Bob joins from the Welcome message.
const { group: bobGroup } = bob.joinGroup(welcome);

// Encrypt and decrypt application messages.
const { ciphertext } = bobGroup.encrypt('hello Alice');
const msg = group.processMessage(ciphertext);
if (msg.type === 'application') {
  console.log(msg.text()); // "hello Alice"
}
```

Every operation that changes state also returns the new state (`groupState`, or `clientState` for key packages). See [Saving state](#saving-state): a real app saves it before acting on the result.

### Processing incoming messages

Pass every message your server delivers for a group to `processMessage`:

```ts
const result = group.processMessage(bytes);
switch (result.type) {
  case 'application': // result.sender, result.data, result.text()
    break;
  case 'commit': // the group moved to result.epoch
    if (result.removedSelf) client.deleteGroup(group.groupId);
    break;
  case 'proposal': // stored; takes effect with the next commit
    break;
}
// result.groupState: save it together with what you keep from the message.
```

### Commits and your delivery service

MLS needs the server to put commits in order: only one commit per epoch can win. `addMembers`, `removeMembers` and `update` create a **pending** commit:

1. Send `bundle.commit` to your server.
2. If the server accepts it, call `group.mergePendingCommit()`.
3. If the server rejects it because another member's commit got there first, call `group.clearPendingCommit()`, process the winning commit, then try again.

### Saving state

Every operation changes the state, including encrypting and decrypting, because they advance key ratchets and delete used keys. **Save the new state after each operation, before acting on its result.** Every operation that changes state returns it:

| Operation | Returns |
| --- | --- |
| `group.encrypt`, `processMessage`, `addMembers`, `removeMembers`, `update`, `mergePendingCommit`, `clearPendingCommit`, `proposeLeave` | `groupState` |
| `client.createGroup` | `groupState` |
| `client.joinGroup` | `groupState` and `clientState` (joining uses a key package) |
| `client.generateKeyPackage(s)` | `clientState` (it holds the key packages' private parts) |

Save each group separately, plus the client itself (signature key and unused key packages, without groups). Restore them once per app run:

```ts
// After an operation, save only what changed:
const { ciphertext, groupState } = group.encrypt('hello');
await save(`group:${toHex(group.groupId)}`, groupState);
send(ciphertext);

// At app start:
const client = MlsClient.restore(await load('client')); // the clientState
for (const groupState of await loadAll('group:')) {
  client.importGroup(groupState);
}
const group = client.loadGroup(groupId);
```

`client.exportState()` / `MlsClient.restore()` still save and restore everything (the client and every group) as one blob, which is simpler with few groups. Saving per group writes only the group that changed.

The order matters if the app crashes in between:

- **Sending:** encrypt → save `groupState` → send. If the state were saved after sending, a crash in between would make the next message reuse a key that was already used on the wire. Ideally write the ciphertext to an outbox in the same transaction as the state, then send from the outbox.
- **Receiving:** `processMessage` → save the decrypted message and `groupState` together → acknowledge to your server. If the state were saved first, a crash before keeping the message would lose it: the new state has deleted its key, and the server can't help.
- **Never** restore an older state, or the same state twice (on two devices, or as two clients in one app): both would reuse message keys. A device whose state is lost rejoins its groups; the server can't recover secrets.

Within one client, every handle to a group shares one state: `client.loadGroup(id)` returns the same group object while one is alive, so loading a group twice is safe.

The saved bytes contain private keys. Store them in the iOS Keychain or Android Keystore, or encrypt them with a key held there. Group state grows with the group, so it is usually too large for the Keychain itself; the example below keeps only a small key there.

#### Example: Expo with `expo-secure-store` and `expo-sqlite/kv-store`

A 256-bit AES key lives in `expo-secure-store` (Keychain / Keystore). Each state is encrypted with it (AES-GCM from `expo-crypto`) and stored in `expo-sqlite/kv-store`: the client under one key, each group under its own.

```bash
npx expo install expo-secure-store expo-sqlite expo-crypto
```

Use `expo-crypto` 58.0.9 or later: earlier versions have Android bugs in AES-GCM (`AESSealedData.fromCombined()` with base64 input, and decryption returning extra bytes).

```ts
import * as SecureStore from 'expo-secure-store';
import Storage from 'expo-sqlite/kv-store';
import {
  AESEncryptionKey,
  AESSealedData,
  aesDecryptAsync,
  aesEncryptAsync,
} from 'expo-crypto';
import { MlsClient, toHex, utf8Encode } from '@react-native-mls/react-native-mls';

const KEY_NAME = 'mls-state-key'; // expo-secure-store: the AES key
const CLIENT = 'mls-client'; // expo-sqlite/kv-store: the client state
const GROUP = 'mls-group:'; // expo-sqlite/kv-store: one entry per group

async function getKey(): Promise<AESEncryptionKey | null> {
  const stored = await SecureStore.getItemAsync(KEY_NAME);
  return stored ? AESEncryptionKey.import(stored, 'base64') : null;
}

async function getOrCreateKey(): Promise<AESEncryptionKey> {
  const existing = await getKey();
  if (existing) return existing;
  const key = await AESEncryptionKey.generate();
  await SecureStore.setItemAsync(KEY_NAME, await key.encoded('base64'), {
    // Not synced to other devices or restored from backups: MLS state must
    // never run on two devices or be rolled back.
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  });
  return key;
}

async function seal(name: string, state: Uint8Array): Promise<void> {
  const sealed = await aesEncryptAsync(state, await getOrCreateKey(), {
    // Binds the ciphertext to its entry, so entries can't be swapped.
    additionalData: utf8Encode(name),
  });
  await Storage.setItem(name, await sealed.combined('base64'));
}

async function open(name: string, key: AESEncryptionKey): Promise<Uint8Array | null> {
  const stored = await Storage.getItem(name);
  if (!stored) return null;
  return aesDecryptAsync(AESSealedData.fromCombined(stored), key, {
    additionalData: utf8Encode(name),
  });
}

export const saveClient = (clientState: Uint8Array) => seal(CLIENT, clientState);

export const saveGroup = (groupId: Uint8Array, groupState: Uint8Array) =>
  seal(GROUP + toHex(groupId), groupState);

export async function loadClient(): Promise<MlsClient | null> {
  const key = await getKey();
  // No key (first run, or the app data came from a backup on a new device):
  // start a new client.
  if (!key) return null;
  const clientState = await open(CLIENT, key);
  if (!clientState) return null;
  const client = MlsClient.restore(clientState);
  for (const name of await Storage.getAllKeys()) {
    if (!name.startsWith(GROUP)) continue;
    const groupState = await open(name, key);
    if (groupState) client.importGroup(groupState);
  }
  return client;
}
```

```ts
let client = await loadClient();
if (!client) {
  client = MlsClient.create('alice@example.com');
  await saveClient(client.exportClientState());
}

// After every operation, save before acting on the result:
const { ciphertext, groupState } = group.encrypt('hello');
await saveGroup(group.groupId, groupState);
send(ciphertext);
```

`WHEN_UNLOCKED_THIS_DEVICE_ONLY` makes the key unreadable while the device is locked. If your app decrypts messages in the background (for example from a push notification), use `AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY` instead.

### Freeing native memory

Clients and groups live in native memory and are freed when JavaScript garbage-collects them, which can be much later. To free one as soon as you are done with it, call `dispose()`:

```ts
group.dispose(); // frees this handle; client.loadGroup(id) still works
client.dispose(); // frees the client
```

Using an object after `dispose()` throws. Calling `dispose()` twice does nothing.

### Verifying identities

MLS authenticates members by their credential, and this library uses basic credentials, which hold the identity you pass to `MlsClient.create`. **Your app must check that a member's identity and `signatureKey` belong to the account they claim**, for example against your server's directory or by comparing safety numbers. Without that check, a malicious server could add someone under a fake name.

`group.epochAuthenticator()` returns a value all members share in the current epoch. Users can compare it to detect a split or tampered group.

### Other features

```ts
group.members(); // [{ index, identity, signatureKey }]
group.removeMembers([index]); // or removeMembersByIdentity(['bob@example.com'])
group.update(); // refresh your keys (post-compromise security)
group.proposeLeave(); // ask another member to remove you
group.exportSecret('call', '', 32); // MLS exporter, e.g. to key media encryption
client.generateKeyPackages(10);
```

Cipher suites (pass `{ cipherSuite }` to `MlsClient.create`):

| Id | Name |
| --- | --- |
| 1 (default) | `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` |
| 2 | `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` |
| 3 | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` |
| 5 (AWS-LC only) | `MLS_256_DHKEMP521_AES256GCM_SHA512_P521` |
| 7 | `MLS_256_DHKEMP384_AES256GCM_SHA384_P384` |

### Errors

Failed operations throw `MlsError`, with a `code` of `INVALID_INPUT`, `UNSUPPORTED_CIPHER_SUITE`, `GROUP_NOT_FOUND`, `INVALID_STATE` or `PROTOCOL`:

```ts
import { MlsError } from '@react-native-mls/react-native-mls';

try {
  client.loadGroup(id);
} catch (e) {
  if (MlsError.is(e, 'GROUP_NOT_FOUND')) { /* ... */ }
}
```

## How it works

```
your app (TypeScript)
  └─ react-native-mls public API        src/
      └─ generated bindings (JSI)        uniffi-bindgen-react-native
          └─ Rust wrapper crate          rust/
              └─ mls-rs + mls-rs-crypto-rustcrypto (or mls-rs-crypto-awslc on iOS)
```

The native module is a Turbo Module generated by [uniffi-bindgen-react-native](https://github.com/jhugman/uniffi-bindgen-react-native). The public API in `src/` wraps the generated bindings, so changes in the generator don't reach your app.

## Development

You need Rust (via `rustup`) and Node with Yarn. To build for iOS you need Xcode. To build for Android you need the NDK and `cargo install cargo-ndk`. After changing the Rust API, regenerate the bindings with `npx ubrn generate all --config ubrn.config.yaml <path to a host build of libreact_native_mls.a>`; it also rewrites `MlsNative.podspec`, so restore the crypto provider selection there (a plugin test checks for it). The Rust crate has a Cargo feature per crypto provider: `rustcrypto` (default) and `aws-lc`. Building the AWS-LC flavor for iOS also needs CMake and `cargo install bindgen-cli`, with `IPHONEOS_DEPLOYMENT_TARGET=15.1` set; see `.github/workflows/build-native.yml`.

```bash
yarn                  # install
yarn test:rust        # Rust tests
yarn test:bindings    # build the Rust library and generate Node bindings (Linux)
yarn test             # TypeScript API tests against the real Rust library
yarn ubrn:ios         # build the xcframework and regenerate bindings
yarn ubrn:android     # build the Android libraries and regenerate bindings
yarn example ios      # run the Expo example app
```

Releases are built by `.github/workflows/release.yml`: pushing a `v*` tag builds the binaries on CI and publishes to npm with provenance.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Acknowledgements

Built on [mls-rs](https://github.com/awslabs/mls-rs), and scaffolded with [create-react-native-library](https://github.com/callstack/react-native-builder-bob) and [uniffi-bindgen-react-native](https://github.com/jhugman/uniffi-bindgen-react-native).
