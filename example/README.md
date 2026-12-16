# Example app

An Expo app that runs a short MLS conversation between Alice (this device) and Bob (another device, kept in memory) and prints each step:

- [src/storage.ts](src/storage.ts) saves the client and each group, encrypted, with `expo-secure-store`, `expo-sqlite/kv-store` and `expo-crypto`. You can copy it into your app.
- [src/demo.ts](src/demo.ts) creates a group, adds Bob, exchanges messages, resolves a commit race through a stand-in delivery service, and restores Alice from storage.

Run it from the repository root (it needs a development build, not Expo Go):

```bash
yarn
yarn example ios # or: yarn example android
```

## Commits and your delivery service

MLS needs the server to put commits in order: only one commit per epoch can win. `addMembers`, `removeMembers` and `update` create a **pending** commit:

1. Send `bundle.commit` to your server.
2. If the server accepts it, call `group.mergePendingCommit()`.
3. If the server rejects it because another member's commit got there first, call `group.clearPendingCommit()`, process the winning commit, then try again.

## Saving state

Every operation changes the state, including encrypting and decrypting, because they advance key ratchets and delete used keys. **Save the new state after each operation, before acting on its result.** Every operation that changes state returns it:

| Operation | Returns |
| --- | --- |
| `group.encrypt`, `processMessage`, `addMembers`, `removeMembers`, `update`, `mergePendingCommit`, `clearPendingCommit`, `proposeLeave` | `groupState` |
| `client.createGroup` | `groupState` |
| `client.joinGroup` | `groupState` and `clientState` (joining uses a key package) |
| `client.generateKeyPackage(s)` | `clientState` (it holds the key packages' private parts) |

Save each group separately, plus the client itself (`client.exportClientState()`: signature key and unused key packages, without groups), and restore them once per app run with `MlsClient.restore(clientState)` and `client.importGroup(groupState)`. `client.exportState()` / `MlsClient.restore()` still save and restore everything as one blob, which is simpler with few groups; saving per group writes only the group that changed.

The order matters if the app crashes in between:

- **Sending:** encrypt → save `groupState` → send. If the state were saved after sending, a crash in between would make the next message reuse a key that was already used on the wire. Ideally write the ciphertext to an outbox in the same transaction as the state, then send from the outbox.
- **Receiving:** `processMessage` → save the decrypted message and `groupState` together → acknowledge to your server. If the state were saved first, a crash before keeping the message would lose it: the new state has deleted its key, and the server can't help.
- **Never** restore an older state, or the same state twice (on two devices, or as two clients in one app): both would reuse message keys. A device whose state is lost rejoins its groups; the server can't recover secrets.

Within one client, every handle to a group shares one state: `client.loadGroup(id)` returns the same group object while one is alive, so loading a group twice is safe.

The saved bytes contain private keys. Store them in the iOS Keychain or Android Keystore, or encrypt them with a key held there, as [src/storage.ts](src/storage.ts) does. Use `expo-crypto` 58.0.9 or later: earlier versions have Android bugs in AES-GCM.

## Freeing native memory

Clients and groups live in native memory and are freed when JavaScript garbage-collects them, which can be much later. `group.dispose()` frees a group handle now (`client.loadGroup(id)` still works afterwards), and `client.dispose()` frees the client.

## Verifying identities

MLS authenticates members by their credential, and this library uses basic credentials, which hold the identity you pass to `MlsClient.create`. **Your app must check that a member's identity and `signatureKey` belong to the account they claim**, for example against your server's directory or by comparing safety numbers. Without that check, a malicious server could add someone under a fake name.

`group.epochAuthenticator()` returns a value all members share in the current epoch. Users can compare it to detect a split or tampered group.

## Other features

```ts
group.members(); // [{ index, identity, signatureKey }]
group.removeMembers([index]); // or removeMembersByIdentity(['bob@example.com'])
group.update(); // refresh your keys (post-compromise security)
group.proposeLeave(); // ask another member to remove you
group.exportSecret('call', '', 32); // MLS exporter, e.g. to key media encryption
client.generateKeyPackages(10);
```

## Errors

Failed operations throw `MlsError`, with a `code` of `INVALID_INPUT`, `UNSUPPORTED_CIPHER_SUITE`, `GROUP_NOT_FOUND`, `INVALID_STATE` or `PROTOCOL`. Check it with `MlsError.is(e, 'GROUP_NOT_FOUND')`.
