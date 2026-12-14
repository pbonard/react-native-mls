# Changelog

## 0.2.0

### Security fix

- **Two handles to the same group no longer reuse message keys.** In 0.1.0, every `client.loadGroup(id)` (and the group returned by `createGroup` / `joinGroup`) was an independent copy of the group. Encrypting through two copies reused a message key and nonce, which can expose the XOR of the two plaintexts to anyone who sees both ciphertexts, and makes the second message undecryptable. A client now keeps one object per group: `loadGroup(id)` returns the same object while one is alive. **Upgrade from 0.1.0.**

### New

- **Per-group state.** `group.exportState()` saves one group; `client.exportClientState()` saves the client without its groups (signature key, settings, unused key packages); `client.importGroup(groupState)` restores a group after `MlsClient.restore(clientState)`. `exportState()` / `restore()` still save and restore everything at once.
- **Every operation that changes state returns the new state**, so it is easy to save before acting on the result.

### Removed

- **The AWS-LC crypto provider** (`ios.cryptoProvider: "aws-lc"`, added in 0.1.0). RustCrypto is used on every platform. AWS-LC crashed on x86_64 Android and made the native builds slower and more complex. An app config that still sets `cryptoProvider` builds with a warning, and the plugin removes the Podfile property 0.1.0 wrote. The P-521 cipher suite (5), which only AWS-LC supported, is no longer listed.
- **`cryptoProvider()`**: it would always return `'rustcrypto'`.

### Breaking changes

| 0.1.0 | 0.2.0 |
| --- | --- |
| `client.generateKeyPackage(): Uint8Array` | `{ keyPackage, clientState }` |
| `client.generateKeyPackages(n): Uint8Array[]` | `{ keyPackages, clientState }` |
| `client.createGroup(): MlsGroup` | `{ group, groupState }` |
| `client.joinGroup(): MlsGroup` | `{ group, groupState, clientState }` |
| `group.encrypt(): Uint8Array` | `{ ciphertext, groupState }` |
| `group.processMessage(): ProcessedMessage` | the same object plus `groupState` |
| `group.addMembers / removeMembers / update(): CommitBundle` | `CommitBundle` now also has `groupState` |
| `group.proposeLeave(): Uint8Array` | `{ proposal, groupState }` |
| `group.mergePendingCommit(): number` | `{ epoch, groupState }` |
| `group.clearPendingCommit(): void` | `{ groupState }` |

States saved by 0.1.0 with `exportState()` restore unchanged, except iOS states saved with AWS-LC: the signature key format may differ between providers, so such clients may need to be created again.

## 0.1.0

First release: MLS (RFC 9420) for React Native and Expo over mls-rs, with RustCrypto on every platform and AWS-LC as an option on iOS.
