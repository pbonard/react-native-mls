import { MlsClient, MlsError, toHex } from '@react-native-mls/react-native-mls';
import { clearStorage, loadClient, saveClient, saveGroup } from './storage';

// A stand-in for your delivery service. MLS needs the server to put commits
// in order: it accepts one commit per epoch, the first to arrive.
const acceptedEpochs = new Set<number>();

function submitCommit(epoch: number, _commit: Uint8Array): boolean {
  if (acceptedEpochs.has(epoch)) return false;
  acceptedEpochs.add(epoch);
  return true;
}

// Alice is the user of this device: her state is saved with ./storage after
// every operation. Bob stands for another device and lives only in memory.
export async function runDemo(log: (line: string) => void): Promise<void> {
  // Start fresh on every launch, so the demo prints the same lines each time.
  await clearStorage();
  acceptedEpochs.clear();

  let alice = await loadClient();
  if (!alice) {
    alice = MlsClient.create('alice');
    await saveClient(alice.exportClientState());
  }
  const bob = MlsClient.create('bob');

  // A key package holds private parts, so it changes the client's state.
  // Bob would save his clientState, then upload the key package.
  const { keyPackage } = bob.generateKeyPackage();

  const created = alice.createGroup('demo');
  const group = created.group;
  await saveGroup(group.groupId, created.groupState);

  // addMembers, removeMembers and update create a pending commit: send it,
  // and merge it only once the server accepts it.
  const added = group.addMembers([keyPackage]);
  await saveGroup(group.groupId, added.groupState);
  if (!added.welcome) throw new Error('expected a Welcome for Bob');
  if (!submitCommit(group.epoch, added.commit)) {
    throw new Error('the server rejected the first commit');
  }
  await saveGroup(group.groupId, group.mergePendingCommit().groupState);
  log(`Alice created a group and added Bob (epoch ${group.epoch})`);

  // Joining uses a key package: it returns the group's and the client's state.
  const { group: bobGroup } = bob.joinGroup(added.welcome);
  log(`Bob joined: ${bobGroup.members().length} members`);

  // Receiving: processMessage, then save the decrypted message and the group
  // state together, then acknowledge to the server. Saving the state first
  // would lose the message on a crash in between: its key is gone.
  const sent = bobGroup.encrypt('Hello from Bob!');
  const msg = group.processMessage(sent.ciphertext);
  await saveGroup(group.groupId, msg.groupState);
  if (msg.type === 'application') {
    log(
      `Alice decrypted: "${msg.text()}" (${sent.ciphertext.length} bytes on the wire)`
    );
  }

  // Both refresh their keys at once; Bob's commit gets to the server first.
  const bobUpdate = bobGroup.update();
  const aliceUpdate = group.update();
  await saveGroup(group.groupId, aliceUpdate.groupState);
  submitCommit(bobGroup.epoch, bobUpdate.commit);
  bobGroup.mergePendingCommit();
  if (!submitCommit(group.epoch, aliceUpdate.commit)) {
    // Rejected: drop the pending commit, process the winner, then retry.
    await saveGroup(group.groupId, group.clearPendingCommit().groupState);
    const winner = group.processMessage(bobUpdate.commit);
    await saveGroup(group.groupId, winner.groupState);
    const retry = group.update();
    await saveGroup(group.groupId, retry.groupState);
    if (!submitCommit(group.epoch, retry.commit)) {
      throw new Error('the server rejected the retried commit');
    }
    await saveGroup(group.groupId, group.mergePendingCommit().groupState);
    bobGroup.processMessage(retry.commit);
  }
  log(`Alice lost a commit race, then retried (epoch ${group.epoch})`);

  // Members compare this out of band to detect a split or tampered group.
  const same =
    toHex(group.epochAuthenticator()) === toHex(bobGroup.epochAuthenticator());
  log(`Epoch authenticators match: ${same}`);

  try {
    alice.loadGroup('no-such-group');
  } catch (e) {
    if (!MlsError.is(e, 'GROUP_NOT_FOUND')) throw e;
    log(`Loading an unknown group throws ${e.code}`);
  }

  // Native memory is freed when JavaScript garbage-collects a handle, which
  // can be much later. dispose() frees it now.
  group.dispose();
  alice.dispose();

  // As on the next app run: restore Alice from storage.
  const restored = await loadClient();
  if (!restored) throw new Error('nothing was saved');
  log(
    `Alice restored from saved state: ${restored.groupIds().length} group(s)`
  );

  // Sending: encrypt, save the state, then send. Saving after sending would
  // reuse a key already used on the wire if the app crashed in between.
  const restoredGroup = restored.loadGroup('demo');
  const reply = restoredGroup.encrypt('Hi Bob, from the restored state');
  await saveGroup(restoredGroup.groupId, reply.groupState);
  const received = bobGroup.processMessage(reply.ciphertext);
  if (received.type === 'application') {
    log(`Bob decrypted: "${received.text()}"`);
  }

  restoredGroup.dispose();
  restored.dispose();
  bobGroup.dispose();
  bob.dispose();
}
