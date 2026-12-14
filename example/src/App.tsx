import { useMemo } from 'react';
import { ScrollView, StyleSheet, Text } from 'react-native';
import {
  MlsClient,
  cryptoProvider,
  isAvailable,
  nativeVersion,
} from '@react-native-mls/react-native-mls';

function runDemo(): string[] {
  const log: string[] = [];
  const alice = MlsClient.create('alice');
  const bob = MlsClient.create('bob');

  // Every operation returns the new state to save (here: kept in memory).
  const saved = new Map<string, Uint8Array>();

  const { group } = alice.createGroup('demo');
  const { keyPackage } = bob.generateKeyPackage();
  const { welcome } = group.addMembers([keyPackage]);
  if (!welcome) throw new Error('expected a Welcome for Bob');
  saved.set('alice/demo', group.mergePendingCommit().groupState);
  log.push(`Alice created a group and added Bob (epoch ${group.epoch})`);

  const { group: bobGroup } = bob.joinGroup(welcome);
  log.push(`Bob joined: ${bobGroup.members().length} members`);

  const { ciphertext, groupState } = bobGroup.encrypt('Hello from Bob!');
  saved.set('bob/demo', groupState);
  const msg = group.processMessage(ciphertext);
  saved.set('alice/demo', msg.groupState);
  if (msg.type === 'application') {
    log.push(
      `Alice decrypted: "${msg.text()}" (${ciphertext.length} bytes on the wire)`
    );
  }

  // Restore Alice from her client state plus the saved group state.
  const restored = MlsClient.restore(alice.exportClientState());
  restored.importGroup(saved.get('alice/demo')!);
  log.push(
    `Alice restored from saved state: ${restored.groupIds().length} group(s)`
  );
  return log;
}

export default function App() {
  const lines = useMemo(() => {
    if (!isAvailable())
      return ['Native module not available: use a development build.'];
    try {
      return [
        `react-native-mls native ${nativeVersion()} (${cryptoProvider()})`,
        ...runDemo(),
      ];
    } catch (e) {
      return [`Error: ${String(e)}`];
    }
  }, []);

  return (
    <ScrollView contentContainerStyle={styles.container}>
      {lines.map((line, i) => (
        <Text key={i} style={styles.line}>
          {line}
        </Text>
      ))}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { padding: 24, paddingTop: 80, gap: 12 },
  line: { fontSize: 16 },
});
