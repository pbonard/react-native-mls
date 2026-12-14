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

  const group = alice.createGroup('demo');
  const { welcome } = group.addMembers([bob.generateKeyPackage()]);
  if (!welcome) throw new Error('expected a Welcome for Bob');
  group.mergePendingCommit();
  log.push(`Alice created a group and added Bob (epoch ${group.epoch})`);

  const bobGroup = bob.joinGroup(welcome);
  log.push(`Bob joined: ${bobGroup.members().length} members`);

  const ciphertext = bobGroup.encrypt('Hello from Bob!');
  const msg = group.processMessage(ciphertext);
  if (msg.type === 'application') {
    log.push(
      `Alice decrypted: "${msg.text()}" (${ciphertext.length} bytes on the wire)`
    );
  }

  const restored = MlsClient.restore(alice.exportState());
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
