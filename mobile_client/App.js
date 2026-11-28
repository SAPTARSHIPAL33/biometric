import { useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticateUser } from './src/services/biometricService';
import { createEncryptedUnlockPayload } from './src/services/cryptoService';

export default function App() {
  const [bioStatus, setBioStatus] = useState(null);
  const [bioSuccess, setBioSuccess] = useState(null);
  const [encToken, setEncToken]   = useState(null);
  const [busy, setBusy]           = useState(false);

  const handleTestFingerprint = async () => {
    if (busy) return;
    setBusy(true);
    setBioStatus('Waiting for biometric scan...');
    setBioSuccess(null);
    setEncToken(null);

    const result = await authenticateUser();
    setBioSuccess(result.success);
    setBioStatus(
      result.success
        ? 'Fingerprint verified! ✅'
        : `Auth failed: ${result.error}`
    );
    setBusy(false);
  };

  const handleTestEncrypt = async () => {
    if (busy) return;
    setBusy(true);
    setEncToken('Encrypting...');

    try {
      const token = await createEncryptedUnlockPayload();
      setEncToken(token);
      console.log('[cryptoService] Token length:', token.length);
      console.log('[cryptoService] Token:', token);
    } catch (err) {
      setEncToken(`Error: ${err.message}`);
    }
    setBusy(false);
  };

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text style={styles.title}>Biometric Unlock</Text>
      <Text style={styles.subtitle}>Dev Test Screen</Text>

      {/* ── Biometric test ───────────────────────────────── */}
      <Pressable
        style={({ pressed }) => [styles.button, pressed && styles.pressed, busy && styles.disabled]}
        onPress={handleTestFingerprint}
        disabled={busy}
      >
        <Text style={styles.btnText}>Test Fingerprint</Text>
      </Pressable>

      {bioStatus && (
        <Text style={[styles.status, bioSuccess === true && styles.success, bioSuccess === false && styles.error]}>
          {bioStatus}
        </Text>
      )}

      {/* ── Crypto test ──────────────────────────────────── */}
      <Pressable
        style={({ pressed }) => [styles.button, styles.buttonSecondary, pressed && styles.pressed, busy && styles.disabled]}
        onPress={handleTestEncrypt}
        disabled={busy}
      >
        <Text style={styles.btnText}>Test Encrypt Payload</Text>
      </Pressable>

      {encToken && (
        <View style={styles.tokenBox}>
          <Text style={styles.tokenLabel}>
            Base64 token ({encToken.length} chars):
          </Text>
          <Text style={styles.tokenText} numberOfLines={4}>
            {encToken}
          </Text>
        </View>
      )}

      <StatusBar style="auto" />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    flexGrow: 1,
    backgroundColor: '#0f172a',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 24,
    gap: 16,
  },
  title: { fontSize: 26, fontWeight: '700', color: '#f8fafc' },
  subtitle: { fontSize: 14, color: '#94a3b8', marginBottom: 8 },
  button: {
    backgroundColor: '#2563eb',
    paddingVertical: 14,
    paddingHorizontal: 28,
    borderRadius: 12,
    width: '100%',
    alignItems: 'center',
  },
  buttonSecondary: { backgroundColor: '#7c3aed' },
  pressed: { opacity: 0.8 },
  disabled: { opacity: 0.5 },
  btnText: { color: '#fff', fontSize: 16, fontWeight: '600' },
  status: { fontSize: 14, color: '#cbd5e1', textAlign: 'center' },
  success: { color: '#4ade80' },
  error: { color: '#f87171' },
  tokenBox: {
    backgroundColor: '#1e293b',
    borderRadius: 10,
    padding: 12,
    width: '100%',
  },
  tokenLabel: { color: '#94a3b8', fontSize: 12, marginBottom: 4 },
  tokenText: { color: '#a5f3fc', fontSize: 11, fontFamily: 'monospace' },
});
