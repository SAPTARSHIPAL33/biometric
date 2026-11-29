import { useEffect, useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import * as Notifications from 'expo-notifications';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticateUser } from './src/services/biometricService';
import { createEncryptedUnlockPayload } from './src/services/cryptoService';
import { registerForPushNotificationsAsync } from './src/services/notificationService';

export default function App() {
  const [bioStatus, setBioStatus] = useState(null);
  const [bioSuccess, setBioSuccess] = useState(null);
  const [encToken, setEncToken] = useState(null);
  const [pushStatus, setPushStatus] = useState(null);
  const [pushToken, setPushToken] = useState(null);
  const [pushSuccess, setPushSuccess] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // When user taps an incoming unlock notification, trigger fingerprint scan
    const sub = Notifications.addNotificationResponseReceivedListener(() => {
      handleTestFingerprint();
    });
    return () => sub.remove();
  }, []);

  const handleTestFingerprint = async () => {
    if (busy) return;
    setBusy(true);
    setBioStatus('Waiting for biometric scan...');
    setBioSuccess(null);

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
    } catch (err) {
      setEncToken(`Error: ${err.message}`);
    }
    setBusy(false);
  };

  const handleRegisterPush = async () => {
    if (busy) return;
    setBusy(true);
    setPushStatus('Registering push notifications & saving token...');
    setPushSuccess(null);
    setPushToken(null);

    const result = await registerForPushNotificationsAsync();
    setPushSuccess(result.success);

    if (result.success) {
      setPushStatus(`Saved ${result.tokenType.toUpperCase()} token to Firebase ✅`);
      setPushToken(result.token);
      console.log('[notificationService] Push token:', result.token);
    } else {
      setPushStatus(`Push setup failed: ${result.error}`);
    }
    setBusy(false);
  };

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text style={styles.title}>Biometric Unlock</Text>
      <Text style={styles.subtitle}>Sub-Step 3.5: Push Registration</Text>

      {/* ── Push registration ───────────────────────────── */}
      <Pressable
        style={({ pressed }) => [styles.button, styles.buttonGreen, pressed && styles.pressed, busy && styles.disabled]}
        onPress={handleRegisterPush}
        disabled={busy}
      >
        <Text style={styles.btnText}>Register Push Notifications</Text>
      </Pressable>

      {pushStatus && (
        <Text style={[styles.status, pushSuccess === true && styles.success, pushSuccess === false && styles.error]}>
          {pushStatus}
        </Text>
      )}

      {pushToken && (
        <View style={styles.tokenBox}>
          <Text style={styles.tokenLabel}>Device Push Token:</Text>
          <Text style={styles.tokenText} numberOfLines={3}>
            {pushToken}
          </Text>
        </View>
      )}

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
    gap: 14,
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
  buttonGreen: { backgroundColor: '#059669' },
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
