import { useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import { Pressable, StyleSheet, Text, View } from 'react-native';

import { authenticateUser } from './src/services/biometricService';

export default function App() {
  const [status, setStatus] = useState('Tap the button to test fingerprint auth');
  const [isSuccess, setIsSuccess] = useState(null);
  const [busy, setBusy] = useState(false);

  const handleTestFingerprint = async () => {
    if (busy) return;
    setBusy(true);
    setStatus('Waiting for biometric scan...');
    setIsSuccess(null);

    const result = await authenticateUser();
    setIsSuccess(result.success);
    setStatus(
      result.success
        ? 'Scan succeeded! Identity verified.'
        : `Scan failed: ${result.error}`
    );
    setBusy(false);
  };

  return (
    <View style={styles.container}>
      <Text style={styles.title}>Biometric Unlock</Text>
      <Text style={styles.subtitle}>Sub-Step 3.2: Biometric Test</Text>

      <Pressable
        style={({ pressed }) => [
          styles.button,
          pressed && styles.buttonPressed,
          busy && styles.buttonDisabled,
        ]}
        onPress={handleTestFingerprint}
        disabled={busy}
      >
        <Text style={styles.buttonText}>
          {busy ? 'Scanning...' : 'Test Fingerprint'}
        </Text>
      </Pressable>

      <Text
        style={[
          styles.status,
          isSuccess === true && styles.statusSuccess,
          isSuccess === false && styles.statusError,
        ]}
      >
        {status}
      </Text>

      <StatusBar style="auto" />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0f172a',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 24,
  },
  title: {
    fontSize: 26,
    fontWeight: '700',
    color: '#f8fafc',
    marginBottom: 6,
  },
  subtitle: {
    fontSize: 14,
    color: '#94a3b8',
    marginBottom: 32,
  },
  button: {
    backgroundColor: '#2563eb',
    paddingVertical: 14,
    paddingHorizontal: 28,
    borderRadius: 12,
    marginBottom: 20,
  },
  buttonPressed: {
    opacity: 0.85,
  },
  buttonDisabled: {
    opacity: 0.6,
  },
  buttonText: {
    color: '#ffffff',
    fontSize: 16,
    fontWeight: '600',
  },
  status: {
    fontSize: 15,
    color: '#cbd5e1',
    textAlign: 'center',
  },
  statusSuccess: {
    color: '#4ade80',
  },
  statusError: {
    color: '#f87171',
  },
});
