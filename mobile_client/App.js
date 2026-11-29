/**
 * App.js — Sub-Step 3.6: Auto-biometric unlock flow.
 *
 * On startup:
 *   1. Registers push token with Firebase.
 *   2. Attaches notification listeners (foreground + tap + cold-start).
 *
 * On unlock notification received/tapped:
 *   - Rejects stale notifications older than 30 seconds.
 *   - Runs: authenticateUser() → createEncryptedUnlockPayload() → pushUnlockRequest()
 *
 * Also exposes a manual "Unlock Laptop" fallback button.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import * as Notifications from 'expo-notifications';
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import { authenticateUser } from './src/services/biometricService';
import { createEncryptedUnlockPayload } from './src/services/cryptoService';
import { pushUnlockRequest } from './src/services/firebaseService';
import { registerForPushNotificationsAsync } from './src/services/notificationService';

// Keep foreground notifications visible even while app is open
Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldShowBanner: true,
    shouldShowList: true,
    shouldPlaySound: true,
    shouldSetBadge: false,
  }),
});

/** Maximum age (seconds) of a push notification before it is ignored. */
const MAX_NOTIFICATION_AGE_SECONDS = 30;

// ── Status constants ─────────────────────────────────────────────────────────
const STATUS = {
  IDLE: { text: 'Waiting for PC...', color: '#94a3b8', emoji: '🔒' },
  REGISTERING: { text: 'Registering push notifications...', color: '#facc15', emoji: '📡' },
  AUTHENTICATING: { text: 'Authenticating fingerprint...', color: '#facc15', emoji: '👆' },
  ENCRYPTING: { text: 'Encrypting payload...', color: '#facc15', emoji: '🔐' },
  SENDING: { text: 'Sending unlock request...', color: '#60a5fa', emoji: '📤' },
  SUCCESS: { text: 'Unlock Sent ✅', color: '#4ade80', emoji: '🔓' },
  STALE: { text: 'Notification expired — please re-lock your PC', color: '#f97316', emoji: '⏱' },
  REJECTED: { text: 'Fingerprint not recognised', color: '#f87171', emoji: '❌' },
  ERROR: { text: 'Error', color: '#f87171', emoji: '⚠️' },
};

export default function App() {
  const [status, setStatus] = useState(STATUS.IDLE);
  const [errorDetail, setErrorDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const notificationSub = useRef(null);
  const responseSub = useRef(null);

  // ── Core unlock chain ─────────────────────────────────────────────────────
  const runUnlockFlow = useCallback(async (notificationTimestamp = null) => {
    if (busy) return;
    setBusy(true);
    setErrorDetail(null);

    // 1. Stale notification guard
    if (notificationTimestamp !== null) {
      const ageSeconds = Math.floor(Date.now() / 1000) - notificationTimestamp;
      if (ageSeconds > MAX_NOTIFICATION_AGE_SECONDS) {
        setStatus(STATUS.STALE);
        setErrorDetail(`Notification was ${ageSeconds}s old (limit: ${MAX_NOTIFICATION_AGE_SECONDS}s).`);
        setBusy(false);
        return;
      }
    }

    // 2. Fingerprint authentication
    setStatus(STATUS.AUTHENTICATING);
    const authResult = await authenticateUser();
    if (!authResult.success) {
      setStatus(STATUS.REJECTED);
      setErrorDetail(authResult.error || 'Fingerprint authentication was cancelled or failed.');
      setBusy(false);
      return;
    }

    // 3. Encrypt payload
    setStatus(STATUS.ENCRYPTING);
    let encryptedToken;
    try {
      encryptedToken = await createEncryptedUnlockPayload();
    } catch (err) {
      setStatus(STATUS.ERROR);
      setErrorDetail(`Encryption error: ${err?.message}`);
      setBusy(false);
      return;
    }

    // 4. Push to Firebase /unlock_requests
    setStatus(STATUS.SENDING);
    try {
      await pushUnlockRequest(encryptedToken);
    } catch (err) {
      setStatus(STATUS.ERROR);
      setErrorDetail(`Firebase write error: ${err?.message}`);
      setBusy(false);
      return;
    }

    setStatus(STATUS.SUCCESS);
    // Auto-reset to idle after 4 seconds
    setTimeout(() => {
      setStatus(STATUS.IDLE);
      setBusy(false);
    }, 4000);
  }, [busy]);

  // ── Extract Unix timestamp from FCM notification data ────────────────────
  function getNotificationTimestamp(notification) {
    const data =
      notification?.request?.content?.data ||
      notification?.request?.trigger?.remoteMessage?.data ||
      {};
    const raw = data?.timestamp;
    if (!raw) return null;
    const parsed = parseInt(raw, 10);
    return isNaN(parsed) ? null : parsed;
  }

  // ── Startup: register push token + cold-start tap check ──────────────────
  useEffect(() => {
    (async () => {
      setStatus(STATUS.REGISTERING);
      const reg = await registerForPushNotificationsAsync();
      if (!reg.success) {
        setStatus(STATUS.ERROR);
        setErrorDetail(reg.error);
        return;
      }
      setStatus(STATUS.IDLE);

      // Handle cold-start: app was opened BY tapping the notification
      const lastResponse = await Notifications.getLastNotificationResponseAsync();
      if (lastResponse) {
        const ts = getNotificationTimestamp(lastResponse.notification);
        await runUnlockFlow(ts);
      }
    })();
  }, []);  // eslint-disable-line react-hooks/exhaustive-deps

  // ── Listeners: foreground notification + notification tap ─────────────────
  useEffect(() => {
    // Fires when notification arrives while app is in foreground
    notificationSub.current = Notifications.addNotificationReceivedListener(
      (notification) => {
        const ts = getNotificationTimestamp(notification);
        runUnlockFlow(ts);
      }
    );

    // Fires when user taps the notification from shade / lock screen
    responseSub.current = Notifications.addNotificationResponseReceivedListener(
      (response) => {
        const ts = getNotificationTimestamp(response.notification);
        runUnlockFlow(ts);
      }
    );

    return () => {
      notificationSub.current?.remove();
      responseSub.current?.remove();
    };
  }, [runUnlockFlow]);

  // ── Status badge helpers ─────────────────────────────────────────────────
  const isActive = status !== STATUS.IDLE && status !== STATUS.SUCCESS;

  return (
    <ScrollView contentContainerStyle={styles.container}>
      {/* Header */}
      <Text style={styles.appTitle}>🔐 Biometric Unlock</Text>
      <Text style={styles.appSubtitle}>PC-initiated push-to-approve</Text>

      {/* Status card */}
      <View style={[styles.statusCard, isActive && styles.statusCardActive]}>
        <Text style={styles.statusEmoji}>{status.emoji}</Text>
        <Text style={[styles.statusText, { color: status.color }]}>
          {status.text}
        </Text>
        {errorDetail && (
          <Text style={styles.errorDetail}>{errorDetail}</Text>
        )}
      </View>

      {/* Manual fallback */}
      <Pressable
        style={({ pressed }) => [
          styles.button,
          pressed && styles.pressed,
          busy && styles.disabled,
        ]}
        onPress={() => runUnlockFlow(null)}
        disabled={busy}
      >
        <Text style={styles.btnText}>
          {busy ? 'Working...' : 'Unlock Laptop  🔓'}
        </Text>
      </Pressable>

      <Text style={styles.hint}>
        This button also fires automatically when your PC sends a push notification.
      </Text>

      <StatusBar style="light" />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: {
    flexGrow: 1,
    backgroundColor: '#0f172a',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 28,
    gap: 20,
  },
  appTitle: {
    fontSize: 28,
    fontWeight: '800',
    color: '#f8fafc',
    letterSpacing: 0.5,
  },
  appSubtitle: {
    fontSize: 13,
    color: '#64748b',
    marginTop: -10,
    marginBottom: 4,
  },
  statusCard: {
    width: '100%',
    backgroundColor: '#1e293b',
    borderRadius: 16,
    padding: 24,
    alignItems: 'center',
    gap: 10,
    borderWidth: 1,
    borderColor: '#334155',
  },
  statusCardActive: {
    borderColor: '#3b82f6',
  },
  statusEmoji: {
    fontSize: 40,
  },
  statusText: {
    fontSize: 17,
    fontWeight: '600',
    textAlign: 'center',
  },
  errorDetail: {
    fontSize: 12,
    color: '#94a3b8',
    textAlign: 'center',
    marginTop: 4,
  },
  button: {
    backgroundColor: '#2563eb',
    paddingVertical: 16,
    paddingHorizontal: 32,
    borderRadius: 14,
    width: '100%',
    alignItems: 'center',
  },
  pressed: { opacity: 0.8 },
  disabled: { opacity: 0.5 },
  btnText: {
    color: '#fff',
    fontSize: 17,
    fontWeight: '700',
    letterSpacing: 0.3,
  },
  hint: {
    fontSize: 12,
    color: '#475569',
    textAlign: 'center',
    lineHeight: 18,
  },
});
