/**
 * App.js — Sub-Step 3.6: Auto-biometric unlock flow.
 *
 * On startup:
 *   1. Registers push token with Firebase (non-blocking for notification taps).
 *   2. Attaches notification listeners (foreground + tap + cold-start).
 *
 * On unlock notification received/tapped:
 *   - Deduplicates by notification identifier.
 *   - Rejects stale notifications older than 30 seconds.
 *   - Waits briefly if the Android Activity is still coming to foreground.
 *   - Runs: authenticateUser() → createEncryptedUnlockPayload() → pushUnlockRequest()
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { StatusBar } from 'expo-status-bar';
import * as Notifications from 'expo-notifications';
import {
  AppState,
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
  STALE: { text: 'Notification expired — please try again', color: '#f97316', emoji: '⏱' },
  REJECTED: { text: 'Fingerprint not recognised', color: '#f87171', emoji: '❌' },
  ERROR: { text: 'Error', color: '#f87171', emoji: '⚠️' },
};

function getNotificationTimestamp(notification) {
  const data =
    notification?.request?.content?.data ||
    notification?.request?.trigger?.remoteMessage?.data ||
    {};
  const raw = data?.timestamp;
  if (!raw) return null;
  const parsed = Number.parseInt(String(raw), 10);
  return Number.isNaN(parsed) ? null : parsed;
}

function waitForForeground(delayMs = 350) {
  return new Promise((resolve) => {
    if (AppState.currentState === 'active') {
      setTimeout(resolve, delayMs);
      return;
    }
    const sub = AppState.addEventListener('change', (nextState) => {
      if (nextState === 'active') {
        sub.remove();
        setTimeout(resolve, delayMs);
      }
    });
    // Safety fallback in case AppState is already transitioning
    setTimeout(() => {
      sub.remove();
      resolve();
    }, 1500);
  });
}

export default function App() {
  const [status, setStatus] = useState(STATUS.IDLE);
  const [errorDetail, setErrorDetail] = useState(null);
  const [busy, setBusy] = useState(false);

  const busyRef = useRef(false);
  const handledIdsRef = useRef(new Set());
  const lastResponse = Notifications.useLastNotificationResponse();

  // ── Core unlock chain (stable reference) ──────────────────────────────────
  const runUnlockFlow = useCallback(async (notificationTimestamp = null, fromNotification = false) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setErrorDetail(null);

    try {
      // 1. Stale notification guard
      if (notificationTimestamp !== null) {
        const ageSeconds = Math.floor(Date.now() / 1000) - notificationTimestamp;
        if (ageSeconds > MAX_NOTIFICATION_AGE_SECONDS) {
          setStatus(STATUS.STALE);
          setErrorDetail(`Notification was ${ageSeconds}s old (limit: ${MAX_NOTIFICATION_AGE_SECONDS}s).`);
          return;
        }
      }

      // Give Android a moment to bring the Activity into focus after notification tap
      if (fromNotification) {
        await waitForForeground(350);
      }

      // 2. Fingerprint authentication
      setStatus(STATUS.AUTHENTICATING);
      const authResult = await authenticateUser();
      if (!authResult.success) {
        setStatus(STATUS.REJECTED);
        setErrorDetail(authResult.error || 'Fingerprint authentication was cancelled or failed.');
        return;
      }

      // 3. Encrypt payload
      setStatus(STATUS.ENCRYPTING);
      const encryptedToken = await createEncryptedUnlockPayload();

      // 4. Push to Firebase /unlock_requests
      setStatus(STATUS.SENDING);
      await pushUnlockRequest(encryptedToken);

      setStatus(STATUS.SUCCESS);
      setTimeout(() => {
        setStatus(STATUS.IDLE);
      }, 4000);
    } catch (err) {
      setStatus(STATUS.ERROR);
      setErrorDetail(err?.message || 'Unexpected unlock error.');
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }, []);

  const handleNotificationResponse = useCallback(
    (response) => {
      const id = response?.notification?.request?.identifier;
      if (id && handledIdsRef.current.has(id)) return;
      if (id) handledIdsRef.current.add(id);

      const ts = getNotificationTimestamp(response?.notification);
      runUnlockFlow(ts, true);
    },
    [runUnlockFlow]
  );

  // ── Startup: register push token (do not block notification handling) ─────
  useEffect(() => {
    let mounted = true;
    (async () => {
      setStatus(STATUS.REGISTERING);
      const reg = await registerForPushNotificationsAsync();
      if (!mounted) return;
      if (!reg.success) {
        setStatus(STATUS.ERROR);
        setErrorDetail(reg.error);
        return;
      }
      if (!busyRef.current) {
        setStatus(STATUS.IDLE);
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  // ── Handle cold-start / last notification tap ─────────────────────────────
  useEffect(() => {
    if (lastResponse) {
      handleNotificationResponse(lastResponse);
    }
  }, [lastResponse, handleNotificationResponse]);

  // ── Listeners: foreground arrival + notification tap ──────────────────────
  useEffect(() => {
    const receivedSub = Notifications.addNotificationReceivedListener(
      (notification) => {
        const id = notification?.request?.identifier;
        if (id && handledIdsRef.current.has(id)) return;
        if (id) handledIdsRef.current.add(id);

        const ts = getNotificationTimestamp(notification);
        runUnlockFlow(ts, false);
      }
    );

    const responseSub = Notifications.addNotificationResponseReceivedListener(
      (response) => {
        handleNotificationResponse(response);
      }
    );

    return () => {
      receivedSub.remove();
      responseSub.remove();
    };
  }, [runUnlockFlow, handleNotificationResponse]);

  const isActive = status !== STATUS.IDLE && status !== STATUS.SUCCESS;

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text style={styles.appTitle}>🔐 Biometric Unlock</Text>
      <Text style={styles.appSubtitle}>PC-initiated push-to-approve</Text>

      <View style={[styles.statusCard, isActive && styles.statusCardActive]}>
        <Text style={styles.statusEmoji}>{status.emoji}</Text>
        <Text style={[styles.statusText, { color: status.color }]}>
          {status.text}
        </Text>
        {errorDetail && (
          <Text style={styles.errorDetail}>{errorDetail}</Text>
        )}
      </View>

      <Pressable
        style={({ pressed }) => [
          styles.button,
          pressed && styles.pressed,
          busy && styles.disabled,
        ]}
        onPress={() => runUnlockFlow(null, false)}
        disabled={busy}
      >
        <Text style={styles.btnText}>
          {busy ? 'Working...' : 'Unlock Laptop  🔓'}
        </Text>
      </Pressable>

      <Text style={styles.hint}>
        Tap an incoming unlock notification — or press above — to verify your fingerprint.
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
