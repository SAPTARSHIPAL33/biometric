import { getApp, getApps, initializeApp } from 'firebase/app';
import { getDatabase, ref, set, update } from 'firebase/database';
import { Platform } from 'react-native';

const firebaseConfig = {
  apiKey: process.env.EXPO_PUBLIC_FIREBASE_API_KEY,
  authDomain: process.env.EXPO_PUBLIC_FIREBASE_AUTH_DOMAIN,
  databaseURL: process.env.EXPO_PUBLIC_FIREBASE_DATABASE_URL,
  projectId: process.env.EXPO_PUBLIC_FIREBASE_PROJECT_ID,
  storageBucket: process.env.EXPO_PUBLIC_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: process.env.EXPO_PUBLIC_FIREBASE_MESSAGING_SENDER_ID,
  appId: process.env.EXPO_PUBLIC_FIREBASE_APP_ID,
};

function getFirebaseDb() {
  if (!firebaseConfig.databaseURL || !firebaseConfig.apiKey || firebaseConfig.apiKey === 'YOUR_API_KEY') {
    throw new Error(
      'Firebase is not configured. Copy mobile_client/.env.example to mobile_client/.env and fill in your Firebase Web App values.'
    );
  }

  const app = getApps().length > 0 ? getApp() : initializeApp(firebaseConfig);
  return getDatabase(app);
}

/**
 * Save this device's push token under /devices/my_phone/push_token.
 *
 * @param {string} pushToken - FCM or Expo push token string.
 * @param {string} tokenType - Token type (e.g., 'fcm' or 'expo').
 */
export async function saveDevicePushToken(pushToken, tokenType = 'fcm') {
  const db = getFirebaseDb();
  const deviceRef = ref(db, 'devices/my_phone');
  await update(deviceRef, {
    push_token: pushToken,
    token_type: tokenType,
    platform: Platform.OS,
    updated_at: Date.now(),
  });
}

/**
 * Push an RSA-OAEP encrypted payload string to /unlock_requests.
 *
 * @param {string} encryptedPayloadBase64
 */
export async function pushUnlockRequest(encryptedPayloadBase64) {
  const db = getFirebaseDb();
  await set(ref(db, 'unlock_requests'), {
    payload: encryptedPayloadBase64,
  });
}
