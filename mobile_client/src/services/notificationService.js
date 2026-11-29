import * as Device from 'expo-device';
import * as Notifications from 'expo-notifications';
import Constants from 'expo-constants';
import { Platform } from 'react-native';

import { saveDevicePushToken } from './firebaseService';

export const UNLOCK_CHANNEL_ID = 'unlock-alerts';

// Ensure notifications still display visibly if received while app is in foreground
Notifications.setNotificationHandler({
  handleNotification: async () => ({
    shouldShowBanner: true,
    shouldShowList: true,
    shouldPlaySound: true,
    shouldSetBadge: false,
  }),
});

/**
 * Configure the high-priority Android notification channel ("unlock-alerts")
 * so incoming PC unlock prompts pop up immediately as heads-up alerts.
 */
export async function configureNotificationChannelAsync() {
  if (Platform.OS !== 'android') return;

  await Notifications.setNotificationChannelAsync(UNLOCK_CHANNEL_ID, {
    name: 'Unlock Alerts',
    description: 'High-priority biometric approval alerts from your PC',
    importance: Notifications.AndroidImportance.MAX,
    vibrationPattern: [0, 250, 250, 250],
    lightColor: '#2563EB',
    lockscreenVisibility: Notifications.AndroidNotificationVisibility.PUBLIC,
    sound: 'default',
    enableVibrate: true,
    showBadge: true,
  });
}

/**
 * Request notification permission, fetch the device push token (FCM on Android
 * dev builds, with Expo push token fallback if configured), and save it to
 * Firebase Realtime Database at /devices/my_phone/push_token.
 *
 * @returns {Promise<{ success: boolean, token?: string, tokenType?: string, error?: string }>}
 */
export async function registerForPushNotificationsAsync() {
  try {
    await configureNotificationChannelAsync();

    if (!Device.isDevice) {
      return {
        success: false,
        error: 'Push notifications require a physical device (not an emulator/simulator).',
      };
    }

    const { status: existingStatus } = await Notifications.getPermissionsAsync();
    let finalStatus = existingStatus;

    if (existingStatus !== 'granted') {
      const { status } = await Notifications.requestPermissionsAsync();
      finalStatus = status;
    }

    if (finalStatus !== 'granted') {
      return {
        success: false,
        error: 'Notification permission was denied.',
      };
    }

    // Prefer native FCM/APNs device token for direct Firebase Admin SDK pushes
    let token;
    let tokenType = 'fcm';

    try {
      const deviceToken = await Notifications.getDevicePushTokenAsync();
      token = deviceToken?.data;
      tokenType = deviceToken?.type || 'fcm';
    } catch (deviceErr) {
      // Fallback to Expo Push Token if EAS projectId is configured
      const projectId =
        Constants?.expoConfig?.extra?.eas?.projectId ??
        Constants?.easConfig?.projectId;

      if (!projectId) {
        return {
          success: false,
          error:
            deviceErr?.message ||
            'Failed to get device push token. An Expo Development Build with google-services.json is required on Android.',
        };
      }

      const expoToken = await Notifications.getExpoPushTokenAsync({ projectId });
      token = expoToken?.data;
      tokenType = 'expo';
    }

    if (!token) {
      return {
        success: false,
        error: 'Received an empty push token from the OS.',
      };
    }

    await saveDevicePushToken(token, tokenType);

    return {
      success: true,
      token,
      tokenType,
    };
  } catch (err) {
    return {
      success: false,
      error: err?.message || 'Unexpected error registering push notifications.',
    };
  }
}
