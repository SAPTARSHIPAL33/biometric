import * as LocalAuthentication from 'expo-local-authentication';

/**
 * Checks device biometric hardware/enrollment and prompts the user to authenticate.
 *
 * @returns {Promise<{ success: boolean, error?: string }>}
 */
export async function authenticateUser() {
  try {
    const hasHardware = await LocalAuthentication.hasHardwareAsync();
    if (!hasHardware) {
      return {
        success: false,
        error: 'Biometric hardware is not available on this device.',
      };
    }

    const isEnrolled = await LocalAuthentication.isEnrolledAsync();
    if (!isEnrolled) {
      return {
        success: false,
        error: 'No biometrics enrolled. Please set up fingerprint or Face ID in settings.',
      };
    }

    const result = await LocalAuthentication.authenticateAsync({
      promptMessage: 'Verify your identity to unlock your PC',
      fallbackLabel: 'Use device passcode',
      cancelLabel: 'Cancel',
      disableDeviceFallback: false,
    });

    if (result.success) {
      return { success: true };
    }

    return {
      success: false,
      error: result.error || 'Authentication cancelled or failed.',
    };
  } catch (err) {
    return {
      success: false,
      error: err?.message || 'Unexpected biometric authentication error.',
    };
  }
}
