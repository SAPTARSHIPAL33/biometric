# Biometric Unlock (Phone-to-PC Wireless Fingerprint Unlock)

Unlock your Windows 10/11 laptop or desktop using your **Android phone's fingerprint sensor** — no built-in PC fingerprint reader required.

When you go to unlock your PC, your PC sends a push notification to your phone. You tap it, scan your fingerprint, and your Windows session unlocks automatically.

---

## Table of Contents

1. [What Is This Project Used For?](#1-what-is-this-project-used-for)
2. [How It Works (Simple Step-by-Step)](#2-how-it-works-simple-step-by-step)
3. [Security Design](#3-security-design)
4. [Requirements](#4-requirements)
5. [Project Structure](#5-project-structure)
6. [How to Set Up on a New System (Step-by-Step)](#6-how-to-set-up-on-a-new-system-step-by-step)
7. [Daily Usage](#7-daily-usage)
8. [Testing & Verification Scripts](#8-testing--verification-scripts)
9. [Troubleshooting](#9-troubleshooting)
10. [How to Uninstall / Remove Safely](#10-how-to-uninstall--remove-safely)

---

## 1. What Is This Project Used For?

Most desktop PCs and budget laptops do not have a built-in fingerprint scanner, so you have to type a PIN or password every time you step back to your desk.

This system turns your **Android phone** into a secure wireless fingerprint key for your **Windows PC**:
- Works over any internet connection (Wi-Fi, mobile data, or hotspot — your phone and PC do not need to be on the same network).
- Keeps your normal Windows PIN and password untouched as a backup, so you can **never** get locked out of your laptop.
- Does **not** wake or spam your phone when you lock your PC (`Win + L`). Your phone only gets a notification when you actually go to the Windows sign-in screen to unlock.

---

## 2. How It Works (Simple Step-by-Step)

The system has three parts that work together:
1. **Windows Credential Provider (`windows_credential_provider/`)** — A C++ plugin (`BiometricUnlockProvider.dll`) that adds a **"Mobile Biometric Unlock"** tile on the Windows lock screen.
2. **Desktop Python Service (`desktop_client/`)** — Runs quietly in the background on your PC. It talks to the Windows lock screen over `127.0.0.1` and talks to Firebase over the internet.
3. **Android Mobile App (`mobile_client/`)** — A React Native (Expo) app on your phone that receives push alerts, checks your fingerprint, encrypts the unlock command, and sends it to Firebase.

```text
1. You lock PC (Win + L)         ──▶ Nothing happens while lock wallpaper is idle.
2. You open Sign-in options      ──▶ BiometricUnlockProvider.dll sends SIGN_IN_ACTIVE
   & select Mobile Biometric         over localhost TCP (127.0.0.1:55555) to Python.
3. Python Desktop Service        ──▶ Reads phone's push token from Firebase and sends
                                     an FCM push notification to your phone.
4. You tap notification &        ──▶ Mobile app verifies fingerprint locally, builds:
   scan your fingerprint             {"command":"unlock_pc","timestamp":...,"nonce":"..."}
                                     and encrypts it with the PC's RSA-2048 public key.
5. Phone sends encrypted text    ──▶ Saves Base64 ciphertext to Firebase /unlock_requests.
6. Python Desktop Service        ──▶ Polls /unlock_requests, deletes it immediately,
                                     decrypts with private_key.pem, verifies timestamp
                                     (<= 5s) and unused nonce, then sends UNLOCK_AUTHORIZED.
7. Windows Credential Provider   ──▶ Decrypts local creds.dat via Windows DPAPI, hands
                                     credentials to Windows LogonUI, wipes password from
                                     memory, and Windows unlocks!
```

---

## 3. Security Design

- **Cloud never sees your command or password:** The phone encrypts the unlock message with **RSA-2048 OAEP (SHA-256)** using `public_key.pem`. Only your PC holds `private_key.pem`. Firebase only passes along unreadable Base64 text.
- **Replay attack protection:**
  - Push notifications expire after **30 seconds** on the phone.
  - Decrypted unlock payloads must arrive within **5 seconds** of creation (`max_age_seconds=5`) and carry a unique UUID `nonce` that is cached in memory so a captured payload can never be reused.
  - `firebase_listener.py` deletes `/unlock_requests` from Firebase before processing it.
- **Local PC protection:**
  - Your Windows username and password are never sent to the cloud or stored in plain text. They are encrypted locally using **Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`)** in `C:\ProgramData\BiometricUnlock\creds.dat`.
  - After packing the Windows logon buffer, plaintext strings are immediately wiped from RAM using `SecureZeroMemory`.
  - Communication between the Windows lock screen (`LogonUI.exe`) and Python happens strictly on `127.0.0.1` and requires a 64-character shared secret (`IPC_SHARED_SECRET`).
- **Safe fallback:** The C++ DLL registers as an extra standalone sign-in option and never hides or replaces your regular Windows PIN or password.

---

## 4. Requirements

### Hardware
- A **64-bit Windows 10 or Windows 11 PC**.
- An **Android phone** with a working fingerprint / biometric sensor.
- **Internet connection** on both PC and phone during unlock.

### Software on the Windows PC
- **Git**
- **Python 3.10+** (64-bit)
- **Node.js 18+** (tested with Node 24 / npm 11)
- **CMake 3.20+**
- **Visual Studio 2022 Build Tools** with the **Desktop development with C++** workload and **Windows 10/11 SDK**
- **Administrator access** on Windows (needed once to copy the DLL to `C:\Windows\System32\` and register it)

### Cloud Accounts (Free Tiers Work)
- **Google Firebase** account (Realtime Database + Firebase Cloud Messaging)
- **Expo (EAS)** account (free cloud build service to compile the standalone Android `.apk`)

---

## 5. Project Structure

```text
biometric/
├── .gitignore                              # Blocks secrets, .env, .pem, .dat, node_modules, build/
├── desktop_client/                         # Python background service & crypto utilities
│   ├── config.py                           # Loads & validates .env variables
│   ├── crypto_utils.py                     # RSA-2048 keygen, RSA-OAEP encrypt/decrypt, PayloadValidator
│   ├── firebase_listener.py                # Main service: polls Firebase & runs LocalIPCServer
│   ├── os_unlocker.py                      # Localhost TCP server (127.0.0.1) for lock-screen IPC
│   ├── send_auth_prompt.py                 # Sends FCM push notification to the phone
│   ├── test_crypto.py                      # Unit tests for encryption & replay protection
│   ├── mock_lock_screen.py                 # Simulator for testing IPC without locking Windows
│   ├── send_mock_request.py                # Simulator for pushing an encrypted test unlock request
│   ├── requirements.txt                    # firebase-admin, cryptography, python-dotenv
│   └── .env.example                        # Template for desktop_client/.env
│
├── mobile_client/                          # React Native (Expo) Android app
│   ├── App.js                              # Main UI, push notification listeners & unlock chain
│   ├── app.json / app.config.js            # Expo & EAS config (reads google-services.json)
│   ├── eas.json                            # EAS build profiles (development, preview, production)
│   ├── .env.example                        # Template for mobile_client/.env
│   └── src/
│       ├── config/publicKey.js             # Laptop's RSA-2048 public key (PEM)
│       └── services/
│           ├── biometricService.js         # Fingerprint prompt via expo-local-authentication
│           ├── cryptoService.js            # RSA-OAEP SHA-256 encryption via node-forge + expo-crypto
│           ├── firebaseService.js          # Saves FCM token & sends encrypted unlock requests
│           └── notificationService.js      # Creates 'unlock-alerts' channel & registers push token
│
└── windows_credential_provider/            # C++ Windows Credential Provider V2 (x64 DLL)
    ├── CMakeLists.txt                      # Builds BiometricUnlockProvider.dll
    ├── Dll.cpp / BiometricUnlockProvider.def
    ├── guid.h / common.h
    ├── UnlockProvider.h / UnlockProvider.cpp
    ├── UnlockCredential.h / UnlockCredential.cpp
    ├── IpcClient.h / IpcClient.cpp         # Winsock2 TCP client talking to os_unlocker.py
    ├── setup_credentials.py                # Encrypts Windows credentials into DPAPI creds.dat
    ├── register.reg / unregister.reg       # Windows Registry install & instant removal
    └── deploy.bat                          # Copies DLL to System32 & applies register.reg
```

---

## 6. How to Set Up on a New System (Step-by-Step)

### Step 1: Clone the Repository
```powershell
git clone <YOUR_REPO_URL> biometric
cd biometric
```

### Step 2: Create Your Firebase Project
1. Open [Firebase Console](https://console.firebase.google.com/) and create a new project.
2. **Enable Realtime Database:**
   - Go to **Build → Realtime Database → Create database** (start in test mode, then immediately open the **Rules** tab and publish the permanent rules below so it never expires after 30 days):
   ```json
   {
     "rules": {
       ".read": false,
       ".write": false,
       "devices": {
         "my_phone": {
           ".write": "newData.hasChildren(['push_token', 'token_type', 'platform', 'updated_at']) && newData.child('push_token').isString()"
         }
       },
       "unlock_requests": {
         ".write": "newData.hasChildren(['payload']) && newData.child('payload').isString() && newData.child('payload').val().length <= 512"
       }
     }
   }
   ```
   - Copy your Database URL (for example, `https://your-project-default-rtdb.firebaseio.com`).
3. **Download Service Account Key (for PC):**
   - Go to **Project Settings (gear icon) → Service accounts → Generate new private key**.
   - Save the JSON file outside the repo (or as `desktop_client/serviceAccountKey.json`, which is gitignored).
4. **Add Web App (for mobile Realtime Database config):**
   - Go to **Project Settings → General → Your apps → Add app → Web**.
   - Keep the `apiKey`, `authDomain`, `databaseURL`, `projectId`, `storageBucket`, `messagingSenderId`, and `appId`.
5. **Add Android App (for push notifications / FCM):**
   - Go to **Project Settings → General → Your apps → Add app → Android**.
   - Enter Android package name: `com.biometric.unlock` (must match `mobile_client/app.json`).
   - Download `google-services.json` and save it to `mobile_client/google-services.json` (this file is gitignored).

### Step 3: Set Up the Desktop Client (`desktop_client/`)
1. Create a Python virtual environment and install dependencies:
   ```powershell
   cd d:\biometric\desktop_client
   python -m venv venv
   .\venv\Scripts\activate
   pip install -r requirements.txt
   ```
2. Generate your machine's RSA-2048 key pair (`private_key.pem` and `public_key.pem`):
   ```powershell
   python crypto_utils.py
   ```
3. Create `desktop_client/.env` from `.env.example` and fill in your values:
   ```env
   FIREBASE_DB_URL=https://YOUR-PROJECT-ID-default-rtdb.firebaseio.com
   SERVICE_ACCOUNT_PATH=D:/path/to/your-firebase-adminsdk.json
   PRIVATE_KEY_PATH=./private_key.pem
   IPC_PORT=55555
   IPC_SHARED_SECRET=PUT_A_LONG_RANDOM_HEX_STRING_HERE
   ```
   *(Tip: Generate a random 64-character hex secret with `python -c "import secrets; print(secrets.token_hex(32))"`.)*
4. Verify your config loads cleanly:
   ```powershell
   python config.py
   ```

### Step 4: Set Up & Build the Mobile App (`mobile_client/`)
1. Install Node dependencies:
   ```powershell
   cd d:\biometric\mobile_client
   npm install
   ```
2. Copy the entire contents of `desktop_client/public_key.pem` into `mobile_client/src/config/publicKey.js` (replacing `PUBLIC_KEY_PEM`).
3. Copy `mobile_client/.env.example` to `mobile_client/.env` and fill in your Firebase Web App values (`EXPO_PUBLIC_FIREBASE_*`).
4. Make sure `mobile_client/app.json` includes `"googleServicesFile": "./google-services.json"` under `"android"`, and place your downloaded `google-services.json` in `mobile_client/`.
5. Build a **standalone Android APK** (so the app works with zero terminal/Metro server needed):
   ```powershell
   npm install -g eas-cli
   eas login
   eas build:configure
   eas env:push --environment preview --path .env
   eas env:create --name GOOGLE_SERVICES_JSON --type file --value ./google-services.json --environment preview --visibility secret
   eas build --profile preview --platform android
   ```
6. Download and install the built `.apk` on your Android phone.
7. Open the app **once** on your phone and grant notification permission — confirm `/devices/my_phone/push_token` appears in your Firebase Realtime Database.

### Step 5: Store Windows Credentials & IPC Config Locally
1. Run the DPAPI credential setup script and enter your Windows domain/computer, username, and **Windows/Microsoft account password** (enter your real account password, **not** your Windows Hello PIN):
   ```powershell
   cd d:\biometric\windows_credential_provider
   ..\desktop_client\venv\Scripts\python.exe setup_credentials.py
   ```
   This encrypts your credentials into `C:\ProgramData\BiometricUnlock\creds.dat`.
2. Write `C:\ProgramData\BiometricUnlock\ipc_config.json` from your desktop `.env` so the C++ lock-screen DLL knows the local port and shared secret:
   ```powershell
   cd d:\biometric\desktop_client
   .\venv\Scripts\python.exe -c "import json; from pathlib import Path; import config; p=Path(r'C:\ProgramData\BiometricUnlock\ipc_config.json'); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(json.dumps({'host': config.IPC_HOST, 'port': config.IPC_PORT, 'token': config.IPC_SHARED_SECRET}), encoding='utf-8')"
   ```
3. *(Recommended security step)* In an **Administrator PowerShell**, restrict `C:\ProgramData\BiometricUnlock` to `SYSTEM` and `Administrators`:
   ```powershell
   icacls "C:\ProgramData\BiometricUnlock" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
   ```

### Step 6: Compile & Deploy the Windows Credential Provider
1. Install CMake and Visual Studio 2022 Build Tools (skip if already installed):
   ```powershell
   winget install -e --id Kitware.CMake
   winget install -e --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```
2. Open a fresh PowerShell and compile the 64-bit DLL:
   ```powershell
   cd d:\biometric\windows_credential_provider
   cmake -B build -A x64
   cmake --build build --config Release
   ```
3. Right-click `windows_credential_provider\deploy.bat` and select **Run as administrator**.
   - This copies `BiometricUnlockProvider.dll` into `C:\Windows\System32\` and imports `register.reg` into the 64-bit Windows Registry.

### Step 7: Run the Desktop Service Permanently in the Background
Register `firebase_listener.py` in Windows Task Scheduler so it runs invisibly using `pythonw.exe` even when no IDE or terminal is open:
```powershell
$action = New-ScheduledTaskAction -Execute "D:\biometric\desktop_client\venv\Scripts\pythonw.exe" -Argument "D:\biometric\desktop_client\firebase_listener.py" -WorkingDirectory "D:\biometric\desktop_client"
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0)
Register-ScheduledTask -TaskName "BiometricUnlockListener" -Action $action -Trigger $trigger -Settings $settings -Force
Start-ScheduledTask -TaskName "BiometricUnlockListener"
```
*(Update the `D:\biometric\...` paths above if you cloned the project to a different folder.)*

---

## 7. Daily Usage

1. Press **`Win + L`** to lock your Windows PC. (Nothing is sent to your phone while the lock wallpaper is idle.)
2. Press **`Space`** or **`Enter`** to open the sign-in screen, click **Sign-in options**, and choose **Mobile Biometric Unlock**.
3. Your phone immediately receives **"Laptop Sign-In Detected — Tap to verify fingerprint"**.
4. Tap the notification (within 30 seconds) and scan your fingerprint.
5. Your PC unlocks automatically.

---

## 8. Testing & Verification Scripts

| Test | Command (from `desktop_client/` with `venv` active) | What It Verifies |
|---|---|---|
| Config check | `python config.py` | `.env` values and key file paths exist |
| Crypto & replay tests | `python test_crypto.py` | RSA-OAEP encrypt/decrypt, 5s expiry, and nonce replay rejection |
| Local IPC server test | `python os_unlocker.py` | Shared-secret auth, 15s debounce, and `UNLOCK_AUTHORIZED` reply |
| Mock lock screen | `python mock_lock_screen.py` (while `firebase_listener.py` runs) | Full two-way flow without locking Windows |
| Push notification test | `python send_auth_prompt.py` | Sends a real FCM prompt directly to your phone |
| Cloud encrypt test | `python send_mock_request.py` | Pushes a valid encrypted unlock request to Firebase |
| DPAPI blob check | `python ..\windows_credential_provider\setup_credentials.py --verify` | Proves `creds.dat` decrypts on this machine |

---

## 9. Troubleshooting

- **"Desktop unlock service is offline" on the lock screen:**
  `firebase_listener.py` is not running. Check `Get-ScheduledTask -TaskName "BiometricUnlockListener"` or run `python firebase_listener.py` manually to view logs.
- **Windows says unlock failed / wrong password:**
  `KERB_INTERACTIVE_UNLOCK_LOGON` requires your **Windows/Microsoft account password**, not your Windows Hello PIN. Re-run `setup_credentials.py` and enter your full password.
- **Notification says expired on the phone:**
  Notifications older than 30 seconds are ignored for safety. Re-select the **Mobile Biometric Unlock** tile on your PC or tap the manual **Unlock Laptop** button inside the app.
- **`[REJECTED] Payload expired` in Python listener:**
  Make sure your PC and phone clocks are synced automatically (`Set time automatically` enabled in Windows and Android settings), since the replay check uses a 5-second Unix timestamp window.
- **`npx expo install` fails on Windows with `Cannot find module '...npm-cli.js'`:**
  Run `npm install` directly inside `mobile_client/` after `npx expo install` updates `package.json`.

---

## 10. How to Uninstall / Remove Safely

1. **Remove the lock-screen tile (instant):**
   Double-click `windows_credential_provider\unregister.reg` (or run in an **Administrator PowerShell**):
   ```powershell
   reg import d:\biometric\windows_credential_provider\unregister.reg /reg:64
   ```
2. **Stop and remove the background listener task:**
   ```powershell
   Stop-ScheduledTask -TaskName "BiometricUnlockListener"
   Unregister-ScheduledTask -TaskName "BiometricUnlockListener" -Confirm:$false
   ```
3. **Optional full cleanup (DLL + stored DPAPI credentials):**
   ```powershell
   Remove-Item "C:\Windows\System32\BiometricUnlockProvider.dll" -Force
   Remove-Item "C:\ProgramData\BiometricUnlock" -Recurse -Force
   ```
