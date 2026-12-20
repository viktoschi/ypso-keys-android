# Ypso Key Extractor (Android)

Independent Android port of **[Baz00k/ypso-keys](https://github.com/Baz00k/ypso-keys)**.  
Original project: https://github.com/Baz00k/ypso-keys (Apache-2.0) – the CLI, documentation and
tests of the extraction live there.

Reads the YpsoPump session key from the **mylife App** on a **rooted** Android phone and saves it
as a session file (`.session.json`, schema v1) for **AAPS+** (`Import key` → `Open session file`),
so no Linux PC or ADB is needed.

- **Extraction is offline, key exchange is not:** The extraction itself needs no internet – the app
  has no `INTERNET` permission, no server and no network. **The key exchange before it does need
  internet:** the genuine mylife App negotiates the key with the pump and the vendor backend
  (ProRegia). Without a valid mylife session there is nothing to extract; to get a new key, the
  mylife App must perform a new key exchange with the pump (with internet) – only then extract
  again.
- **Root required** (Magisk/KernelSU) on the source phone with the mylife App; the AAPS phone does
  not need root.
- Combination tested by ypso-keys: mylife App 2.6.1.001, Android 15, Frida 17.17.0. Other
  mylife versions are untested. CamAPS is not supported.
- Bundles `frida-inject` 17.17.0 (android-arm64) and `agent.js` from ypso-keys.

## Build

Requirements: JDK 21, Android SDK (platform 35); the Gradle wrapper is included.

```bat
set JAVA_HOME=C:\Program Files\Android\Android Studio\jbr
gradlew.bat assembleDebug
```

APK: `app\build\outputs\apk\debug\app-debug.apk` (about 27 MB).

Install by copying the APK to the phone or with `adb install -r app-debug.apk`.

## Download APK

GitHub Actions builds the debug APK on every push (see `.github/workflows/build-apk.yml`):

- **Direct download (latest `main` build):**
  https://github.com/viktoschi/ypso-keys-android/releases/download/apk-latest/ypso-key-extractor-debug.apk
  (checksum: `ypso-key-extractor-debug.apk.sha256` in the same release)
- All releases: https://github.com/viktoschi/ypso-keys-android/releases
- Each workflow run also has the APK as a build artifact under the repository's **Actions** tab.

Pushing a tag like `v1.0` publishes a regular release with the APK attached.

## Usage

1. On the **rooted source phone** with the genuine mylife App (pump connected there, valid
   `sharedKey` present), start the app.
2. Grant the root request from Magisk/KernelSU.
3. Tap **Schlüssel auslesen** ("Extract key"). What happens:
   - checks root, mylife App and data;
   - copies `frida-inject` + the generated script to `/data/local/tmp/ypso-keys`;
   - stops mylife, briefly turns Bluetooth off (as required by ypso-keys);
   - starts mylife paused under Frida and reads `sharedKey`, `sharedKeyDate`, `rebootCounter` and
     the pump record from the mylife database;
   - verifies that the mylife preferences are unchanged;
   - stops mylife, turns Bluetooth back on and cleans up.
4. Result: `Downloads/YpsoKeys/ypso-session-<serial>-<date>.session.json`. The app shows serial
   number, MAC, dates and fingerprint – **never** the key itself.
5. In AAPS+ (YpsoPump screen) choose **Import key → Open session file** and select the file from
   `Downloads/YpsoKeys`. Then delete the file – it contains the key in plain text. AAPS stores the
   key protected; it does not delete the source file.

If the app is terminated during extraction, it cleans up on the next start (kills the Frida
process, stops mylife, restores Bluetooth).

## Limits / Security

- According to ypso-keys the key is valid for at most 28 days (a rule of the vendor app; according
  to research the pump itself does not check the key's age). Extracting again does not renew the
  same key: after expiry or rejection, the mylife App (with internet) needs a new key exchange with
  the pump; then extract the new key.
- Only one controller at a time; a key exchange performed by another app invalidates the old key.
- The session file is a secret (full pump access). Do not share it, do not put it in the cloud or
  in Git.
- This app is a local tool, not a medical device; use at your own risk.
- The app's share button only hands the file to a locally chosen target via the Android share
  sheet; the app itself has no network access.

## Layout

```
app/src/main/kotlin/de/viktoschi/ypsoextract/
  MainActivity.kt   UI, status, result, sharing
  Extractor.kt      root shell, lifecycle, Frida invocation, schema v1, MediaStore
app/src/main/assets/
  frida-inject      Frida 17.17.0 frida-inject (android-arm64), uncompressed
  agent.js          unmodified ypso-keys agent.js
third_party/ypso-keys/  LICENSE, THIRD_PARTY_NOTICES.md, licenses/
```

## Origin / Licences

- Extraction logic and `agent.js`: [Baz00k/ypso-keys](https://github.com/Baz00k/ypso-keys),
  Apache-2.0 (see `third_party/ypso-keys/`).
- `frida-inject` 17.17.0: [Frida](https://frida.re), see `third_party/ypso-keys/licenses/frida-COPYING`.
- This app: Kotlin, no AndroidX/Compose dependencies, Android framework only.
