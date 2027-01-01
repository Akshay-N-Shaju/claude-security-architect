# Mobile Security Playbook (OWASP MASVS v2 / MASTG)

Core principle: **the device belongs to the attacker.** Anything in the app binary (keys, endpoints, logic) can be extracted, and any client-side check (root detection, pinning, feature gating) can be bypassed with Frida. Mobile audits therefore focus on (a) protecting user data *on* the device against other apps, malware, and device theft, (b) the app's IPC and WebView surface, and (c) the backend API, which is usually where the critical bugs are (so also apply `backend-api.md`).

## Contents
1. Getting the code (source vs APK/IPA)
2. MASVS-STORAGE: data at rest
3. MASVS-CRYPTO
4. MASVS-AUTH
5. MASVS-NETWORK
6. MASVS-PLATFORM: Android components, deep links, WebViews
7. MASVS-PLATFORM: iOS specifics
8. MASVS-CODE & RESILIENCE
9. React Native / Flutter / Cordova / Capacitor
10. Dynamic testing (authorized)

---

## 1. Getting the code

- **Source repo**: Android `app/src/main/AndroidManifest.xml`, `build.gradle(.kts)`, `res/xml/network_security_config.xml`; iOS `Info.plist`, `*.entitlements`, `Podfile`/`Package.swift`.
- **APK**: `apktool d app.apk` (manifest + smali + resources), `jadx -d out app.apk` (Java source). Check `assets/` and `res/raw/` for configs, and `lib/` for native .so files (use `strings`).
- **IPA**: unzip → `Payload/App.app/`. Read `Info.plist` (`plutil -p`), use `strings`/`otool -L` on the binary, and read embedded `*.plist`/`*.json` configs. Binaries from the App Store are encrypted, so a decrypted IPA is needed for the full binary.
- **MobSF** (`docker run -p 8000:8000 opensecurity/mobile-security-framework-mobsf`) gives a fast static baseline for both. Treat its output as leads, not findings.

## 2. Storage (MASVS-STORAGE-1/2)

- **Android**: `SharedPreferences` holding tokens/PII in plaintext (use EncryptedSharedPreferences or Keystore-wrapped keys; Jetpack Security is deprecated, so Tink + Keystore is the current advice), SQLite/Room databases with sensitive data unencrypted, files on external storage (`getExternalStorage*`, `MODE_WORLD_READABLE`), `android:allowBackup="true"` / no `dataExtractionRules` (adb backup/cloud backup of tokens), logs (`Log.d` with tokens, readable via logcat on debug builds), clipboard for OTPs/passwords, keyboard caching (`inputType` without `textNoSuggestions` on sensitive fields), screenshots of sensitive screens (`FLAG_SECURE`).
- **iOS**: tokens in `UserDefaults`/plist instead of the Keychain; Keychain items with `kSecAttrAccessibleAlways` (use `…WhenUnlockedThisDeviceOnly`); files without Data Protection (`NSFileProtectionComplete`); sensitive data in Core Data/Realm unencrypted; `NSLog`/`print` of secrets; app-switcher snapshot of sensitive screens; pasteboard.
- Both: cached HTTP responses with PII (`NSURLCache`, OkHttp cache), WebView caches/cookies, analytics SDKs receiving PII.

## 3. Crypto (MASVS-CRYPTO)

Hardcoded keys/IVs in code or resources (the most common finding), ECB mode, `Random` instead of `SecureRandom`, custom crypto, keys not stored in Android Keystore / iOS Secure Enclave, weak KDFs for PINs (a 4-digit PIN → key without hardware backing can be brute forced offline).

## 4. Auth (MASVS-AUTH)

- Biometric auth as a local boolean (`onAuthenticationSucceeded → unlock()`) without a `CryptoObject`, which Frida bypasses. Proper use: biometric unlocks a Keystore/Keychain key that decrypts the token.
- Auth or feature decisions made client-side (premium unlocked by a flag, `isAdmin` in local storage).
- Long-lived tokens with no refresh/revoke, tokens not cleared on logout.
- OAuth without PKCE, custom-scheme redirect URIs that other apps can claim (prefer App Links / Universal Links).

## 5. Network (MASVS-NETWORK)

- **Android**: `android:usesCleartextTraffic="true"`, a `network_security_config` with `cleartextTrafficPermitted` or `<certificates src="user"/>` in release, custom `TrustManager`/`HostnameVerifier` accepting all, `WebViewClient.onReceivedSslError → handler.proceed()`.
- **iOS**: `NSAppTransportSecurity` → `NSAllowsArbitraryLoads = YES` or broad exception domains; `URLSession` delegates that accept any certificate.
- Certificate pinning: absence is a hardening note for most apps, expected for banking/health apps. Check for pin-rotation risk.
- API keys and secrets embedded for backend calls: they are extractable, so the backend must not rely on them for authorization.

## 6. Android platform

**Manifest review (start here):**
- `android:debuggable="true"` in release.
- Exported components: `activity`, `service`, `receiver`, `provider` with `exported="true"` or with intent filters (implicitly exported before API 31). For each, ask what an arbitrary app can make it do.
  - Activities: launch internal screens bypassing the login, or pass extras that trigger actions (`intent.getStringExtra("url") → webView.loadUrl`).
  - Content providers: `grantUriPermissions`, missing `readPermission`, SQL injection in `query()` selection, path traversal in `openFile()`.
  - Receivers/services: actions triggered without permission, sensitive broadcasts sent implicitly (`sendBroadcast` without a permission).
- Custom permissions with `protectionLevel="normal"` protecting sensitive components.
- `PendingIntent` mutable and implicit (intent hijacking); `FLAG_MUTABLE` with an empty base intent.
- **Intent redirection**: an exported activity that forwards `getParcelableExtra("next_intent")` to `startActivity`, which gives access to non-exported components.
- `taskAffinity`/`launchMode` issues (StrandHogg-style task hijacking) on older targets.

**Deep links / App Links**: each `<data android:scheme/host/path>` is an entry point. Check parameter validation, auth-required screens reachable via a link, and `autoVerify` for http(s) links (without it, other apps can claim the links).

**WebView**
- `setJavaScriptEnabled(true)` + `addJavascriptInterface(obj, "Android")` + loading untrusted or attacker-influenced URLs means JS can call native methods (RCE on API < 17, data theft otherwise).
- `setAllowFileAccess(true)`, `setAllowFileAccessFromFileURLs`, `setAllowUniversalAccessFromFileURLs` → local file theft.
- `loadUrl(intent data)` without an allowlist, `shouldOverrideUrlLoading` logic bugs, `evaluateJavascript` with user data.

## 7. iOS platform

- URL schemes (`CFBundleURLTypes`) and Universal Links (`applinks:` entitlement + `apple-app-site-association`): handlers in `application(_:open:)`/`scene(_:openURLContexts:)` validating the input?
- `WKWebView`: `addScriptMessageHandler` bridges that trust messages, `loadFileURL` with broad read access, `UIWebView` (deprecated; presence is a finding), JS enabled with untrusted content.
- Entitlements: app groups and keychain sharing groups (data shared with other apps by the same team), `get-task-allow` in a release build.
- `UIPasteboard` general use for sensitive data, custom keyboards allowed on secure fields (`shouldAllowExtensionPointIdentifier`).
- Jailbreak detection and anti-debug are resilience controls (MASVS-RESILIENCE), relevant only for high-risk apps.

## 8. Code & resilience

- Debug/test code, staging endpoints, or backdoors left in release builds (grep `BuildConfig.DEBUG`, `#if DEBUG`, "test", "staging", "bypass").
- Third-party SDK inventory (ads/analytics), with outdated versions and known CVEs.
- Obfuscation (R8/ProGuard) enabled for release? Minor unless the threat model requires it.
- Native code (`.so`, C/C++): memory-safety issues in JNI parsers.
- Tamper/root detection: only a finding if the app's threat model needs it (banking, DRM, games).

## 9. Cross-platform frameworks

- **React Native**: JS bundle (`index.android.bundle`, `main.jsbundle`) is plain or Hermes bytecode (decompile with `hermes-dec`), so secrets in JS are public. `AsyncStorage` is unencrypted (use `react-native-keychain`/encrypted storage). `WebView` props `originWhitelist={['*']}`, `javaScriptEnabled` with `onMessage` bridges. CodePush/OTA update integrity. Check `EXPO_PUBLIC_*` env vars.
- **Flutter**: Dart AOT in `libapp.so` (use `blutter`/`reFlutter` for analysis); `shared_preferences` is unencrypted (use `flutter_secure_storage`); `dart:io` `badCertificateCallback` returning true; platform channels trusting inputs.
- **Cordova / Capacitor / Ionic**: it's a web app in a WebView, so XSS equals native API access through plugins. Check `config.xml` `<access origin="*">`, `allow-navigation`, CSP in `index.html`, and the plugin inventory.

## 10. Dynamic testing (authorized, on a test device or emulator)

- Proxy traffic through Burp/mitmproxy/ZAP (install the CA; bypass pinning with `objection --gadget <pkg> explore` → `android sslpinning disable`, or Frida scripts), then test the API with `backend-api.md` plus `dast.md`.
- `adb shell run-as <pkg>` (debug builds) or a rooted emulator: inspect `/data/data/<pkg>/` for plaintext data after login and after logout.
- `adb shell am start -n <pkg>/<Activity> --es url https://example.org` to test exported components; `adb shell content query --uri content://<authority>/...` for providers.
- Drozer for systematic Android IPC testing; `objection ios keychain dump`, `ios nsuserdefaults get` for iOS storage checks.
