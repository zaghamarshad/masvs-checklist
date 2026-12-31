# iOS App Security Assessment Checklist

A practitioner's working checklist for iOS app assessments, organized by OWASP MASVS v2 categories. Each check says what to verify, how to verify it, and how bad it is when it fails.

## How to use it

Work top to bottom during an assessment. Static checks come from code review and tooling (MobSF, manual review of the Xcode project). Dynamic checks come from running the app: a proxy (Burp), runtime inspection (Frida), and a jailbroken or checkra1n test device. Mark each check pass, fail, or not applicable, and note the evidence.

MASVS is the source standard; the checks below are the iOS-specific version of it. Severity assumes a typical consumer app handling accounts or personal data. Adjust up for finance, health, or government apps.

---

## MASVS-STORAGE — Data Storage

### STORAGE-1 — No sensitive data in plaintext preferences
**Verify:** Auth tokens, PII, and secrets are never written to UserDefaults or plist files.
**How:** Static: search for `UserDefaults` writes and review what is stored. Dynamic: pull an app backup and read `Library/Preferences`.
**If failed:** High. Readable from any backup and by any process on a jailbroken device.
**Android equivalent:** SharedPreferences in cleartext; use EncryptedSharedPreferences.

### STORAGE-2 — Keychain items use correct accessibility
**Verify:** Secrets use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or a justified weaker level), never `Always`.
**How:** Static: review every `SecItemAdd` call and its `kSecAttrAccessible` value.
**If failed:** Medium to High. Weak levels expose secrets on a locked, stolen phone.

### STORAGE-3 — No sensitive data in logs
**Verify:** No tokens, PII, or API responses in `NSLog`, `print`, or `os_log`.
**How:** Static: search for logging calls. Dynamic: watch Console.app while exercising the app.
**If failed:** Medium. Logs persist on device and ship in sysdiagnose files users send to support.

### STORAGE-4 — Sensitive screens hidden in the app switcher
**Verify:** Banking, health, or message content is not visible in the iOS snapshot shown in the app switcher.
**How:** Dynamic: open a sensitive screen, background the app, open the switcher and look.
**If failed:** Medium. Shoulder-surfing and screenshots leak data the app never stored.

### STORAGE-5 — Local databases holding sensitive data are encrypted
**Verify:** Core Data / SQLite files with sensitive content use SQLCipher or equivalent, or hold no sensitive data.
**How:** Dynamic: extract the `.sqlite` file and try opening it in a SQLite browser.
**If failed:** High. Same exposure as plaintext preferences.

### STORAGE-6 — Sensitive input fields disable autocorrect and caching
**Verify:** Password, token, and PII fields use `isSecureTextEntry` or set `autocorrectionType = .no`.
**How:** Static: review text field configuration.
**If failed:** Low to Medium. Keyboard cache and suggestions leak what was typed.

### STORAGE-7 — Sensitive files excluded from backups
**Verify:** Files with secrets set `isExcludedFromBackup`, or the data protection class justifies backup inclusion.
**How:** Static: check file attributes at creation. Dynamic: inspect an unencrypted backup.
**If failed:** Medium. iTunes/Finder backups are a quiet exfiltration path.

---

## MASVS-CRYPTO — Cryptography

### CRYPTO-1 — No hardcoded keys or secrets in the binary
**Verify:** No API keys, encryption keys, or tokens compiled into the app.
**How:** Static: run `strings` on the binary, review with MobSF.
**If failed:** High. Extractable in seconds, not rotatable without an app update.

### CRYPTO-2 — Standard algorithms only
**Verify:** CryptoKit or CommonCrypto (AES-GCM, SHA-256, ECDH). No custom ciphers, no homegrown key derivation.
**How:** Static: code review of crypto helpers.
**If failed:** High. Custom crypto is broken crypto until proven otherwise.

### CRYPTO-3 — Random values come from a secure source
**Verify:** `SecRandomCopyBytes` (or CryptoKit's random generation) for tokens, IVs, and nonces. Not `arc4random` for security purposes, never `rand()`.
**How:** Static: search for random APIs in security-sensitive code.
**If failed:** Medium. Predictable randomness breaks tokens and encryption.

### CRYPTO-4 — TLS everywhere, no unjustified exceptions
**Verify:** No `NSAllowsArbitraryLoads` and no per-domain HTTP exceptions in Info.plist without a documented reason.
**How:** Static: read Info.plist. Dynamic: proxy the app and confirm everything is TLS.
**If failed:** High. Cleartext traffic is readable on any network in the path.

### CRYPTO-5 — Certificate validation is never disabled
**Verify:** No authentication-challenge handler that returns `.useCredential` unconditionally, no trust-all delegates left from debugging.
**How:** Static: search for `didReceive challenge` handlers and `serverTrust` usage.
**If failed:** Critical. The app will accept any certificate, including an attacker's.

---

## MASVS-AUTH — Authentication and Session Management

### AUTH-1 — Biometric auth is bound to the Keychain, not a flag
**Verify:** Sensitive data is protected by `SecAccessControl` with biometry flags. No boolean \"biometryPassed\" in UserDefaults guarding screens.
**How:** Static: review biometric flows. Dynamic: try flipping the flag or bypassing the check.
**If failed:** High. A flag is not access control.

### AUTH-2 — Sessions die server-side on logout
**Verify:** After logout, the old access and refresh tokens are rejected by the backend.
**How:** Dynamic: capture a token in Burp, log out in the app, replay the token.
**If failed:** Medium. A stolen token stays useful after the user \"logged out\".

### AUTH-3 — Sensitive actions require fresh authentication
**Verify:** Payments, password changes, and PII exports ask for biometry or password again.
**How:** Dynamic: walk through the sensitive flows.
**If failed:** Medium. An unlocked phone becomes a blank check.

### AUTH-4 — Deep links and URL schemes validate input
**Verify:** Custom URL scheme handlers validate parameters and do not trigger sensitive actions from untrusted links.
**How:** Static: review `scene(_:openURLContexts:)` and scheme handlers.
**If failed:** Medium. Any app or website can fire your URL scheme.

### AUTH-5 - Auth endpoints resist brute force
**Verify:** Login, OTP, and password-reset endpoints throttle or lock out after repeated failures.
**How:** Dynamic: send repeated bad logins through Burp and watch for throttling, CAPTCHA, or temporary lockout.
**If failed:** Medium. Unhindered guessing turns any weak password or short OTP into an entry point.

### AUTH-6 - One-time codes expire and cannot be reused
**Verify:** One-time codes expire after a short window, work only once, and a used or expired code is rejected.
**How:** Dynamic: request a code, use it once, then replay the same code and confirm it is rejected. Wait past the expiry time and try again to confirm it no longer works.
**If failed:** Medium. A code that stays valid or works twice can be reused by anyone who intercepts it, and a long-lived code gives an attacker more time to guess it.

---

## MASVS-NETWORK — Network Communication

### NETWORK-1 — TLS 1.2 or better, strong cipher suites
**Verify:** The backend negotiates modern TLS; weak protocols and ciphers are off.
**How:** Dynamic: scan the endpoints (testssl.sh, nmap) or inspect the handshake in Burp.
**If failed:** Medium. Downgrade and decryption attacks get easier.

### NETWORK-2 — Certificate pinning on sensitive endpoints
**Verify:** Auth, payment, and PII endpoints pin their public keys; a proxy CA does not get traffic.
**How:** Static: look for a pinning delegate. Dynamic: install Burp's CA on the test device and confirm pinned endpoints refuse the connection.
**If failed:** Medium. Defense in depth: without pinning, any installed CA can intercept.

### NETWORK-3 — No sensitive data in URLs
**Verify:** Tokens, PII, and secrets travel in headers or bodies, never in query strings.
**How:** Dynamic: review Burp history for query parameters.
**If failed:** Medium. URLs end up in proxy logs, analytics, and referer headers.

### NETWORK-4 — Every API endpoint enforces authentication
**Verify:** No endpoint returns or mutates data without a valid token, including \"internal\" or versioned paths.
**How:** Dynamic: replay requests without the Authorization header; fuzz for hidden endpoints.
**If failed:** High. Client-side checks are not access control.

### NETWORK-5 - Sensitive responses are not cached
**Verify:** API responses holding tokens, PII, or account data are not stored in the shared URL cache, and the backend sends cache controls that keep them out of intermediary caches.
**How:** Static: check for `URLCache` use and any custom caching of responses. Dynamic: exercise the sensitive endpoints through Burp, then inspect the app cache on the test device and the `Cache-Control` headers in the responses.
**If failed:** Medium. A cached response can hand sensitive data to anyone who later gets the device or a backup of it.

---

## MASVS-PLATFORM — Platform Interaction

### PLATFORM-1 — Pasteboard is not used for sensitive data
**Verify:** Tokens and PII are not copied to `UIPasteboard`, or the pasteboard is cleared immediately after use.
**How:** Static: search for `UIPasteboard` usage. Dynamic: monitor the pasteboard during sensitive flows.
**If failed:** Low to Medium. Any app can read the general pasteboard.

### PLATFORM-2 — WebViews do not expose native bridges to untrusted content
**Verify:** `WKScriptMessageHandler` bridges are only registered for trusted origins, and messages are validated.
**How:** Static: review every `add(_:name:)` call and what the handler does with the message.
**If failed:** High. A bridge to untrusted web content is remote code execution by another name.

### PLATFORM-3 — IPC and app extensions share the minimum data
**Verify:** App groups and shared Keychain access groups contain only what the extension needs.
**How:** Static: review entitlements and app group containers.
**If failed:** Medium. Over-sharing widens every other finding.

### PLATFORM-4 — Notifications do not show sensitive content
**Verify:** Push and local notifications do not include one-time codes, tokens, or private message bodies on the lock screen.
**How:** Static: review notification payload handling and what the app puts in the notification title and body. Dynamic: trigger a notification for a sensitive event with the device locked and read what is visible without unlocking.
**If failed:** Low to Medium. Anyone holding the phone can read what the notification carries, with no need to open the app.

### PLATFORM-5 - Links open only trusted destinations
**Verify:** Universal links and deep links validate the host and path, and the app does not open an arbitrary URL passed in as a link parameter.
**How:** Static: review the associated domains list and every handler that opens a URL from incoming link data. Dynamic: send the app a link with an unexpected host and a link that carries an unrelated URL as a parameter, and watch where it goes.
**If failed:** Medium. A crafted link can send the user to a phishing page inside a flow they trust, or trigger screens that were meant to be reached only from inside the app.

---

## MASVS-CODE — Code Quality

### CODE-1 — No debug code in release builds
**Verify:** No `NSLog`/`print` with internals, no `#if DEBUG` backdoors, debug flags off in the release scheme.
**How:** Static: search for debug symbols, check the release build configuration.
**If failed:** Low. Debug output is STORAGE-3 waiting to happen.

### CODE-2 — Standard exploit mitigations are on
**Verify:** PIE, ARC, and stack canaries are enabled (Xcode defaults; confirm nobody disabled them).
**How:** Static: check build settings and the binary.
**If failed:** Low. Raises the cost of memory-corruption exploits.

### CODE-3 — No sensitive strings in the binary
**Verify:** `strings` output shows endpoints and UI text, not secrets, internal URLs, or debug credentials.
**How:** Static: `strings` on the release binary plus MobSF string analysis.
**If failed:** Medium. See CRYPTO-1.

### CODE-4 — Third-party dependencies are inventoried and current
**Verify:** `Package.resolved` / `Podfile.lock` reviewed; no libraries with known critical CVEs.
**How:** Static: review the lockfiles against public advisories.
**If failed:** Medium. Your app inherits its dependencies' vulnerabilities.

---

## MASVS-RESILIENCE — Reverse Engineering Defenses

These apply based on the threat model, not to every app. A consumer social app and a banking app do not need the same answers. Document the decision either way.

### RESILIENCE-1 — Jailbreak detection, if the risk warrants it
**Verify:** The app detects common jailbreak artifacts and responds per policy (warn, limit, or refuse).
**How:** Dynamic: run on a jailbroken test device.
**Note:** Detection is bypassable by design. It raises the bar; it is not a wall.

### RESILIENCE-2 — Tamper detection on the binary, if warranted
**Verify:** Integrity checks detect repackaged or modified IPAs.
**How:** Dynamic: patch the binary, resign, and run.
**Note:** Same caveat as above. Useful for fraud-sensitive apps, theater for others.

### RESILIENCE-3 — Anti-debugging, if warranted
**Verify:** The app resists casual debugger attachment (e.g., `ptrace` deny).
**How:** Dynamic: attach lldb to the running app.
**Note:** Slows analysts down; does not stop them.

---

## MASVS-PRIVACY — Privacy

### PRIVACY-1 — Data collection matches the privacy disclosure
**Verify:** The data the app and its third-party SDKs collect matches what the App Store privacy label and the app privacy page say, and tracking across other companies' apps or sites only starts after the App Tracking Transparency prompt is accepted.
**How:** Static: list the analytics, ads, and crash reporting SDKs in the project and compare their data types against the privacy label. Dynamic: run the app fresh and note when the tracking prompt appears and what network calls happen before any choice is made.
**If failed:** Medium. Undisclosed collection is an App Store rejection risk and a trust problem with users, even when no security flaw is involved.

### PRIVACY-2 - Permission prompts match the feature in use
**Verify:** Camera, photos, location, contacts, and microphone access are requested only when the user starts a feature that needs them, and each purpose string in Info.plist explains the use in plain words.
**How:** Static: read the purpose strings in Info.plist. Dynamic: install fresh, walk each feature, and note when each prompt appears.
**If failed:** Low to Medium. Early or vague prompts train users to grant access without a reason, and they are a common App Store review question.

### PRIVACY-3 - Deleting an account removes the user's data
**Verify:** An in-app account deletion option exists where the app lets users create an account, and deletion removes or anonymizes the user's personal data on the server, not just the local copy on the phone.
**How:** Static: review the account settings flow and the deletion request the app sends. Dynamic: create a test account, add data, delete the account, then try signing in again and check that the old data is not offered back when signing up again with the same email.
**If failed:** Medium. Data kept after a deletion request breaks the privacy promise the app made, and account deletion in the app is an App Store requirement where accounts can be created there.

### PRIVACY-4 - Sensitive values do not sit in the clipboard
**Verify:** Passwords, tokens, and one-time codes are not copied to the general clipboard by default, and any copy the app does offer is marked so it expires or stays local to the device where the platform allows it.
**How:** Static: review pasteboard writes and the flags set on them. Dynamic: copy a sensitive value in the app, then paste into another app and check what arrives and how long it stays available.
**If failed:** Low to Medium. The clipboard is shared space, so a secret left there can be read by other apps or pasted into the wrong place by mistake.

### PRIVACY-5 - Crash and analytics reports carry no sensitive content
**Verify:** Crash logs, analytics events, and error reports do not include tokens, passwords, full message bodies, or other personal content, and event names describe the action without copying user data into them.
**How:** Static: review what the crash and analytics calls attach to each report. Dynamic: force a crash and trigger common events, then read the reports that were sent and check the fields line by line.
**If failed:** Medium. Reports leave the device and sit in third party dashboards, so anything copied into them is stored outside the app controls.

### PRIVACY-6 - Exports and shares include only the user's own data
**Verify:** A data export, share sheet action, or document share from the app includes only data that belongs to that user, and it does not attach debug logs, other users' content, or hidden metadata the user did not choose to share.
**How:** Static: review what the export and share code gathers before sending. Dynamic: create data in two test accounts where the app allows it, export from one, and read the file line by line for anything from the other account or from the device.
**If failed:** Medium. An export leaves the app under the user's name, so extra data in it is a disclosure the user caused without knowing.

### PRIVACY-7 - Location stays approximate unless precise is needed
**Verify:** The app uses approximate location by default and asks for precise location only for a feature that cannot work without it, and it does not keep a location history beyond what that feature needs.
**How:** Static: review the location calls and the accuracy level each one requests. Dynamic: grant approximate location only, walk each feature, and note which ones still work and which ones ask for more.
**If failed:** Medium. Precise location and location history can show where a person lives and works, so collecting more than the feature needs is a privacy risk on its own.

### PRIVACY-8 - Photos and files stay limited to what the user picks
**Verify:** The app asks for the limited photo picker or a document picker where it can, instead of full photo library or file access, unless a feature truly needs the wider access.
**How:** Static: review the photo and file access calls and the permission each one requests. Dynamic: pick a single photo through the limited picker, walk each feature that uses photos or files, and note which ones still ask for full access.
**If failed:** Low to Medium. Full library access exposes photos and files the user never meant to share with the app, when the feature only needed the one item they picked.

### PRIVACY-9 - Sensitive content is not indexed for system search
**Verify:** Private messages, account details, and other sensitive content are not donated to Spotlight, Siri, or Shortcuts in a way that shows the content itself in search results or on the lock screen.
**How:** Static: review Core Spotlight, NSUserActivity, and App Intents donations and what title and text each one carries. Dynamic: create sensitive content in the app, lock the device, then search for a word from that content from the home screen and check what is shown before unlocking.
**If failed:** Low to Medium. Indexed content can appear outside the app to anyone holding the phone, even when the app itself is locked or protected by biometry.

### PRIVACY-10 - A changed privacy choice takes effect
**Verify:** When the user turns off tracking, revokes a permission in Settings, or opts out inside the app, the related collection stops and the app does not keep collecting in the background under the old choice.
**How:** Static: review what each opt out and permission check controls in code. Dynamic: grant a permission and use the feature, then revoke it in Settings or opt out in the app, restart the app, and watch through a proxy whether the related calls and uploads stop.
**If failed:** Medium. A choice that is shown in the app but not honoured in code leaves the user with a privacy setting that does not do what it says.

### PRIVACY-11 - Old data is deleted when it is no longer needed
**Verify:** Personal data that is no longer needed for the purpose it was collected for is deleted or anonymized on a set schedule, and old backups age out instead of holding deleted data for good.
**How:** Static: review the retention rules in code and any server jobs that delete old records. Dynamic: create a test record, set its date past the retention limit, run the deletion job or wait for it, and check that the record is gone from the app and not offered back on a new sign in.
**If failed:** Medium. Data kept past its use stays exposed to breaches, backups, and support access long after the user has any benefit from it, and a deletion promise in the privacy page does not match what the system does.


### PRIVACY-12 - Third party SDKs collect only what is disclosed
**Verify:** Analytics, crash reporting, and advertising SDKs added to the app collect only the data named in the privacy disclosure, and no SDK sends identifiers or usage data before the user has had the choice the disclosure promises.
**How:** Static: list every third party SDK in the project and compare its default data collection with the privacy disclosure and the App Store privacy labels. Dynamic: run the app behind a proxy on first launch, before any consent or sign in, and note which SDK endpoints receive data.
**If failed:** Medium. An SDK collecting more than the disclosure says, or collecting before consent, makes the privacy labels wrong even when the app's own code handles user data with care.


### PRIVACY-13 - Personal data in backups is protected or excluded
**Verify:** Files that hold personal data are either encrypted before they can be backed up or marked excluded from iCloud and local backups, so a backup copy does not become a second, weaker place to read the data from.
**How:** Static: review which files the app writes for personal data and whether the backup exclusion flag is set on them. Dynamic: make a device backup after adding test data, then check whether those files appear in the backup in readable form.
**If failed:** Medium. Data that is protected in the app but plain in a backup can be read by anyone with access to that backup, without opening the app at all.

### PRIVACY-14 - The user can get a copy of their data
**Verify:** A user who asks for a copy of their personal data gets the full set the app holds about them, in a readable format, within the time the privacy page promises.
**How:** Static: review the data export request flow and what records it gathers. Dynamic: create a test account, add data across the app's features, request the export, and read the file to check nothing the app collected is missing.
**If failed:** Medium. A partial export leaves the user unable to see or move what the app holds about them, and a missing or broken export breaks the privacy promise the app made.

### PRIVACY-15 - Support requests carry only what support needs
**Verify:** A support email, feedback form, or diagnostics report sent from inside the app includes only the details support needs to fix the problem, and it does not attach tokens, full logs, or other users' data by default.
**How:** Static: review what the support and diagnostics code attaches before sending. Dynamic: send a test support request from the app and read the message and its attachments line by line for anything the user did not choose to send.
**If failed:** Low to Medium. A support message leaves the app and lands in an inbox or ticketing system, so anything extra in it is a disclosure the user did not agree to.

### PRIVACY-16 - Data shared with other companies is named in the disclosure
**Verify:** The privacy disclosure names every company that receives personal data from the app and what each one gets, and no personal data goes to a company that is not named there.
**How:** Static: list the analytics, ads, crash reporting, and payment SDKs in the project and compare their destinations against the privacy disclosure. Dynamic: run the app behind a proxy on first launch and after sign in, and note every endpoint that receives personal data.
**If failed:** Medium. Data sent to a company the disclosure does not name breaks the privacy promise even when the app's own code handles user data with care, and it is a common App Store review question.

### PRIVACY-17 - Data collected for one purpose is not reused for another
**Verify:** Data collected for the feature the user agreed to is used only for that feature, and it is not reused for ads, marketing, or a new feature without a fresh choice from the user.
**How:** Static: trace where each collected field flows after it is collected, and check the destination matches the stated purpose. Dynamic: use the feature, then check that no new use appears, such as the data showing up in ad targeting or a marketing list.
**If failed:** Medium. Reusing data for a purpose the user never agreed to breaks the privacy promise even when the collection itself was disclosed, and it is hard for the user to notice after the fact.


### PRIVACY-18 - The contact list is not uploaded whole
**Verify:** When a feature needs contacts, the app sends only the contacts and fields that feature needs, and it does not upload the user's whole address book to find a few matches.
**How:** Static: review the contacts code and what it sends to the server. Dynamic: grant contacts access with a test address book, run the feature behind a proxy, and check whether contacts the user never picked leave the device.
**If failed:** Medium. The address book holds other people's names, numbers, and email addresses, and those people never agreed to be uploaded.

### PRIVACY-19 - The app does not read the clipboard without a paste
**Verify:** The app reads the clipboard only when the user pastes or taps a control that clearly uses the copied content, and it does not read the clipboard on launch or when returning to the foreground.
**How:** Static: review pasteboard reads and check what triggers each one. Dynamic: copy a marker value in another app, launch the app and switch back to it, and watch for a paste prompt or any sign the marker was read before a paste action.
**If failed:** Medium. The clipboard often holds passwords, codes, and private text copied for another app, so reading it without a paste takes data the user never offered to this app.

### PRIVACY-20 - Shared photos do not carry hidden location data
**Verify:** When the app shares or uploads a photo the user picked, location metadata in the file is removed unless the feature needs it and the user was told it would be sent.
**How:** Static: review the share and upload code for metadata handling. Dynamic: pick a test photo with location data in it, share or upload it through the app, then inspect the file that arrives and check whether the location fields are still there.
**If failed:** Medium. A photo shared for one purpose can quietly tell every reader where it was taken, including the user's home.


### PRIVACY-21 - Recording starts only on a clear action
**Verify:** Camera and microphone recording starts only when the user takes a clear action to record, it stops when the user ends it or leaves the feature, and no recording runs in the background without a visible sign.
**How:** Static: review where capture sessions are started and stopped, and what happens when the app moves to the background. Dynamic: open the feature without recording, leave it, and lock the device while recording, watching the system recording indicator each time.
**If failed:** High. Recording the user without a clear action takes audio or video they never agreed to give, and it is the kind of failure that ends trust in the app.

## Writing up a failed check

Name the check by its ID, such as STORAGE-2, so the reader can find the exact check in this list. Say what you saw, where you saw it, and how you confirmed it, then give the severity from the check and the fix in plain words. Keep the evidence short and free of real user data: a screenshot or log line that proves the point is enough, and anything sensitive in it should be covered before the report is shared.


### PRIVACY-22 - Calendar and reminders access stays limited to the feature
**Verify:** Calendar and reminders access is requested only when the user uses a feature that needs it, the app reads or writes only the calendars and lists that feature needs, and event titles or notes are not sent to analytics or logs.
**How:** Static: review where calendar and reminder access is requested and which stores are read. Dynamic: deny access and confirm the rest of the app still works, then allow it and confirm only the expected calendar or list is touched.
**If failed:** Medium. Broad calendar access exposes private plans that the feature never needed.

### PRIVACY-23 - Health data is read only for the feature shown
**Verify:** Health data is requested only when the user opens a feature that needs it, the app asks for only the types that feature uses, and health values are not sent to analytics, ads, or logs.
**How:** Static: review where health access is requested and which types are listed. Dynamic: deny access and confirm the rest of the app still works, then allow one type and confirm other types stay unread.
**If failed:** High. Health data is among the most private data on the phone, and broad access exposes far more than the feature needs.

---
## Reference

- OWASP MASVS v2 (the source standard for these categories)
- OWASP MASTG (the testing guide: how to actually run these checks)
- OWASP Mobile Top 10 (the risk list behind the priorities)

Checklist version: 1.0. Built from real iOS assessment work. PRs welcome: if a check is wrong or missing, say so with evidence.

## Marking a check not applicable

Mark a check not applicable only when the feature it covers is truly absent, and write the reason next to the mark. For example, a check on stored tokens does not apply to an app with no account and no token, and the note should say so. If the feature exists but could not be tested, mark the check as not tested instead, name what blocked the test, and leave it open. A quiet not applicable mark with no reason reads the same as a pass to the next reviewer.
