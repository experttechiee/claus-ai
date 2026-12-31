# Dhanvika.AI (v27.2.0 · Build 60)

On-device neural workspace + adaptive cloud intelligence for Android, built with **React 18 + TypeScript + Vite + Capacitor 6**.

## Download
- **Portal:** https://experttechiee.github.io/claus-ai/
- **Latest Release (APK Package):** https://github.com/experttechiee/claus-ai/releases/download/v27.2.0/dhanvika-ai-v27.2.0-apk.zip
- **Complete Bundle:** https://github.com/experttechiee/claus-ai/releases/download/v27.2.0/dhanvika-ai-v27.2.0-complete-bundle.zip

## Highlights
- **Hybrid Offline + Online Command Engine:** Instant local dimensional unit conversion (handles dotted abbreviations like `k.m.`, full names, and `to/in/into`), safe arithmetic/percentage/GST math, date/time/timezone queries, word counts, and Base64 transforms — running in parallel with frontier cloud models when online.
- **Fast In-App Browser (Home Tab):** Collapsible daily-use site categories, fitted inline compact menu (`⋮`), copyright-safe built-in plugin toggles (Tracker Shield, Reader Mode, Force Dark CSS, Copy-Clean, Desktop Site), and an **AES-GCM encrypted local Save Password vault**.
- **Forge (Synthesis & Fetch):** Viewport-fitted AI Mode selector (all modes visible without scrolling), compact circular icon actions (**Enhance**, **Live**, **Camera**, **Mic**) beside **Enter**, honest BYOK image endpoint routing (`POST /v1/images/generations`), and 21 App Bridges.
- **Pulse (Market Radar & Automation):** Compact Market Radar deck (educational/informational only, **not SEBI-registered advice**) with collapsed Global IST cities and lifted Pulse Control.
- **Vault (Local Core & Multi-Folder SAF):** Unified compact Local Core dialogue box (output directly above input), Multi-Folder Storage Access Framework (`+ Link Folder`), optional All-Files Access (`MANAGE_EXTERNAL_STORAGE`) for sideloaded builds, and On-Device Workbench visible above the fold.
- **Control Centre:** Zero nested blur stalls, deferred dropdown search, 7-OS visual profile switcher, built-in Android `BiometricPrompt` + salted PBKDF2 passcode lock, and Admin-only Compliance Hold panel.

## Build From Source
npm install
npm run build
npx cap sync android
cd android && ./gradlew assembleDebug

## Release Signing (`.aab` & Release APK)
Copy `android/keystore.properties.example` to `android/keystore.properties` (never commit your real `.jks` keystore or passwords to Git!), fill in your upload key details, and run:
cd android
./gradlew assembleRelease   # Signed APK
./gradlew bundleRelease     # Signed AAB (for Play Store / Indus Appstore)

## License
Released under the [MIT License](LICENSE).

## Disclaimer
Market Radar analytics and AI outputs are informational and educational only — not SEBI-registered investment, legal, or medical advice.
