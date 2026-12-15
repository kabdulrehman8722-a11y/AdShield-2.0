# AdShield 2.0 – Android project

Target: OPPO / Android 11 and newer, with Google Chrome as the intended browser.

## What this package is

This is an Android Studio/Gradle source project with a GitHub Actions workflow that can compile a debug APK in the cloud. It is **not itself an APK** and has not been compiled or tested on a physical OPPO phone in this environment.

## Current implementation scope

- Android `VpnService` local VPN permission flow.
- DNS-based filtering for a small built-in list of known advertising domains.
- DNS forwarding for non-blocked IPv4 UDP DNS queries.
- Start/stop controls and a persistent foreground notification.
- GitHub Actions workflow to build a debug APK.

## Important limitations (do not treat as a production 99% blocker)

This code is an engineering prototype. It currently handles IPv4 UDP DNS only. It does not yet provide a full hosts/adblock filter parser, robust IPv6/TCP DNS handling, encrypted DNS interception, HTTP(S) content filtering, reliable click interception, or guaranteed popup suppression. It cannot remove ads served from the same host as the video or embedded directly into streams. It may not work with Chrome Secure DNS enabled. A full production release needs protocol testing, crash handling, filter-list parsing/updating, Android-version testing, and security review.

## Build the APK without installing Android Studio

1. Create a GitHub account if you do not already have one.
2. Create a new empty repository named `AdShield-Android`.
3. Upload the contents of this folder to the repository (not the ZIP file itself).
4. Open the repository's **Actions** tab.
5. Run the **Build AdShield APK** workflow, or push a commit to the `main` branch.
6. When the workflow completes, open its run and download the `AdShield-debug-apk` artifact.
7. Extract the artifact ZIP and install `app-debug.apk` on the OPPO phone. Android may ask you to allow installation from the browser/file manager.

The workflow creates a **debug APK**, suitable for testing. A public release APK should be signed with a private release key; never publish that key or commit it to GitHub.

## Chrome testing

For initial DNS-filter testing, Chrome's Secure DNS may bypass the Android VPN DNS path. Temporarily disable Chrome → Settings → Privacy and security → Use secure DNS, if that setting is enabled. Test ordinary sites first. Stop AdShield if connectivity breaks.

## Privacy

The prototype forwards allowed DNS queries to Cloudflare DNS (`1.1.1.1`). It does not decrypt HTTPS or inspect page contents. DNS providers can observe DNS lookups sent to them.
