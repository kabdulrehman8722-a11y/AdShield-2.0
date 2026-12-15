# AdShield 2.0 — Fixed Product Specification

This specification is the fixed scope for the AdShield 2.0 final release. New features are not added during implementation unless required to correct a defect or meet a requirement below.

## Target
- OPPO phone running Android 11.
- Android minimum supported by the current project: API 26 (Android 8.0).
- Google Chrome remains the user's preferred browser.
- APK is built in Codemagic; no Android Studio, USB debugging, or local Gradle setup is required.

## Included requirements
1. A foreground Android VpnService with clear permission, start, stop, reconnect, and failure states.
2. DNS-based filtering for known advertising and tracking domains using maintained, remotely updateable domain blocklists.
3. Safe blocklist parsing, domain/subdomain matching, update validation, last-known-good list retention, and a user allowlist/custom blocklist.
4. DNS processing for IPv4 and IPv6 UDP traffic. Unsupported DNS transports (including TCP DNS if not implemented) must fail safely and be documented; do not silently claim they are filtered.
5. DNS forwarding through a documented upstream resolver, with network sockets excluded from the VPN tunnel to prevent routing loops.
6. A simple dashboard showing actual VPN state, blocklist update state, total DNS queries, blocked queries, and recent blocked domains. Counters must represent observed DNS queries, not webpage ads.
7. Chrome compatibility guidance. Chrome Secure DNS may bypass the Android system resolver; explain how to configure Chrome to use system DNS for filtering.
8. Privacy-conscious implementation: no contacts, photos, messages, credentials, or unrelated device data collection; disclose that the configured DNS resolver receives domain lookups.
9. Build and release checks for install, VPN permission, start/stop, DNS allow/block behavior, network recovery, and Android 11 compatibility.

## Explicit limitations / not promised
- This is DNS filtering, not an HTTP(S) content blocker.
- It cannot reliably remove first-party ads, ads embedded in video streams, JavaScript redirects, click overlays, or popups served from an allowed/first-party domain in Chrome.
- It cannot guarantee a percentage such as 99% ad blocking.
- Chrome's own Secure DNS/DoH can bypass system DNS filtering.
- The dashboard's blocked count is DNS-domain blocking count, not a count of all advertisements removed.

## Release rules
- Keep the existing `main` branch unchanged during development.
- Develop on `adshield-2.0-final`.
- Do not generate interim APKs for cosmetic or speculative changes.
- Run code/static checks and protocol tests before the single release-candidate cloud APK build.
- A successful Gradle build is not proof of safe or effective filtering. The APK must be installed and tested on the OPPO Android 11 phone before calling it final.
- Any changes after the release-candidate test must be limited to genuine defects and require retesting.
