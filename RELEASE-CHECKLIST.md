# AdShield 2.0 release-readiness checklist

This checklist is intentionally not marked complete.

- [ ] Build succeeds in GitHub Actions.
- [ ] Install and launch on OPPO Android 11.
- [ ] VPN permission grant/revoke behavior tested.
- [ ] Start/stop and reboot behavior tested.
- [ ] DNS allowed-domain resolution tested.
- [ ] Blocked-domain NXDOMAIN behavior tested.
- [ ] Chrome Secure DNS bypass behavior documented and tested.
- [ ] IPv6 DNS and TCP DNS behavior implemented or explicitly handled.
- [ ] Filter-list parser and safe update mechanism implemented.
- [ ] Allowlist and false-positive recovery implemented.
- [ ] Battery, memory, and network failure behavior tested.
- [ ] Release signing key securely created and stored outside source control.
- [ ] Signed release APK tested on target device.
- [ ] Privacy policy and permissions reviewed.
