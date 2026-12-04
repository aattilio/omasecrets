# Omasecrets design and security review

Omasecrets is the C++ replacement for the secret-storage role used by Omarchy. It lives in this monorepo and is packaged as its own service and user-facing unlock program. It must not depend on GNOME or KDE components.

## Compatibility target

The minimum desktop contract is the freedesktop Secret Service API and the XDG Secret portal backend. Secret Service clients include browsers and applications using `libsecret`; the portal returns a stable, per-application master secret to sandboxed clients. The interfaces are documented by the [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest/) and the [XDG Secret portal specification](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.impl.portal.Secret.html).

Rosec currently provides more than those two interfaces: local and remote provider backends, a combined collection, an SSH agent, live TOTP files, passkeys through a virtual authenticator, PAM-assisted unlock, and a FUSE view of SSH metadata. The monorepo plan currently names only Secret Service and the Secret portal. Do not remove or uninstall Rosec until each of its enabled Omarchy workflows has an Omasecrets replacement or an explicit removal decision.

## Assets and boundaries

| Asset or boundary | Contents and trust assumption |
| --- | --- |
| Encrypted vault | Secret Service items, attributes, aliases, and per-application portal secrets. Stored under the user's data directory with owner-only permissions. |
| Unlocked process memory | Derived encryption key and decrypted item values. Accessible to the same user and root; the service cannot protect secrets from a compromised process running as the same user. |
| Session D-Bus | Secret Service requests from local applications. D-Bus authenticates the Unix peer, but all applications running as the same Unix user share the user's authority. Secret values must not be logged. |
| XDG portal broker | The portal forwards a sandbox application's identity and a writable file descriptor. Trust the identity only when the call arrives from the configured portal service; do not expose the implementation interface as an unrestricted direct API. |
| Unlock UI and password input | A user supplied vault password crosses from the UI to the service for key derivation. It must not be placed in command-line arguments, environment variables, logs, persistent files, or crash reports. |
| Legacy migration | Existing GNOME Keyring and Rosec data may be encrypted or unlocked. Import is explicit, happens only after the source has been unlocked, and writes the new ciphertext atomically. No plaintext export file is allowed. |
| Optional providers and privileged agents | Network provider credentials, SSH signing keys, TOTP seeds, passkey private keys, and any privileged HID/PAM bridge have separate network, IPC, and privilege boundaries. They require individual designs before being enabled. |

## Threats and required controls

| Abuse path | Impact | Required control before release |
| --- | --- | --- |
| A local process reads the vault file or a backup | Offline recovery of browser passwords, tokens, and private keys | Authenticated encryption with a per-vault random salt and nonce; memory-hard password KDF; owner-only atomic file writes; never persist the derived key. |
| A client requests another client's secret or guesses object paths | Secret disclosure or unauthorized mutation | Apply Secret Service ownership and property rules on every method; validate object paths and sessions; compare attributes only within the caller's authorized collections; never treat an object path as a bearer token. |
| A sandboxed app supplies a forged application ID to retrieve portal material | Cross-application secret reuse and sandbox isolation loss | Accept portal requests only through the portal broker's D-Bus identity; bind a random 32-byte master secret to the broker-authenticated app ID; preserve it across vault lock/unlock. |
| A hostile local client floods prompts, requests, or large payloads | Denial of service or user deception | Bound item sizes, attribute counts, payload sizes, outstanding prompts, and per-client work; serialize unlock prompts; rate-limit repeated failures. |
| Unlock password leaks through handoff, diagnostics, or crash handling | Immediate compromise of the vault | Choose one documented unlock path; avoid argv/environment handoff; clear mutable password buffers and key material; keep prompts out of logs and telemetry. |
| Import writes partially or exposes plaintext during migration | Lost or leaked credentials | Require explicit source unlock and user confirmation; stream records into encrypted temporary state; fsync and atomic rename; retain the encrypted source until verification and user-directed cleanup. |
| Optional provider, SSH, TOTP, passkey, PAM, or FUSE subsystem crosses its boundary unsafely | Network credential theft, signing misuse, privilege escalation, or secret exfiltration | Keep optional features disabled until their protocol, authorization, process isolation, and recovery behavior have a separate reviewed design. |

## Proposed storage and lifecycle

- Store one versioned encrypted vault. Derive a 256-bit key from the user's vault password with Argon2id and a random salt; encrypt the serialized vault with libsodium's XChaCha20-Poly1305 and a fresh random 192-bit nonce on every save. Keep the derived key in memory only while unlocked so item updates do not retain the password or repeat Argon2id. Put KDF parameters and the format version in authenticated associated data. Bound the version 1 vault file to 64 MiB and reject unsupported or excessive KDF parameters before derivation.
- Keep decrypted values and derived keys only while unlocked. Clear mutable buffers on lock, on session shutdown, and after failed derivation. Lock on explicit request, session logout, and suspend; do not use an idle polling timer.
- Make the service own `org.freedesktop.secrets` on the user bus. Use per-session object paths, validate caller ownership, implement the protocol prompt lifecycle, and return errors for unsupported transfer algorithms rather than silently changing semantics.
- Make the portal backend separately selectable in `portals.conf`. It accepts calls only from the portal broker and stores one random master secret per authenticated application ID in the encrypted vault.
- Use a separate Qt Quick unlock window. The daemon owns the bus name and never displays UI in a privileged process. A denied or cancelled prompt leaves the vault locked.
- Keep storage encryption independent from optional provider encryption. Remote provider tokens must not be cached in plaintext in the vault's metadata or diagnostic output.

## Unlock decision required

The old Omarchy setup creates a passwordless GNOME Keyring. Keeping that behavior would remove meaningful at-rest protection, so Omasecrets must not silently reproduce it. The implementation is waiting for one user decision:

1. Prompt for a vault password after login (recommended): explicit unlock, no login-password handoff, and browser secrets become available after unlock.
2. Unlock through a PAM handoff: automatic unlock after password authentication, but requires reviewed SDDM/PAM integration and careful password lifetime handling.
3. Keep secrets only in session memory: no persistent credentials; applications must reauthenticate after logout.

The choice changes browser startup behavior, migration, and recovery. No persistent vault format or PAM integration should be treated as final until this is settled.

## Release gates

- Implement and verify the Secret Service methods used by `libsecret`, Chromium, Firefox, and existing desktop clients against the published API.
- Exercise the Secret portal through `xdg-desktop-portal`, verifying the authenticated application ID and stable master secret across service restarts and vault lock cycles.
- Review D-Bus authorization, prompt completion, size limits, lock behavior, memory clearing, and interrupted atomic writes before enabling the service by default.
- Import legacy data only through an explicit, authenticated migration path; document how users recover if the old keyring is already unavailable.
- Inventory the installed Rosec features and providers before changing package defaults or deleting any local Rosec checkout.
