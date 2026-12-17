# Omasecrets design and security review

Omasecrets is the C++ replacement for the secret-storage role used by Omarchy. It lives in this monorepo and is packaged as its own service and user-facing unlock program. It must not depend on GNOME or KDE components.

## Compatibility target

The minimum desktop contract is the freedesktop Secret Service API and the XDG Secret portal backend. Secret Service clients include browsers and applications using `libsecret`; the portal returns a stable, per-application master secret to sandboxed clients. The interfaces are documented by the [Secret Service specification](https://specifications.freedesktop.org/secret-service/latest/) and the [public XDG Secret portal specification](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.Secret.html) and its [backend interface](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.impl.portal.Secret.html).

The current credential manager also provides local and remote provider backends, a combined collection, an SSH agent, live TOTP files, passkeys through a virtual authenticator, PAM-assisted unlock, and a FUSE view of SSH metadata. Omasecrets initially targets Secret Service and the Secret portal; each other enabled workflow needs an explicit replacement or removal decision before that workflow is retired.

## Assets and boundaries

| Asset or boundary | Contents and trust assumption |
| --- | --- |
| Encrypted vault | Secret Service items, attributes, aliases, and per-application portal secrets. Stored under the user's data directory with owner-only permissions. |
| Unlocked process memory | Derived encryption key and decrypted item values. Accessible to the same user and root; the service cannot protect secrets from a compromised process running as the same user. |
| Session D-Bus | Secret Service requests from local applications. D-Bus authenticates the Unix peer, but all applications running as the same Unix user share the user's authority. Secret values must not be logged. |
| XDG portal broker | The portal forwards a sandbox application's identity and a writable file descriptor. Trust the identity only when the call arrives from the configured portal service; do not expose the implementation interface as an unrestricted direct API. |
| Unlock UI and password input | A user supplied vault password crosses from the UI to the service for key derivation. It must not be placed in command-line arguments, environment variables, logs, persistent files, or crash reports. |
| Legacy migration | Existing GNOME Keyring and credential-manager data may be encrypted or unlocked. Import is explicit, happens only after the source has been unlocked, and writes the new ciphertext atomically. No plaintext export file is allowed. |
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

- Store one versioned encrypted vault. Derive a 256-bit key from the user's vault password with Argon2id and a random salt; encrypt the serialized vault with libsodium's XChaCha20-Poly1305 and a fresh random 192-bit nonce on every save. Keep the derived key in memory only while unlocked so item updates do not retain the password or repeat Argon2id. Put KDF parameters and the format version in authenticated associated data. Bound password input to 1024 bytes and the version 1 vault file to 64 MiB; reject unsupported or excessive KDF parameters before derivation.
- Keep decrypted values and derived keys only while unlocked. Clear mutable buffers on lock, on session shutdown, and after failed derivation. Lock on explicit request, session logout, and suspend; do not use an idle polling timer.
- Make the service own `org.freedesktop.secrets` on the user bus. Use per-session object paths, validate caller ownership, implement the protocol prompt lifecycle, and return errors for unsupported transfer algorithms rather than silently changing semantics.
- Make the portal backend separately selectable in `portals.conf`. It accepts calls only from the portal broker, reuses imported per-application portal keys, and stores a stable 64-byte secret per authenticated application ID in the encrypted vault.
- Use a separate Qt Quick unlock window. The daemon owns its private control name and claims the Secret Service name only when available; it never displays UI in a privileged process. A denied or cancelled prompt leaves the vault locked.

The current implementation uses D-Bus activation for the daemon and the separate unlock window. The unlock window has no application-menu or login-autostart desktop entry; a locked Secret Service client request activates it through the service's private `org.omarchy.SecretsUnlock` name. The private `org.omarchy.Secrets1` interface exposes `Status`, `Initialize`, `ImportLegacy`, `Unlock`, and `Lock` on the Secret Service root path through the daemon’s private `org.omarchy.SecretsDaemon` name. The daemon takes one snapshot of whether an external provider owns `org.freedesktop.secrets` at activation and uses it both to defer name ownership and to block empty-vault initialization. It subscribes to name changes, then rechecks ownership to close the startup/subscription race. After a successful import, it claims the standard name if the provider has already released it; otherwise it waits for the release signal and claims it then. Passwords travel as a bounded byte array on the user session bus; the unlock client clears its mutable UTF-8 buffers after each request, and the daemon copies accepted input into zeroing storage before deriving a key. This private interface is available to same-user processes and does not replace the Secret Service or portal authorization checks. The daemon keeps collection and item metadata in memory after suspend while clearing every secret value. On cold start, when a locked vault has not yet loaded metadata, `SearchItems` holds the lookup, activates the unlock window, and replies with matching paths after unlock; client disconnects and explicit cancellation release pending lookups. `ReadAlias` returns stable object paths while metadata is loaded without retaining decrypted credentials. Alias removal uses the protocol's `/` object-path sentinel. The service supports collection creation/deletion and properties, alias operations, collection and service searches, item creation/replacement, item properties, `GetSecret`, `SetSecret`, `Delete`, and service-level `GetSecrets`. Secret transfers support `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7`, with a 32 MiB plaintext limit. DH sessions use the Secret Service specified IETF group, HKDF-SHA256, and AES-128-CBC with PKCS#7 padding. This transfer encryption is not protection against an active same-user bus attacker. Locked collection/item unlock requests return per-caller prompt objects; the prompt launches the same unlock window, and a successful unlock or an authenticated UI cancellation completes every pending prompt. The XDG Secret portal backend is registered separately and accepts `RetrieveSecret` only from the current `org.freedesktop.portal.Desktop` owner. It reuses migrated `org.freedesktop.portal.Secret` items keyed by `app_id`; new app secrets are stable 64-byte values stored in the encrypted vault and written to the supplied descriptor. Requests made while locked wait for on-demand initialization or unlock; a client can cancel them through the private interface. An isolated `secret-tool` smoke test verifies DH session negotiation, store, lookup, lock, and unlock. A real `xdg-desktop-portal` frontend session verified host-app registration, public `Secret.RetrieveSecret`, writable FD transport, distinct app IDs, and stable secrets across repeated calls, vault lock and unlock, and daemon and session-bus restart. Flatpak sandbox app-ID discovery remains unverified, so do not enable the service as the system keyring yet.

Legacy migration recognizes configured Rosec vault files, GNOME Keyring files under `$XDG_DATA_HOME/keyrings`, and items from a running external Secret Service provider. Rosec providers are decrypted before the primary vault receives an encrypted recovery copy and is adopted in place; secondary vault files stay untouched. GNOME Keyring files are authenticated with the supplied password and read without modifying their sources. The iterative GNOME Keyring key derivation keeps digest intermediates in zeroing buffers, including on error paths. When multiple sources are present, their collections and items are merged into one destination while preserving the original files. Imported providers become separate Secret Service collections. Wrong passwords and unsupported/corrupt keyring files abort before writing the new vault. The running-provider path aborts if any collection or item cannot be read, avoiding a partial migration. Rosec config files using `include` are currently not imported; an existing config still blocks empty-vault initialization, so unsupported configuration cannot silently create a blank store.
- Keep storage encryption independent from optional provider encryption. Remote provider tokens must not be cached in plaintext in the vault's metadata or diagnostic output.

## Recovering the original Rosec vault

During an in-place Rosec adoption, Omasecrets keeps a byte-for-byte encrypted backup beside the configured primary vault. Its filename is `<primary-vault>.rosec-original-<id>.vault`, and its mode is 0600. The source vault is replaced with the native Omasecrets format only after the combined migration has succeeded.

To return to a Rosec-compatible provider, first stop Omasecrets and disable its D-Bus activation so it no longer owns `org.freedesktop.secrets`. Set `vault` to the primary path from `$XDG_CONFIG_HOME/rosec/config.toml` and `backup` to the matching `.rosec-original-*.vault` file, then run:

```sh
test ! -e "$vault.omasecrets-current"
test ! -e "$vault.restore"
cp -- "$vault" "$vault.omasecrets-current"
install -m 600 -- "$backup" "$vault.restore"
mv -f -- "$vault.restore" "$vault"
```

Keep the Omasecrets ciphertext and the encrypted backup. Reactivate a provider that understands the existing Rosec configuration, confirm that its items are readable, and only then decide whether to remove either copy. This restores the original primary Rosec vault; secondary vault and keyring sources were never modified by Omasecrets.

## Recovering GNOME Keyring and active-provider data

GNOME Keyring files under `$XDG_DATA_HOME/keyrings` and Rosec secondary vaults are read without being moved or deleted. Import requires the existing keyring password; Omasecrets cannot decrypt an unavailable, corrupt, or locked source without it. If import reports a source error, keep those original files and the existing provider installed, fix or restore the source with its compatible provider, then retry. Do not initialize a new empty vault while legacy data is still detected.

Import from a running Secret Service also reads items through the public protocol and does not delete them from that provider. If you need to return to it, stop Omasecrets and disable its D-Bus activation before re-enabling the previous provider. Keep all source files until the imported collections have been verified in Omasecrets.

## Unlock decision

The old Omarchy setup creates a passwordless GNOME Keyring. Keeping that behavior would remove meaningful at-rest protection, so Omasecrets must not silently reproduce it. The selected model prompts for a vault password only when a client needs a locked collection or item; it does not open the unlock window at login. There is no PAM handoff or login-password reuse.

The prompt must be explicit, leave the vault locked if cancelled, and clear mutable password buffers after key derivation. Browser secrets become available after unlock.

## Release gates

- Implement and verify the Secret Service methods used by `libsecret`, Chromium, Firefox, and existing desktop clients against the published API.
- [x] Verify the public Secret portal through a real `xdg-desktop-portal` frontend and host-app Registry, including authenticated application IDs, descriptor transport, and stable secrets across vault lock cycles and service restarts.
- [ ] Verify application-ID discovery from a Flatpak sandbox before enabling Omasecrets as the system keyring.
- Review D-Bus authorization, prompt completion, size limits, lock behavior, memory clearing, and interrupted atomic writes before enabling the service by default.
- Import legacy data only through an explicit, authenticated migration path; document how users recover if the old keyring is already unavailable.
- Inventory enabled legacy credential-manager features and providers before changing package defaults; retain unsupported workflows until they have an explicit replacement or removal decision.
