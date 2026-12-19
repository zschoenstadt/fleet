# iPad removal password prototype

This fork tests one shared removal password for all iPads enrolled through **Company-owned** QR/Safari. It's off by default. It follows [Apple's password payload example](https://developer.apple.com/documentation/devicemanagement/profileremovalpassword) and never sets `PayloadRemovalDisallowed`.

## Build a local test image

Use a trusted, clean clone on Linux x86-64 with existing local Docker access. A shallow clone works. Run from the repository root:

```sh
bash tools/fleet-docker/build-ipad.sh
```

The script requires four CPUs, 12 GiB of available RAM, and 20 GiB of free disk space. It builds committed `HEAD` in a disposable container limited to two CPUs and 8 GiB. It needs public dependency downloads, not host Go, Node.js, or credentials. Stop if a check fails. Don't grant extra privileges.

Look for `Verified fleet-local:5.0.0-ipad-<short SHA>` after the offline version, revision, and binary checksum checks. The script doesn't start Fleet, push the image, or deploy it.

## Removal settings

Set `FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE` to the path of a protected, read-only file that Fleet can read. Leave it unset or empty for standard Fleet behavior. The file must contain one nonblank UTF-8 line. Fleet ignores one final LF or CRLF. Keep the password in a password manager. Signing doesn't encrypt the profile, so don't capture or log response bodies.

Fleet checks the reported product during enrollment. Normal SCEP renewals use Fleet's current iPadOS and manual enrollment records, including for existing iPads. Fleet excludes Personal, automated, migrated, and enrollment-reference renewals. These records don't prove supervision or the original enrollment route. Use this only where all eligible iPads are supervised and should share the password.

Fleet queues a marker, not the password. It reads the file before signing the OTA response or delivering a marked renewal. A missing, unreadable, or invalid file or a signing error stops protected delivery. Check failed renewals before certificate expiry. Clearing the setting blocks pending marked renewals. New renewals use standard Fleet behavior. Changing the file or reverting the image doesn't update installed profiles. Retain the old password until replacement and recovery are confirmed.

Synthetic tests cover profile contents and signing. They don't establish iPadOS acceptance, password enforcement online or offline, recovery, or persistence after replacement. Don't deploy without a separate recovery plan and an authorized device test.
