# iPad removal password prototype

This fork tests one shared removal password for supervised iPads enrolled through **Company-owned** QR/Safari. It's off by default. It follows [Apple's password payload example](https://developer.apple.com/documentation/devicemanagement/profileremovalpassword) and never sets `PayloadRemovalDisallowed`.

## Build a local test image

Use a trusted, clean clone on Linux x86-64 with existing local Docker access. A shallow clone works. Run from the repository root:

```sh
bash tools/fleet-docker/build-ipad.sh
```

The script requires four CPUs, 12 GiB of available RAM, and 20 GiB of free disk space. It builds committed `HEAD` in a disposable container limited to two CPUs and 8 GiB. It needs public dependency downloads, not host Go, Node.js, or credentials. Stop if a check fails. Don't grant extra privileges.

Look for `Verified fleet-local:5.0.0-ipad-<short SHA>` after the offline version, revision, and binary checksum checks. The script doesn't start Fleet, push the image, or deploy it.

## Removal settings

`FLEET_MDM_IPAD_REMOVAL_UDIDS` lists device UDIDs separated by commas. Only list supervised iPads that use this enrollment route. Fleet checks the bound UDID and reported iPad product during OTA enrollment. Normal SCEP renewals use the list again, not the original certificate. They exclude Personal, automated enrollment assignments, migrations, and enrollment references. The list is an operator assertion, not proof of supervision or enrollment history.

`FLEET_MDM_IPAD_REMOVAL_PASSWORD_FILE` points to a protected, read-only file containing one nonblank UTF-8 line. Fleet ignores one final LF or CRLF. Keep the password in a password manager. Signing doesn't encrypt the profile, so don't capture or log response bodies.

Fleet queues a marker, not the password. It reads the file before signing the OTA response or delivering a marked renewal. A missing, unreadable, or invalid file or a signing error stops delivery. Check failed renewals before certificate expiry. Keep both settings consistent across restarts. Removing a UDID blocks its pending marked renewal but returns future generations to stock behavior. Changing the file or reverting the image doesn't update installed profiles. Retain the old password until replacement and recovery are confirmed.

Synthetic tests cover profile contents and signing. They don't establish iPadOS acceptance, password enforcement online or offline, recovery, or persistence after replacement. Don't deploy without a separate recovery plan and an authorized device test.
