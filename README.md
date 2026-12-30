# ksocle-immuable-app

*[Version française](README.fr.md)*

The part shared by all the k\* server applications: sign-in, administration, backup, updates and the common look.
You do not install it: each application already contains it.

## What it brings to an application

| Function | In short |
|---|---|
| **Sign-in** | Local accounts, two-factor codes, Active Directory, single sign-on (Keycloak, Entra ID, Pocket ID and others) |
| **Backup** | Encrypted backup of the application to a folder, SMB, NFS or SFTP, by hand or on a schedule |
| **Updates** | Tells you when a new version exists and installs it when you ask |
| **Security** | Lists the known vulnerabilities of the embedded components |
| **Setup** | First-start wizard, or a ready-made setup file |
| **Alerts and log** | E-mail alerts, syslog, history of administration actions |
| **Interface** | Light and dark themes, English and French |

Not every application offers every function.

## Where it runs

- **Appliance** (ISO, OVA, USB image): inside the application image, signed and read-only, on top of
  [socle-immuable-debian](https://github.com/komavil/socle-immuable-debian).
- **Docker**: inside the application image.

## For developers

- [Add it to an application](docs/integration.md) (in French)
- [Administration functions](docs/admin.md) (in French)
- [Appliance functions](docs/appliance.md) (in French)
- [Changelog](CHANGELOG.md)

In the code, the Python package is named `ksocle`.

## Licence

[AGPL-3.0-or-later](LICENSE). Authors: Gregory Roche, Claude Code.
