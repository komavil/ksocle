# Changelog — ksocle-immuable-app

## 0.6.0

First version, not released yet.

- **Sign-in**: local accounts, two-factor codes, Active Directory, single sign-on (Keycloak, Entra ID, Pocket ID and others),
  including a provider whose certificate is signed by your own company.
- **Sign-in protection**: the password is asked again to turn two-factor codes on or off; password attempts are limited without
  letting a stranger lock the administrator out.
- **Active Directory**: groups are recognised by account name, DN or SID, and checked again every 15 minutes.
- **Backup**: encrypted backup of the application, by hand or scheduled, to a folder, SMB, NFS or SFTP.
- **Updates**: from the interface, for appliances and for Docker, with automatic return to the previous version.
- **Security**: known vulnerabilities of the embedded components; the administration interface can close itself if the sign-in is affected.
- **Appliance**: signed configuration with history, timed root and SSH access, factory reset, HTTPS certificate import, alerts by e-mail.
- **Setup**: first-start wizard, or a setup file prepared with an offline page.
- **Interface**: light and dark themes, English and French.
