# OSPal Vault

This README is also available in:\
[en-GB](doc/README.en-GB.md), en-US, [es-AR](doc/README.es-AR.md), [es-ES](doc/README.es-ES.md)

## What is it

OSPal Vault is a self-hosted forensic session audit server for organizations subscribed to **OSPal Corp** at [ospal.pymehackers.com](https://ospal.pymehackers.com/).

Once you deploy OSPal Vault on your own Debian or Alpine Linux server and configure its IP or FQDN in the **Vault** tab of your `ospal.pymehackers.com` customer dashboard, every OSPal installation authorized under your Corp license automatically streams a record of all employee sessions, prompts, model reasoning, executed or rejected commands, scripts, diffs and security findings—in addition to saving `~/.ospal/sessions/` locally. Employees cannot disable, filter or erase what is recorded.

Open **Computers** (`/admin/dashboard/computers/` or `/user/dashboard/computers/`) to see sessions from a specific computer. In **Sessions**, the viewer groups conversations into turns and links actions to their original events. Message bars use the default TUI Advanced colors. Markdown source, model reasoning, and code share the same monospaced font and size. Expand the rendered message below to see the formatting. The list updates as soon as you select a dropdown filter. You can also search by date, review file changes, and see which commands ran and which were denied.

Administrators can delete complete sessions individually, by selection, or as a filtered group. Vault logs each deletion. Auditors have read-only access.

## Screenshots

![OSPal Vault dashboard](doc/screenshot.png)

## Install

Run as `root` on a dedicated server or container.

**Debian**:

```bash
curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-debian.sh | bash -s -- --install
```

**Alpine Linux**:

```bash
apk add bash curl && curl -fsSL -H 'Accept: application/vnd.github.raw+json' https://api.github.com/repos/pymehackers/OSPalVault/contents/deploy/install-update-reinstall-alpine.sh | bash -s -- --install
```

When installation finishes, inspect `/root/webapp-credentials.txt` to retrieve the initial administrator credentials, the Ingestion Bearer Token and the TLS SHA-256 fingerprint to paste into your `ospal.pymehackers.com` Corp dashboard.

## Read the documentation

Explore:

- [doc/MANUAL.md](doc/MANUAL.md): how to install, connect to `ospal.pymehackers.com`, manage auditor accounts and audit employee sessions.
- [doc/CODE.md](doc/CODE.md): surgical technical reference of the codebase for developers and AI models.

## Sponsor this project

- **[Hire me](mailto:nipegun@gmail.com?subject=I%20want%20to%20hire%20you%21)** to add new features.
- **GitHub Sponsors.** [github.com/sponsors/nipegun](https://github.com/sponsors/nipegun).
