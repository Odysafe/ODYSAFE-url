<div align="center">

<img src="application/app/web/static/cti/logo-c.png" alt="ODYSAFE" width="100">

# ODYSAFE-URL

**Investigate a URL. Observe its behavior. Preserve the evidence.**

`SELF-HOSTED` · `CHROMIUM` · `YARA-X / IOC / DNS` · `EN / FR`

[**Install**](#quick-start) &nbsp; · &nbsp; [Interface](#interface-preview) &nbsp; · &nbsp; [Architecture](#how-it-works) &nbsp; · &nbsp; [DNS](#dns-reputation) &nbsp; · &nbsp; [Commands](#everyday-commands) &nbsp; · &nbsp; [Credits](#acknowledgements)

</div>

> **Linux amd64 · AppArmor · Docker Engine 25+ · Compose 2.20.2+**
>
> Add **Buildx** only to build with `start-latest.dh`.
> Python, Chromium and Xpra run inside the containers.
>
> Windows, macOS and ARM are not validated.

A self-hosted workspace for opening URLs inside an analysis browser.

Observe what happens, then review the collected evidence in a local interface.

It is designed for analysts who want to answer a simple question:

**What really happened when this URL was opened?**

<br>

## Why use it

Inspect browser behavior with saved evidence.

| Without ODYSAFE-URL | With ODYSAFE-URL |
|:--|:--|
| You only see the final page | You can inspect requests, hosts, redirects and browser activity |
| Scripts and downloads are easy to miss | Scripts, files and other evidence are preserved for review |
| Detections are spread across separate tools | IOC, YARA-X and DNS findings are reviewed alongside the capture |
| Results are difficult to document | Investigations can be exported as XLSX reports |

<details>
<summary><b>What a suspicious URL can do</b></summary>

A suspicious URL can:

- redirect the browser several times,
- load external scripts,
- contact multiple domains,
- trigger downloads,
- show different behavior than the final page suggests.

ODYSAFE-URL helps you inspect those actions with saved evidence instead of relying only on a final URL, a screenshot, or a reputation score.

</details>

<br>

## What the application does

**Capture → Inspect → Correlate → Export**

<details>
<summary><b>Explore the full feature list</b></summary>

ODYSAFE-URL allows you to:

- submit a URL for analysis,
- open it in a dedicated Chromium capture environment,
- run the capture in automatic or interactive mode,
- review HTTP activity, hosts, relations and evidence,
- compare saved content with YARA-X rules,
- compare observed values with IOC indicators,
- check domains with selected DNS reputation providers,
- export a report while keeping the original evidence locally.

The interface is available in **English** and **French**.

</details>

<br>

## Interface preview

<table>
<tr>
<td width="50%" align="center"><a href="application/images/1.png"><img src="application/images/1.png" alt="Choose a URL, capture mode and network policy" width="100%"></a><br><br><b>01 · Start an investigation</b><br>Choose your URL, browser and capture policy.</td>
<td width="50%" align="center"><a href="application/images/2.png"><img src="application/images/2.png" alt="Investigation overview and preserved evidence" width="100%"></a><br><br><b>02 · Review the evidence</b><br>Inspect requests, files and detection signals.</td>
</tr>
<tr>
<td colspan="2" align="center"><a href="application/images/3.png"><img src="application/images/3.png" alt="Network activity and relationships between hosts and requests" width="85%"></a><br><br><b>03 · Follow the network activity</b><br>Explore contacted hosts, redirects and resource relationships.</td>
</tr>
</table>

<p align="center"><sub>Click any preview to view the full image.</sub></p>

<br>

## Typical investigation workflow

1. **Submit** — open **Analyze**, enter a URL and choose a capture policy.

2. **Observe** — keep **Interactive**, or choose **Automatic** for a 9-second observation. Start the capture.

3. **Review** — open the completed entry in **Investigations** and inspect its evidence and detections.

4. **Export** — save a report when needed.

> A missing detection **does not prove that a site is safe**. ODYSAFE supports investigation and analyst judgment.

<br>

## How it works

<p align="center">
  <a href="application/images/High-Level%20Architecture.png">
    <img src="application/images/High-Level%20Architecture.png" alt="High-level ODYSAFE-URL architecture: interface, orchestration, Chromium, evidence storage, post-capture detection and reporting" width="650">
  </a>
</p>

**Capture first. Enrich afterwards.** DNS checks add context to domains recorded during the browser session.

<p align="center"><sub>Click the diagram to view the full image.</sub></p>

---

<a id="quick-start"></a>

<br>

## Quick start · choose an installation method

| What you want | Start here | What gets installed |
| --- | --- | --- |
| A normal installation with the versions we tested | [Clone the repository and run `sh start.dh`](#install-stable) | The fixed release images. The first run downloads the release ZIP if the images are missing. |
| Refresh approved dependencies | [Clone the repository and run `sh start-latest.dh`](#install-source) | A new build with approved updates and a capture validation. |
| Install on a computer with no Internet | [Download and transfer the release ZIP](#install-offline) | The same fixed release images, already included in the ZIP. |

For a fresh host, use the [all-in-one installation blocks](#all-in-one-installation--choose-your-linux-distribution) below. For an existing Docker host, use the detailed installation methods. Public captures and external DNS checks require Internet access.

### All-in-one installation · choose your Linux distribution

For a fresh, Internet-connected **amd64 Linux VM with AppArmor enabled**, select your distribution below and copy **one complete block** into its terminal as your regular user (with `sudo` access). No separate Git clone or Docker preparation is needed.

If you are unsure which distribution you use, run `cat /etc/os-release` and `uname -m` first.

| Distribution | Validated release (recommended) | Approved dependency updates |
| --- | --- | --- |
| Ubuntu 22.04 / 24.04 / 26.04 / 26.10 | [Stable](#ubuntu-stable) | [Latest](#ubuntu-latest) |
| Debian 13 (Trixie) | [Stable](#debian13-stable) | [Latest](#debian13-latest) |
| Debian 12 (Bookworm) | [Stable](#debian12-stable) | [Latest](#debian12-latest) |
| No Internet on target | [Offline installation](#install-offline) | Not available |

- **Stable** downloads the fixed v1.0.0 release if needed. **Latest** rebuilds the images with approved updates and validates a capture and requires Buildx.
- Use a dedicated VM; allow at least 20 GiB of free disk space before building as a practical starting recommendation, not a measured minimum. Check with `df -h .`.
- These commands assume that `~/ODYSAFE-url` does not already exist. For an existing installation, use the update commands below instead. A new clone alone does not reset existing Docker volumes or installation settings.
- Do not switch Docker package sources on a host running other workloads without planning the migration. Docker group membership grants root-equivalent access.
- Ubuntu 26.04.1 was tested through a clean latest build and startup on 12 December 2026. Other distributions retain the validation status in the [host preparation section](#host-preparation-before-git-clone-or-package-extraction). On a Debian 13 host, cloning and image downloads worked but the build failed at DNS resolution inside Docker; a complete Debian 13 deployment is not yet demonstrated.

The blocks use `sg docker` to apply the Docker group for the installation command immediately. Your existing terminal may still require `newgrp docker` or a logout/login afterwards.

#### Ubuntu 22.04 / 24.04 / 26.04 / 26.10

Uses Ubuntu packages and enables `universe`. If your available packages do not meet the minimum versions, consult the official Docker installation instructions for Ubuntu in the host preparation section.

<a id="ubuntu-stable"></a>

<details>
<summary><b>Stable · install and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y software-properties-common &&
sudo add-apt-repository -y universe &&
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose-v2 &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
(command -v sg >/dev/null || sudo apt install -y util-linux-extra) &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor)' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start.dh'
```

</details>

<a id="ubuntu-latest"></a>

<details>
<summary><b>Latest · build and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y software-properties-common &&
sudo add-apt-repository -y universe &&
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose-v2 docker-buildx &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
(command -v sg >/dev/null || sudo apt install -y util-linux-extra) &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor) && docker buildx version && docker run --rm debian:trixie-slim apt-get update' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start-latest.dh'
```

</details>

#### Debian 13 (Trixie)

Uses Debian packages. Debian does not use Ubuntu’s `universe` repository or `docker-compose-v2` package name.

<a id="debian13-stable"></a>

<details>
<summary><b>Stable · install and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor)' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start.dh'
```

</details>

<a id="debian13-latest"></a>

<details>
<summary><b>Latest · build and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose docker-buildx &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor) && docker buildx version && docker run --rm debian:trixie-slim apt-get update' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start-latest.dh'
```

</details>

#### Debian 12 (Bookworm)

Uses the [official Docker APT repository](https://docs.docker.com/engine/install/debian/#install-using-the-repository), because the standard Bookworm Docker package is below the required minimum. These blocks are for a fresh host without conflicting Docker packages or a duplicate Docker repository entry. If conflicts exist, stop and follow Docker’s migration instructions; the commands do not automatically remove conflicting packages.

<a id="debian12-stable"></a>

<details>
<summary><b>Stable · install and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils &&
sudo install -m 0755 -d /etc/apt/keyrings &&
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc &&
sudo chmod a+r /etc/apt/keyrings/docker.asc &&
printf '%s\n' 'Types: deb' 'URIs: https://download.docker.com/linux/debian' 'Suites: bookworm' 'Components: stable' 'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/docker.asc' | sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null &&
sudo apt update &&
sudo apt install -y --no-remove docker-ce docker-ce-cli containerd.io docker-compose-plugin &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor)' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start.dh'
```

</details>

<a id="debian12-latest"></a>

<details>
<summary><b>Latest · build and start</b></summary>

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils &&
sudo install -m 0755 -d /etc/apt/keyrings &&
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc &&
sudo chmod a+r /etc/apt/keyrings/docker.asc &&
printf '%s\n' 'Types: deb' 'URIs: https://download.docker.com/linux/debian' 'Suites: bookworm' 'Components: stable' 'Architectures: amd64' 'Signed-By: /etc/apt/keyrings/docker.asc' | sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null &&
sudo apt update &&
sudo apt install -y --no-remove docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin &&
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER" &&
sg docker -c 'docker version && docker compose version && dpkg --compare-versions "$(docker version --format "{{.Server.Version}}")" ge 25 && dpkg --compare-versions "$(docker compose version --short | sed "s/^v//")" ge 2.20.2 && (docker info --format "{{json .SecurityOptions}}" | grep -qi apparmor) && docker buildx version && docker run --rm debian:trixie-slim apt-get update' &&
cd "$HOME" &&
git clone https://github.com/Odysafe/ODYSAFE-url.git &&
cd ODYSAFE-url &&
sg docker -c 'ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet && sh start-latest.dh'
```

</details>

#### After installation · all distributions

When the installer prints `ODYSAFE is ready`, open **https://localhost:8443**. The first visit may display a self-signed certificate warning. For a remote VM, use the [SSH tunnel procedure](#deployment--vm--remote-access).

Apply your new group membership to the current terminal (or log out and back in):

```bash
newgrp docker
```

Then run:

```bash
cd "$HOME/ODYSAFE-url" &&
docker ps -a &&
sh tools/status.sh &&
df -h / &&
curl -k -sS -o /dev/null -w 'HTTP %{http_code}\n' https://localhost:8443/
```

The HTTP check uses GET; `curl -I` sends HEAD and may return 405 even when the interface works. `-k` is used only for this local self-signed TLS diagnostic.

For a latest build, the all-in-one block also checks APT connectivity inside a disposable Docker container before starting the build. If the check or build reports `Temporary failure resolving 'deb.debian.org'`, inspect host and Docker DNS before retrying. Do not disable AppArmor or the firewall as a workaround. Do not restart Docker on a shared host without accounting for other services.

```bash
getent hosts deb.debian.org
sg docker -c 'docker run --rm debian:trixie-slim getent hosts deb.debian.org'
sg docker -c 'docker run --rm debian:trixie-slim apt-get update'
```

If the failure has been resolved, retry from the existing checkout:

```bash
cd "$HOME/ODYSAFE-url" &&
sg docker -c 'sh start-latest.dh'
```

The detailed installation methods below remain available for existing Docker hosts, offline deployment and troubleshooting.

---

### Host preparation (before `git clone` or package extraction)

ODYSAFE-URL is designed for a dedicated Linux amd64/x86_64 machine or virtual machine. The project is installed in the directory where you clone or extract it; Docker stores images and persistent data in its own local Docker storage.

For sizing, use the [measured resource usage](#measured-resource-usage). On the tested VM with 2 vCPUs, the containers used 263 MiB of RAM at idle and reached a 952 MiB peak in the interactive fixture. These figures describe the containers. The host, browser and other applications also need memory. Disk usage depends on the Docker images, capture evidence and backups. Source builds also use temporary storage and build cache.

#### Install Docker Engine and Compose

If Docker is already installed, start with the verification steps below. For a fresh installation, identify your release with `cat /etc/os-release` and choose one package source.

| Host release (amd64) | Package source | ODYSAFE validation |
|:--|:--|:--|
| Ubuntu 26.04 LTS (Resolute) | Ubuntu packages | Full build, startup, captures and restart tested on Ubuntu 26.04.1 |
| Ubuntu 22.04 LTS (Jammy), 24.04 LTS (Noble) and 26.10 (Stonking) | Ubuntu packages with `universe` and release updates enabled | APT installation simulated successfully |
| Debian 13 (Trixie) | Debian packages | APT installation simulated successfully |
| Debian 12 (Bookworm) | Docker's official APT repository | APT installation simulated successfully. Debian's standard `docker.io` is below the Engine 25 minimum. |

The APT checks used clean amd64 distribution images on 7 December 2026. They confirm package availability and dependency resolution. Starting the Docker daemon, checking host AppArmor and running ODYSAFE on each release require a VM or host running that release. Chromium, Xpra and the application dependencies run inside the ODYSAFE images. For another release, check Docker's supported OS list for its exact codename and verify the host prerequisites before building. [Ubuntu package index](https://packages.ubuntu.com/search?keywords=docker) · [Debian 13 Docker Engine](https://packages.debian.org/trixie/docker.io) · [Docker OS requirements for Ubuntu](https://docs.docker.com/engine/install/ubuntu/#os-requirements) · [Docker OS requirements for Debian](https://docs.docker.com/engine/install/debian/#os-requirements)

<details>
<summary><b>Ubuntu 22.04, 24.04, 26.04 and 26.10 · Ubuntu APT packages</b></summary>

Enable the Ubuntu `universe` component if needed. Install the packages for your release, including its enabled updates repository. [Ubuntu package index](https://packages.ubuntu.com/search?keywords=docker-compose-v2)

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose-v2 docker-buildx
```

</details>

<details>
<summary><b>Debian 13 (Trixie) · Debian APT packages</b></summary>

Debian 13 provides Compose v2 under the package name `docker-compose`. Use the `docker compose` CLI to verify the plugin. [Debian package index](https://packages.debian.org/trixie/docker-compose)

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker.io docker-compose docker-buildx
```

</details>

<details>
<summary><b>Debian 12 (Bookworm) or older distribution packages · Official Docker APT repository</b></summary>

Use this route if the packages available from your distribution fall below the required versions. Debian 12's standard `docker.io` package is one example. Follow Docker's instructions for your distribution to configure the signed APT repository and, if switching package sources, handle conflicts with installed packages. [Docker for Ubuntu](https://docs.docker.com/engine/install/ubuntu/#install-using-the-apt-repository) · [Docker for Debian](https://docs.docker.com/engine/install/debian/#install-using-the-apt-repository) · [Debian 12 package](https://packages.debian.org/bookworm/docker.io)

```bash
sudo apt update &&
sudo apt install -y ca-certificates curl git unzip apparmor-utils docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
```

Buildx is required for `start-latest.dh`. For either validated release installation, omit `docker-buildx` or `docker-buildx-plugin` from the package command.

</details>

<details>
<summary><b>All supported systems · Enable Docker and verify access</b></summary>

After the package installation succeeds, start Docker and add the installing user to the `docker` group. Membership gives root-equivalent access to this host. [Docker post-installation guide](https://docs.docker.com/engine/install/linux-postinstall/#manage-docker-as-a-non-root-user)

```bash
sudo systemctl enable --now docker &&
sudo usermod -aG docker "$USER"
```

Sign out and back in to apply the group change, including in an SSH session. To apply it immediately in a new shell, run `newgrp docker`. If Ubuntu 26.04 reports that `newgrp` is missing, install `util-linux-extra` first or reconnect. [Ubuntu package file list](https://packages.ubuntu.com/resolute-updates/amd64/util-linux-extra/filelist)

Run these checks as the user who will start ODYSAFE:

```bash
docker version
docker compose version
docker info --format '{{json .SecurityOptions}}'
```

Check that the **server** reports Docker Engine **25+**, Compose reports **2.20.2+**, and Docker lists **AppArmor**. For a source build, also run `docker buildx version`. On an Internet-connected host, `docker run --rm hello-world` verifies that the daemon can pull and run a container.

After cloning or extracting ODYSAFE, check that your Compose version can parse the actual service configuration. Run this from the ODYSAFE directory. The placeholder is only used for configuration validation.

```bash
ODYSAFE_INSTALL_TOKEN=compat-check docker compose -f application/compose.json config --quiet
```

This configuration check passed with Compose 2.20.2, 2.26.1, 2.40.3 and 5.8.1. The end-to-end results below are for Ubuntu 26.04.1.

| If you see | Check |
|:--|:--|
| `Unable to locate package docker-compose-plugin` | On Ubuntu's own repositories use `docker-compose-v2`. On Debian 13 use `docker-compose`. The `docker-compose-plugin` package comes from Docker's official APT repository. |
| `docker compose` is unavailable or rejects `start_interval` | Verify which APT source supplied Docker and update its Compose plugin to 2.20.2 or newer. |
| `Unit docker.service does not exist` or `group 'docker' does not exist` after a package error | Resolve the APT error and finish installing Docker Engine before running the service or group commands. |
| `permission denied` on `/var/run/docker.sock` | Run `id -nG` to check the current session. If `docker` is absent, apply the group change above and retry `docker info` without `sudo`. |

</details>

---

<a id="install-stable"></a>

### A · Install the validated release online

```bash
git clone https://github.com/Odysafe/ODYSAFE-url.git
cd ODYSAFE-url
sh start.dh
```

With Docker and Compose ready, the first run uses `curl` and `unzip` to fetch and verify the fixed release ZIP if the Docker images are missing. It imports the five images and starts the application. Later runs reuse the installed images and keep the same data. The download requires the ZIP and its checksum to be available in the release assets. [ODYSAFE-URL v1.0.0 on GitHub](https://github.com/Odysafe/ODYSAFE-url/releases/tag/v1.0.0)

<details>
<summary><b>Versions included in the validated v1.0.0 images</b></summary>

| Component | Version |
| --- | --- |
| ODYSAFE-URL | 1.0.0 |
| Python | 3.15.2 |
| Playwright | 1.65.3 |
| Chromium / Chrome for Testing | 159.0.8154.6 |
| FastAPI | 0.165.2 |
| Uvicorn | 0.56.0 |
| Jinja2 | 3.1.6 |
| HTMX | 2.0.11 |
| SQLite | 3.46.1 |
| YARA-X | 1.25.0 |
| har2tree | 1.43.1 |
| dnspython | 2.9.2 |
| ODYSAFE data schema | 14 |

</details>

<a id="install-source"></a>

### B · Try the latest upstream releases

<details>
<summary><b>Install from source with start-latest.dh</b></summary>

```bash
git clone https://github.com/Odysafe/ODYSAFE-url.git
cd ODYSAFE-url
sh start-latest.dh
```

Every run requires Internet access and Docker Buildx. The script refreshes Python 3.13 base images and APT packages. Python dependencies retain their validated constraints, except certificate and timezone data (certifi and tzdata). PlaywrightCapture and har2tree use the bundled source. Playwright and its matching Chromium revision remain pinned, and HTMX uses the bundled asset. To update the browser or other pinned packages, update the validated constraints and run the capture tests. Before replacing image tags, the script runs a real headless capture against an isolated local fixture and checks the mandatory artifacts and HAR. Previous image tags are retained as `:previous`.

Run `git pull --ff-only` first if you also want to update the ODYSAFE source. Use `sh start-latest.dh --build-only` to build without starting services.

On an existing installation, use the same Compose project and installation configuration. After building, the script replaces the containers and keeps the existing data volumes. Let active captures finish before switching. A failed build leaves the running containers in place. If the build succeeds but startup fails, check `sh tools/logs.sh`. You can restart the validated images with `sh start.dh` when they are available and can read the existing database schema.

</details>

<a id="install-offline"></a>

### C · Install on an air-gapped computer

The ZIP includes the application, scripts and all five Docker images. On a computer with Internet access, download these two files. [ODYSAFE-URL v1.0.0 on GitHub](https://github.com/Odysafe/ODYSAFE-url/releases/tag/v1.0.0)

```bash
release=https://github.com/Odysafe/ODYSAFE-url/releases/download/v1.0.0
curl -fLO "$release/odysafe-url-1.0.0-linux-amd64.zip"
curl -fLO "$release/odysafe-url-1.0.0-linux-amd64.zip.sha256"
```

Transfer both files to the isolated computer. With Docker and Compose already installed, run the following in the directory containing the files:

```bash
sha256sum -c odysafe-url-1.0.0-linux-amd64.zip.sha256 &&
unzip odysafe-url-1.0.0-linux-amd64.zip &&
cd odysafe-url &&
sh start.dh --offline
```

If the isolated computer has no `unzip`, verify the checksum and extract the ZIP on the connected computer. Transfer the whole extracted `odysafe-url` directory, then run `sh start.dh --offline` inside it on the isolated computer.

**First start:** Docker verifies and imports the bundled images, with the tools already installed.

**No host Python installation, Buildx or dependency downloads are needed.**

**Requires:** only the common runtime requirements above.

> Download the **complete release**, not just the Git repository. Use a trusted publisher: a checksum detects corruption, not impersonation.

<details>
<summary><b>↻ Update an offline installation</b></summary>

Stop the current installation with `./stop`. Obtain, verify and extract the new release as above. From the **new release directory**, explicitly import its images and start:

```bash
./start.dh --offline --load-images ./images.tar
```

Your existing secret, certificates and Docker data volumes are reused.

Back up important evidence before an upgrade.

</details>

<br>

<details>
<summary><b>↓ Save disk space after importing the images</b></summary>

From the extracted release directory:

```bash
./start.dh --offline --remove-image-archive
```

After successful startup, this removes **only** the extracted `images.tar` and its checksum.

Docker images, the release inventory, certificates and investigations remain available.

Keep the downloaded release archive if you need to reinstall offline.

</details>

---

### Open the interface

After starting ODYSAFE, wait until the terminal prints `ODYSAFE is ready`, then open:

```text
https://localhost:8443
```

To stop the application later, run `./stop` from its directory. Your data is preserved.

### First start · your own installation

```text
Base images with tools installed
          ↓
Docker creates and starts the containers
          ↓
A unique local secret and TLS certificate are generated
          ↓
https://localhost:8443
```

| When | What happens |
|:--|:--|
| **In the download** | Tools and application code; no investigations, browser sessions, installation secret or private certificate |
| **At first start** | Your installation generates its own secret and TLS certificate |
| **Across restarts** | They persist locally; the certificate is renewed when needed |

> The local self-signed certificate may cause a browser warning on first access.

<br>

## Requirements

| Requirement | Details |
|:--|:--|
| Operating system | Linux x86_64 / amd64 with AppArmor enabled |
| Containers | Docker Engine **25+**, Docker Compose plugin **2.20.2+** |
| Permissions | A regular user allowed to run Docker commands |
| Docker Buildx | Required only for a source build |
| Internet access | Required to fetch the release, build with start-latest.dh or use public captures and external DNS checks. The extracted ZIP installs offline. |
| Browser | A modern desktop browser for the local interface |
| Installation location | Any local directory owned by the installing user; avoid network shares and removable media |

`start.dh`, `start-latest.dh` and `stop` use Docker Compose on the same host. The scripts use the Compose project and installation configuration to target the same containers and volumes, regardless of which supported APT installation route supplied Docker.

<details>
<summary><b>Check your Docker setup</b></summary>

```bash
docker version
docker compose version
docker info --format '{{json .SecurityOptions}}'
```

</details>

### Measured resource usage

Measured on 7 December 2026 with the refreshed images on Ubuntu 26.04.1 LTS, Docker Engine 29.1.3 and Compose 2.40.3. The VM had 2 vCPUs, 4.2 GiB RAM and 4 GiB swap. The measurements sum the 13 running containers of a separate ODYSAFE test installation. The existing installation, host desktop, Docker daemon and analyst’s browser are outside the totals.

| Workload | Samples | RAM median / peak | CPU median / peak |
|:--|--:|--:|--:|
| Idle after startup | 8 | 263 / 274 MiB | 4.7% / 17.1% |
| Automatic capture, 9-second observation | 7 | 851 / 877 MiB | 11.7% / 75.4% |
| Interactive capture, 25-second observation via Xpra | 15 | 817 / 952 MiB | 16.3% / 82.4% |

Each capture used the bundled `stage9.html` fixture with external DNS analysis disabled. Samples cover session startup through report finalization. The interactive test started Chromium through Xpra without a connected operator. A CPU value of 100% corresponds to one logical core. Peaks are the highest observed samples. Page complexity, downloads, enabled analyses and the host can change the results.

Run these commands from a terminal to see a current snapshot. The first command shows container CPU and RAM individually. The second reports Docker disk usage, including images, shared layers, volumes and build cache. Capture evidence and backups grow as you use the application.

```bash
docker stats --no-stream $(docker ps --filter label=com.docker.compose.project=odysafe-distribution -q)
docker system df -v
```

<br>

## Deployment · VM & remote access

For security and operational reasons, **we strongly recommend installing ODYSAFE-URL inside a dedicated Linux virtual machine (VM)** rather than directly on a physical workstation.

<details>
<summary><b>Why use a VM, and how to connect remotely</b></summary>

Running ODYSAFE-URL in a virtual machine provides an additional isolation layer when investigating potentially malicious URLs. It also simplifies deployment, maintenance, backups and centralized access.

This setup allows authorized users to access the ODYSAFE-URL web interface remotely from other computers without installing the application on each workstation.

By default, the interface is available locally at:

```text
https://localhost:8443
```

For remote access, users can establish a secure SSH tunnel to the virtual machine:

```bash
ssh -N -L 8443:127.0.0.1:8443 user@VM_IP_ADDRESS
```

Once connected, they can open `https://localhost:8443` in their browser.

**Security recommendations:**

- Use a dedicated Linux VM with AppArmor enabled.
- Restrict remote access to authorized users through SSH or VPN.
- Keep the application isolated from sensitive internal networks.
- Do not expose port 8443 directly to the public Internet.
- Regularly update the virtual machine and Docker environment.

**Note:** Remote access does not imply full multi-user support. The current release supports one active capture at a time and does not provide independent user accounts or isolated concurrent sessions.

</details>

<br>

## Capture modes

| Mode | Description | Best use |
|:--|:--|:--|
| **Interactive · default** | Interact with Chromium through Xpra during the selected time window | Pages that require manual actions |
| **Automatic · 9 seconds by default** | Observe the page, then save evidence and finish analysis automatically | Fast initial review |

<details>
<summary><b>Understand capture timing</b></summary>

The automatic duration starts when browser navigation begins. Browser startup, evidence finalization and enrichment add processing time.

Choose a longer observation in capture options when needed. Interactive sessions have their own duration: **90 seconds by default**.

</details>

<br>

## Detection engines

| Engine | Purpose |
|:--|:--|
| YARA-X | Search saved HTML, scripts and files with your own rules |
| IOC | Compare observed domains, URLs, IPs and file hashes with your indicators |
| DNS | Check domains against selected DNS security providers |

These engines provide **signals**, not absolute conclusions.

<br>

## DNS reputation

**DNS checks run after capture.** They add domain-level context to the recorded evidence.

| Scope | Details |
|:--|:--|
| **Input** | Public domain names observed during the investigation |
| **Queries** | `A` and `AAAA` records over DNS over HTTPS |
| **Boundary** | Checks do not inspect full URL paths or replace the browser network policy |

<details>
<summary><b>Six providers · configured profiles and interpretation</b></summary>

| Provider | Profile configured in ODYSAFE | How ODYSAFE uses the response |
|:--|:--|:--|
| **Quad9 Secure** | Secure · `9.9.9.9` | Threat-filtering signals, including supported Extended DNS Errors |
| **Cloudflare for Families** | Malware · `1.1.1.2` | Malware/phishing profile; interprets the `0.0.0.0` filtering response |
| **DNS4EU** | Protective · `86.54.11.1` | Protective profile; interprets documented warning-page addresses |
| **CleanBrowsing** | Security Filter · `185.228.168.9` | Security profile; compares an `NXDOMAIN` response with reference resolution |
| **Control D** | Free Malware p1 · `76.76.2.1` | Limited interpretation: keeps responses for review without treating a negative answer alone as a threat |
| **Cisco OpenDNS** | Public · `208.67.222.222` | Limited interpretation: keeps responses for review; this is not a configured enterprise Umbrella deployment |

These are the profiles actually configured in the [provider registry](application/app/dns/providers.py): adult, family and advertising filters are not used as substitutes for security signals. Provider selection and custom public resolvers are available in **Engines → DNS**.

</details>

<br>

<details>
<summary><b>How to read DNS results</b></summary>

| Response | Interpretation |
|:--|:--|
| Domain resolves | Does not prove safety |
| Error or timeout | Inconclusive |
| Generic negative answer | Does not prove malware |
| Providers disagree | Compare their policies and recorded evidence |

Correlate DNS responses with requests, saved content and YARA-X/IOC findings.

</details>

> **Privacy:** enabled checks disclose queried domain names to the selected providers.
>
> Review DNS settings for sensitive names. Results stay with the investigation; their reuse period is configurable (**24 hours by default**).

<br>

## Data and reports

**Investigations stay in local Docker volumes. Reports can be exported as XLSX.**

Stopping the application preserves its volumes, installed images and configuration.

<details>
<summary><b>What is stored</b></summary>

Persistent data includes:

- the investigation catalog,
- evidence files,
- YARA-X rules,
- IOC indicators,
- DNS results,
- local application settings.

</details>

<br>

<details>
<summary><b>Where the installation configuration lives</b></summary>

The configuration and secret stay **outside the repository**:

```text
${XDG_DATA_HOME:-$HOME/.local/share}/odysafe-url/installation.env
```

Override the path with `ODYSAFE_INSTALL_CONFIG` when needed.

This file is persistent configuration, not a disposable cache. `stop` keeps it, along with the Docker images and volumes.

</details>

<br>

## Everyday commands

| Task | Command |
|:--|:--|
| Start the validated release, downloading it if needed | `sh start.dh` |
| Start or prepare images with the network disabled for installation | `sh start.dh --offline` |
| Remove the imported archive after successful first start | `sh start.dh --offline --remove-image-archive` |
| Import images without starting services | `sh start.dh --prepare-only` |
| Refresh approved dependencies, build and start (Internet + Buildx) | `sh start-latest.dh` |
| Build the latest images without starting | `sh start-latest.dh --build-only` |
| Stop services | `sh stop` |
| Show status | `sh tools/status.sh` |
| Show logs | `sh tools/logs.sh` |

<br>

## Backup and restore

### Backup

```bash
sh tools/backup.sh /absolute/path/odysafe-backup.tar.gz
```

<details>
<summary><b>Restore a backup</b></summary>

```bash
sh start.dh --prepare-only
sha256sum -c odysafe-backup.tar.gz.sha256
sh tools/restore.sh /absolute/path/odysafe-backup.tar.gz
sh start.dh
```

</details>

<br>

## Troubleshooting

| Problem | Check |
|:--|:--|
| Docker permission denied | Verify `docker info` works as your regular user |
| AppArmor missing | Enable AppArmor on a supported host |
| Missing image | Use the complete offline release including `images.tar` and `images.tar.sha256` |
| Port already in use | Change the configured port and restart |
| Interactive capture not opening | Check service status and logs |
| Internal Server Error | Read `sh tools/logs.sh`; confirm that the images belong to the installed release |
| Disk usage increasing | Review stored evidence and backup important data |

<details>
<summary><b>How startup, updates and shutdown behave</b></summary>

- **Offline upgrade:** stop the application, extract the new release and run `sh start.dh --load-images ./images.tar`.

- **Source update:** run `sh start-latest.dh` after changing the source files.

- **Normal start:** `sh start.dh` reuses installed images or imports bundled images. From a source checkout, it downloads the fixed release when the images are missing. With `--offline`, use the extracted ZIP or already imported images.

- **Readiness and shutdown:** startup waits for health checks. Shutdown forwards termination signals and allows capture finalization within the existing 45-second grace period.

</details>

<br>

## Security notes

- Use ODYSAFE-URL only in an authorized investigation context.
- Public captures go through a filtering proxy.
- Private, loopback and reserved destinations are blocked on the public route.
- Captured evidence and backups may contain sensitive data.
- DNS checks may disclose queried domains to the selected providers when enabled.
- Container isolation reduces risk but does not eliminate it.

<br>

## Repository layout

<details>
<summary><b>Explore the source tree</b></summary>

```text
ODYSAFE-url/
├── README.md
├── start.dh
├── stop
├── tools/
├── LICENCES/
└── application/
    ├── compose.json
    ├── common.sh
    ├── docker/
    ├── app/
    ├── config/
    ├── rules/
    ├── repo/
    ├── tests/fixtures/
    ├── constraints-*.txt
    └── pyproject.toml
```

</details>

<br>

## Build a clean distribution ZIP

From the repository root on the maintainer’s machine, with Docker, Python 3.11+ and enough disk space for the images and archive:

```bash
sh start-latest.dh --release-build-only
python3 tools/package-offline.py dist/odysafe-url-1.0.0-linux-amd64.zip
(cd dist && sha256sum -c odysafe-url-1.0.0-linux-amd64.zip.sha256)
```

Validate the release images before sharing the ZIP and its checksum. The release-build option prepares the regular tags without starting services. The packager exports the five versioned images, checks the application files against the local source and excludes Git history, local installation configuration, databases, evidence, backups and development caches. It removes its staging files after completion. The ZIP includes both start scripts. A fresh installation creates its own secret, certificates and data volumes. Run `sh start.dh` again to reopen that installation with its saved local data.

To start with empty data on a machine that already runs ODYSAFE, choose a separate project name, configuration file and unused loopback ports. Use the same values for subsequent starts and stops in that shell.

```bash
export COMPOSE_PROJECT_NAME=odysafe-clean
export ODYSAFE_INSTALL_CONFIG="$HOME/.local/share/odysafe-clean/installation.env"
export ODYSAFE_WEB_PORT=9443 ODYSAFE_XPRA_PORT=15500 ODYSAFE_XPRA_INTERNET_PORT=15501
sh start.dh --offline
```

## Validation and maintenance

This release targets **one local installation per analyst**, with a loopback-only web console and one active capture at a time. Publishing the application for many installations is different from operating a shared multi-user service.

<details>
<summary><b>Test coverage and commands</b></summary>

Coverage includes:

- page rendering in both languages and invalid forms;
- capture defaults, Chromium capture and finalization on shutdown;
- detection workflows and XLSX/ZIP exports;
- bounded session history and repeated SQLite backups.

From `application/`, with the application dependencies installed:

```bash
python -B -m unittest discover -s tests -p 'test_*.py'
```

To run the full suite from the repository root after starting the standard stack:

```bash
docker run --rm --init --network odysafe-distribution-capture-test \
  --read-only --cap-drop ALL --security-opt no-new-privileges --shm-size 512m \
  --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m \
  --tmpfs /run:rw,nosuid,nodev,size=64m,uid=1000,gid=1000 \
  --tmpfs /home/odysafe:rw,nosuid,nodev,size=64m,uid=1000,gid=1000 \
  --env ODYSAFE_TEST_BROWSER=1 \
  --mount "type=bind,source=$PWD,target=/checkout,readonly" \
  --workdir /checkout/application --entrypoint python odysafe-source-interactive:1.0.0 \
  -B -m unittest discover -s tests -p 'test_*.py'
```

The test container uses temporary storage and the running fixture server. The executable `/tmp` allows the distribution tests to run their mock Docker CLI.

</details>

<br>

<details>
<summary><b>Backup retention and ongoing maintenance</b></summary>

**Retention:** the latest **14 daily SQLite backups** are kept.

**Evidence files:** use the full backup command above to include them.

**Operations:** monitor service status, free disk space and backup success. Test restoration before relying on a deployment.

**Updates:** rebuild and validate changed dependencies before rollout.

These checks are local regressions, not a large-scale load test or a guarantee against future defects.

</details>

<br>

## Acknowledgements

Thank you to the maintainers and communities behind the tools that make ODYSAFE-URL possible.

<details>
<summary><b>Capture, analysis and browser access</b></summary>

| Project / tool | Contribution |
|:--|:--|
| [PlaywrightCapture](https://github.com/Lookyloo/PlaywrightCapture) | Browser capture engine |
| [Playwright](https://playwright.dev/python/) and [Chromium](https://www.chromium.org/) | Browser automation and analysis browser |
| [har2tree](https://github.com/Lookyloo/har2tree) | HAR parsing and request relationships |
| [Lookyloo](https://github.com/Lookyloo/lookyloo) | Resource icons and adapted tree presentation |
| [YARA-X](https://github.com/VirusTotal/yara-x) | Content matching with YARA rules |
| [Xpra](https://xpra.org/) | Remote interactive browser display |
| [Squid](https://www.squid-cache.org/) | Filtering proxy for public captures |

</details>

<br>

<details>
<summary><b>Interface, reports and application libraries</b></summary>

| Project / tool | Contribution |
|:--|:--|
| [FastAPI](https://fastapi.tiangolo.com/), [Starlette](https://www.starlette.io/), [Uvicorn](https://www.uvicorn.org/) | Local web application and HTTP server |
| [Jinja](https://jinja.palletsprojects.com/) and [htmx](https://htmx.org/) | HTML templates and interface interactions |
| [dnspython](https://www.dnspython.org/) and [HTTPX](https://www.python-httpx.org/) | DNS and HTTP transports |
| [XlsxWriter](https://xlsxwriter.readthedocs.io/) and [Pillow](https://python-pillow.org/) | XLSX reports and image processing |
| [Python](https://www.python.org/) and [SQLite](https://sqlite.org/) | Application runtime and local database |
| ODYSAFE-CTI | Reused visual assets and adapted interface styles |

</details>

<br>

<details>
<summary><b>Containers, system components and DNS providers</b></summary>

| Project / tool | Contribution |
|:--|:--|
| [Docker Engine, Compose and Buildx](https://www.docker.com/) | Container builds, isolation and service orchestration |
| [Debian](https://www.debian.org/), [AppArmor](https://apparmor.net/) and [OpenSSL](https://www.openssl.org/) | Container system packages, confinement and local TLS certificates |
| [Quad9](https://www.quad9.net/), [Cloudflare](https://developers.cloudflare.com/1.1.1.1/setup/#1111-for-families), [DNS4EU](https://www.joindns4.eu/for-public), [CleanBrowsing](https://cleanbrowsing.org/), [Control D](https://controld.com/), [Cisco OpenDNS](https://www.opendns.com/) | External DNS provider signals |

</details>

Third-party licenses and notices are retained in [LICENCES/](LICENCES/) and [THIRD_PARTY_NOTICES.md](application/THIRD_PARTY_NOTICES.md). Python and Debian packages retain their own dependency metadata and license notices.
