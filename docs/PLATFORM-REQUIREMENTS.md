# GoreeCloud Containers — platform and management requirements

Founder directive, December 2, 2026. Required product scope, not completed platform support.

| Target | Required role | Current evidence |
| --- | --- | --- |
| Linux | Deployable native engine, CLI, API and native desktop management | Restricted Go/OCI preview and read-only Flutter dashboard; production gates open |
| Windows | Locally deployable container host and native desktop management | Windows runner scaffold; host engine and Windows acceptance open |
| Web | Responsive browser management of authorized hosts | Web runner scaffold; authenticated remote API, TLS deployment and acceptance open |
| Android | Native remote management of authorized hosts | Android runner scaffold; signed distribution and physical-device acceptance open |
| macOS | Later host and management support | Deferred; not a Stable v1 blocker |

Windows hosting of Linux OCI workloads through an independently managed WSL2 Linux environment is the proposed reuse-first architecture, subject to security, installation, shutdown, recovery, networking, filesystem and Windows-host acceptance. Windows-native images are a separate capability and are not asserted supported. No Docker Desktop dependency. Reassess WSL2/VM options before implementation; no changes to unrelated host distributions.

## Feature-rich shared management clients

All four clients must provide functional, accessible management, with role-scoped parity where supported. Reuse the existing Flutter dashboard and verified GoreeCloud UI components; separate platform connection adapters from shared presentation and typed management contracts.

| Area | Required capabilities |
| --- | --- |
| Overview and hosts | Local/remote host profiles, connection state, capacity, health, alerts, search, filters, version and recovery state |
| Containers | List, inspect, create, start, stop, restart, remove, health, resource limits, live logs and events; controlled exec/terminal subject to explicit Identity/Wardveil approval |
| Images | List, inspect, search approved registries, pull, import/export, tag, verify digests/provenance, remove unused images with dependency checks |
| Applications and services | Reviewed catalog/templates, configuration, dependency/capacity preview, install, upgrade, uninstall, rollback, progress and errors; distinguish removing an app from destroying its data |
| Resources | CPU, memory, storage, network and PID metrics, limits, trends, host/workload breakdown; bounded retention and privacy |
| Networks | Private networks, DNS, connectivity, policies, ingress/egress, port bindings, inspect and authorized create/remove |
| Volumes and recovery | Named volumes, attachments, usage, backup, restore, snapshots, import/export, verified recovery and explicit destructive confirmation |
| Deployments | Stack manifests, configuration/secret references, health ordering, revisions, transactional rollout and rollback |
| Security and settings | Identity login and scoped roles, session management, Mesh host connection, GoreeShield privacy controls, Wardveil security and audit, accessible themes, keyboard/mobile navigation and clear status |

Install/uninstall must invoke a first-party versioned authenticated API with validated typed requests, exact target/revision, reviewed plan, least privilege, explicit confirmation for destructive operations, preserved user data by default, audit events, and fail-closed transactional recovery. No arbitrary shell commands, exposed Docker socket, plaintext credentials, silent destructive pruning or public unauthenticated engine endpoints. CLI, API and MCP use the same policy/execution boundary. Remote access requires verified Identity, Mesh, GoreeShield and Wardveil integration; same-UID Unix access is not remote authorization.

## Stable acceptance

Linux and Windows require actual install/update/uninstall, local execution of representative OCI applications, host resource enforcement, network/volume tests, restart and power-cycle recovery, offline and failure recovery, rollback, signed artifacts and platform security acceptance. Windows additionally requires real Windows/WSL2 compatibility and clean uninstall without removing unrelated distributions or data. Web requires verified domain/TLS deployment through an accepted platform, auth/session isolation, browser accessibility/responsive tests, no third-party telemetry and application lifecycle tests. Android requires signed APK, trusted distribution, physical-device verification, secure credential storage, foreground/background/lifecycle acceptance and app install/uninstall actions against an authorized host. All clients require real cross-client state synchronization and verified role-restricted lifecycle actions. Scaffold builds are not acceptance. Keep existing workloads and data intact. macOS later.


## Windows deployment preflight (proposed WSL2 architecture)

The read-only PowerShell script scripts/windows-host-readiness.ps1 observes host build/architecture, the fixed Windows system WSL executable, successful version response and presence of the exact dedicated distribution name GoreeCloud-Containers. It never installs or enables WSL, starts a distribution, reads unrelated distribution content, changes settings or exposes distribution names. It cannot establish WSL2, runtime or deployment readiness; those remain false until an actual Windows host test. The dedicated name is a preview design choice. On a reviewed Windows host, invoke the script with PowerShell under the current user's normal policy. Do not override execution policy, elevate, convert existing distributions or use global wsl shutdown. A later installation must pin and verify the Linux root filesystem and engine artifacts, isolate its distribution, keep workload data in the Linux filesystem, enforce networking and cgroup policies, and verify complete export/restore before any uninstall. Reference: https://learn.microsoft.com/en-us/windows/wsl/basic-commands and https://learn.microsoft.com/en-us/windows/wsl/systemd/.
