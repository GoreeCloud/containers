# GoreeCloud Containers — platform and management requirements

Founder directive, December 2, 2026. Required product scope, not completed platform support.

| Target | Required role | Current evidence |
| --- | --- | --- |
| Linux | Deployable native engine, CLI, API and native desktop management | Restricted Go/OCI preview and read-only Flutter dashboard; production gates open |
| Web | Responsive browser management of authorized hosts | Web runner scaffold; authenticated remote API, TLS deployment and acceptance open |
| Android | Native remote management of authorized hosts | Android runner scaffold; signed distribution and physical-device acceptance open |

Windows and macOS are excluded from the product and release roadmap by the updated founder directive on December 2, 2026, superseding the earlier cross-platform hosting proposal. No native host, native client, WSL2 deployment or release targets are planned for either. Browser access remains platform-independent.

## Feature-rich shared management clients

All three clients must provide functional, accessible management, with role-scoped parity where supported. Reuse the existing Flutter dashboard and verified GoreeCloud UI components; separate platform connection adapters from shared presentation and typed management contracts.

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

Linux requires actual install/update/uninstall, local execution of representative OCI applications, host resource enforcement, network/volume tests, restart and power-cycle recovery, offline and failure recovery, rollback, signed artifacts and platform security acceptance. Web requires verified domain/TLS deployment through an accepted platform, auth/session isolation, browser accessibility/responsive tests, no third-party telemetry and application lifecycle tests. Android requires signed APK, trusted distribution, physical-device verification, secure credential storage, foreground/background/lifecycle acceptance and app install/uninstall actions against an authorized host. All clients require real cross-client state synchronization and verified role-restricted lifecycle actions. Scaffold builds are not acceptance. Keep existing workloads and data intact.

## Restricted local catalog lifecycle preview

A private digest-pinned ApplicationCatalog contains up to 16 validated native Stack declarations, keyed by stack name. The application catalog and install-plan/uninstall-plan commands expose deterministic instance dependency waves, aggregate requirements, and operation-specific digests. Explicit install-local/uninstall-local commands require the independent operation digest, original exercise admission and exact private mapping store; uninstall additionally requires the exact runtime receipt and verifies its plan/admission/mapping within the existing session lease. The existing isolated staging guard is mandatory. This reuses the restricted OCI executor; no registry fetch, live writable volume, remote access, app upgrade, MIPS authorization or deployment permission. Removal does not delete image or volume stores or session evidence. A catalog digest proves content equality, not publisher trust. Full authenticated UI lifecycle and representative real workloads remain hard Stable gates.

Actual isolated VPS Mesh canary passed catalog-selected installation of three restricted OCI guests, duplicate install refusal, cross-operation digest refusal, wrong mapping-store refusal, exact receipt-bound uninstall, and complete session/lease cleanup. Independent regular-file image-store SHA256 census unchanged; no mounted volume acceptance. Three focused tests, all 12 Go race packages and vet passed. Scope inactive, incumbent Docker census unchanged. No general production or remote lifecycle qualification.
