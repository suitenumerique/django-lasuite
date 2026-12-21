# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- 🏷️(labels) introduce the labels application
- 🏷️(labels) add the join registry for label dimensions
- 🏷️(labels) add the product lattice and its atom encoding
- 🏷️(labels) add the label value object
- 🏷️(labels) add the reusable lattice contract suite
- 🏷️(labels) add the label profile, dimensions and audit models
- 🏷️(labels) compile the active profile once per process
- 🏷️(labels) validate the active profile with system checks
- 🏷️(labels) record every labelling act in an append-only journal
- 🏷️(labels) add the label-aware model mixin and its drift report

## [1.4.0] - 2026-12-18

### Added

- ✨(user) add the `normalize_email` util to match emails in a single form
- ✨(user) add the `sub_validator` validator for the user sub field
- ✨(user) add the `UserManager` to find a user by its sub or its email

### Changed

- 🥅(marketing) retry contact creation on transient errors

### Fixed

- 📝(oidc) fix outdated spec references in resource server docstrings
- ⬆️(dependencies) update django to 5.2.20 and 6.1.4 [SECURITY]

## [1.3.0] - 2026-12-11

### Fixed

- 🔒️(oidc) require joserfc>=1.7.6 to fix CVE-2026-119284

### Added

- ✨(audit-logs) add structured audit logging for Django authentication, admin
  writes, DRF views, management commands, and standalone Python services.
  See the [audit logging guide](documentation/how-to-use-audit-logging.md).

## [1.2.1] - 2026-11-28

### Changed

- 🔊(oidc) more logs for `migrate_users_to_accounts`

### Fixed

- 🩹(oidc) ignore staff users in `migrate_users_to_accounts`

## [1.2.0] - 2026-11-25

### Added

- ✨(oidc) add the `migrate_users_to_accounts` command
- ✨(oidc) store the issuer of the sub at login with `OIDC_USER_ISSUER_FIELD`

### Changed

- 🔧(project) use uv everywhere
- ✅(tests) use responses to mock all requests calls

### Removed

- ➖(project) drop tox and rely on the CI for versions compatibility checks

## [1.1.0] - 2026-11-18

### Added

- ✨(oidc-rs) allow to create unknown users on the fly with
  `OIDC_RS_CREATE_USER`

### Changed

- ♻️(oidc) split `get_or_create_user` of the login backend into reusable steps

## [1.0.0] - 2026-10-30

### Added

- ➕(django) add django 6.0 and 6.1 to tox matrix
- 👷(ci) check that each extra installs its application dependencies

### Changed

- ♻️(deps) move each application dependencies to its own extra

### Fixed

- 📝(oidc) correct resource server client credentials in the setup guide

### Removed

- ➖(django) remove unmaintained version of django

## [0.1.0] - 2026-10-21

### Added

- ✨(malware) add `FileScannerBackend` as malware scanner backend
  with signed webhook verification and reusable callback URLs
- ✨(malware) add `ReportStatus.PARTIAL` for scans that could not
  cover the whole file
- ✨(malware) let backends add details to the error info of a failed
  analysis

### Fixed

- 🔒️(oidc) refuse the resource server token of an inactive user
- 🐛(malware) only launch the pending analyses of the active backend
- 🐛(oidc) raise an authentication failure when the introspected user is not
  active

## [0.0.31] - 2026-10-16

### Added

- ✨(malware) add ICAP backend to scan files with an ICAP-compatible
  antivirus engine

### Fixed

- 🔇(marketing) remove debug print leaking PII in Brevo backend
- 🐛(oidc) flush the anonymous session left by a failed silent login

## [0.0.30] - 2026-09-30

### Added

- ✨(oidc) allow to send the RP-initiated logout request with POST

### Fixed

- 🐛(oidc) handle replayed OIDC callback state gracefully

## [0.0.29] - 2026-08-25

### Changed

- ✨(malware) fill all free slots in launch_next_analysis
- ♻️(malware) rename launch_next_analysis to launch_next_analyses

### Fixed

- 🐛(malware) handle polling retry exhaustion in analyse_file_async
- 🐛(malware) pass file_hash to failed_analysis in retry guards
- 🐛(malware) make delete_detection tolerant to duplicate paths
- 🐛(malware) make failed_analysis tolerant to duplicate paths
- 🐛(malware) stop stacking duplicate detections in analyse_file

## [0.0.28] - 2026-08-21

### Removed

- 🔥(malware) remove unicity constraint on path column

## [0.0.27] - 2026-06-22

### Added

- ✨(oidc) allow to configure forwarded params

## [0.0.26] - 2026-04-03

### Changed

- ✨(oidc) allow login_hint param #69

### Fixed

- 🐛(oidc) make `iss` claim optional in introspection response validation

## [0.0.25] - 2026-03-10

### Added

- 💄(admin) allow admin header color customization
- 🍱(core) vendor mime.types file i/o fetching from Apache

## [0.0.24] - 2026-02-04

### Changed

- 🚸(oidc) ignore case when fallback on email #61
- 🔊(oidc) improve logging for improperly configured authorization clients #66

### Fixed

- 🐛(oidc) use correct session key for token expiration check #56
- 📝(oidc) fix misleading docstring in AuthorizationServerClient #66
- 📝(oidc) document required oidc_op_url for resource server configuration #66

## [0.0.23] - 2026-01-14

- ⬆️(oidc) allow use mozilla-django-oidc >5.0.0 with PyJWT
- ♻️(malware) reuse existing file_hash when rescheduling a task

## [0.0.22] - 2025-12-04

### Added

- ✨(marketing) create marketing module

## [0.0.21] - 2025-12-04

### Added

- ✨(malware) save file hash in detection record and callback

## [0.0.20] - 2025-12-02

### Added

- ✨(backend) keep traces of failed malware analysis tasks
- ✨(backend) save backend used in a malware analysis task
- ✨(backend) allow a malware detection backend to reschedule a task
- ✨(malware) add management command to reschedule processing
- ✨(malware) add an admin view to ease tracking tasks

## [0.0.19] - 2025-11-21

### Changed

- ♻️(resource-server) make token introspection earlier #46

## [0.0.18] - 2025-11-06

### Changed

- 🐛(joserfc) refactor JWT handling with joserfc library updates #35
- 👔(oidc) consider urls as refreshable no matter the HTTP method #42

## [0.0.17] - 2025-10-27

### Added

- ✨(backend) extract reach and roles choices #33

### Fixed

- 🐛(oidc) do not allow user sub update when set #34

## [0.0.16] - 2025-10-24

### Fixed

- 🐛(oidc) fix `update_user` when `User.sub` is nullable #31

## [0.0.15] - 2025-10-24

### Added

- ✨(oidc) add backend logout endpoint #28

### Fixed

- 🐛(oidc) validate state param during silent login failure for CSRF protection
- 🐛(oidc) fix session persistence with Redis backend for OIDC flows

## [0.0.14] - 2025-09-05

### Added

- ✨(drf) implement monitored scope throttling class #27

## [0.0.13] - 2025-08-28

### Fixed

- 🗃️(malware_detection) use dict callable for MalwareDetection
  default parameters #26

## [0.0.12] - 2025-07-22

### Added

- ✨(malware_detection) limit simultaneous files analysis for jcop #25

### Fixed

- 🐛(tests) fix test_project app to be usable with management command #25

## [0.0.11] - 2025-07-09

### Fixed

- 🐛(resource-server) allow `aud` & `iss` JWE headers #24

## [0.0.10] - 2025-06-18

### Fixed

- 🐛(oidc-rs) fix non base 64 authentication token #21
- 📝(pyproject) fix the package metadata #23

## [0.0.9] - 2025-05-20

### Added

- ✨(configuration) add configuration Value to support file path
  in environment #15

### Changed

- ♻️(malware_detection) retry getting analyse result sooner

## [0.0.8] - 2025-05-06

### Added

- ✨(malware_detection) add a module malware_detection #11

### Fixed

- 🐛(oidc) fix resource server client when using JSON introspection #16
- 🔊(oidc) improve resource server log for inactive user #17
- 🐛(oidc) use the OIDC_USER_SUB_FIELD when needed #18
- 🩹(oidc) remove deprecated cgi use #19

## [0.0.7] - 2025-04-23

### Fixed

- 🐛(oidc) fix user info endpoint format auto #12

## [0.0.6] - 2025-04-11

### Changed

- 💥(oidc) normalize setting names #10

## [0.0.5] - 2025-04-10

### Fixed

- 🐛(oidc) do not allow empty sub claim #9

## [0.0.4] - 2025-04-10

### Added

- ✨(oidc) allow silent login authentication #8

## [0.0.3] - 2025-04-09

### Added

- ✨(oidc) allow JSON format in user info endpoint #5
- ✨(oidc) add essential claims check setting #6

## [0.0.2] - 2025-04-07

### Fixed

- 🐛(oidc-rs) do not check iss in introspection #4

## [0.0.1] - 2025-04-03

### Added

- ✨(tools) extract domain from email address #2
- ✨(oidc) add the authentication backends #2
- ✨(oidc) add refresh token tools #3

[unreleased]: https://github.com/suitenumerique/django-lasuite/compare/v1.4.0...main
[1.4.0]: https://github.com/suitenumerique/django-lasuite/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/suitenumerique/django-lasuite/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/suitenumerique/django-lasuite/compare/v1.2.1
[1.2.0]: https://github.com/suitenumerique/django-lasuite/releases/v1.2.0
[1.1.0]: https://github.com/suitenumerique/django-lasuite/releases/v1.1.0
[1.0.0]: https://github.com/suitenumerique/django-lasuite/releases/v1.0.0
[0.1.0]: https://github.com/suitenumerique/django-lasuite/releases/v0.1.0
[0.0.31]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.31
[0.0.30]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.30
[0.0.29]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.29
[0.0.28]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.28
[0.0.27]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.27
[0.0.26]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.26
[0.0.25]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.25
[0.0.24]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.24
[0.0.23]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.23
[0.0.22]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.22
[0.0.21]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.21
[0.0.20]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.20
[0.0.19]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.19
[0.0.18]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.18
[0.0.17]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.17
[0.0.16]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.16
[0.0.15]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.15
[0.0.14]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.13
[0.0.13]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.13
[0.0.12]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.12
[0.0.11]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.11
[0.0.10]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.10
[0.0.9]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.9
[0.0.8]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.8
[0.0.7]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.7
[0.0.6]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.6
[0.0.5]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.5
[0.0.4]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.4
[0.0.3]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.3
[0.0.2]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.2
[0.0.1]: https://github.com/suitenumerique/django-lasuite/releases/v0.0.1
