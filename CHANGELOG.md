# Changelog

## [0.3.17](https://github.com/net2share/sshtun-user/compare/v0.3.16...v0.3.17) (2027-01-01)


### Features

* a file of its own for the limits of tunnel users ([#59](https://github.com/net2share/sshtun-user/issues/59)) ([f44007d](https://github.com/net2share/sshtun-user/commit/f44007d87ac9b3f6a71120331f26e7feccc78027))


### Bug Fixes

* call it SSH Tunnel Users in the menu and the help ([#60](https://github.com/net2share/sshtun-user/issues/60)) ([f9a1a2e](https://github.com/net2share/sshtun-user/commit/f9a1a2e028d01b453ef37f5c6bc543742836d7ce))
* commands that did too much or too little ([#58](https://github.com/net2share/sshtun-user/issues/58)) ([4e26e95](https://github.com/net2share/sshtun-user/commit/4e26e95e4e070764a582dd90f32b7b2b7d754e70))
* keep the SSH port that systemd opens ([#57](https://github.com/net2share/sshtun-user/issues/57)) ([85244cb](https://github.com/net2share/sshtun-user/commit/85244cbf03bf7de0cbe39a8c1c12701d1bcbea4f))


### Documentation

* a new README, checked against the code ([#55](https://github.com/net2share/sshtun-user/issues/55)) ([#55](https://github.com/net2share/sshtun-user/issues/55)) ([1a8ad9a](https://github.com/net2share/sshtun-user/commit/1a8ad9ab4a7c3cba003c0c39a449d0b82e1ee53b))
* call it SSH Tunnel Users ([#54](https://github.com/net2share/sshtun-user/issues/54)) ([be2dff0](https://github.com/net2share/sshtun-user/commit/be2dff07c5e4941b7bf6a7c05dd529d973b56a11))
* mention DNSTM, and what applies to all logins ([#52](https://github.com/net2share/sshtun-user/issues/52)) ([0f65f4f](https://github.com/net2share/sshtun-user/commit/0f65f4fab2e8b18cc7524a748b3dde8c4d1e7d69))
* Persian translation of the README ([#56](https://github.com/net2share/sshtun-user/issues/56)) ([e84dece](https://github.com/net2share/sshtun-user/commit/e84decee4b952d8f8eeec328f8fd113fedca8f8c))

## [0.3.16](https://github.com/net2share/sshtun-user/compare/v0.3.15...v0.3.16) (2026-12-30)


### Bug Fixes

* do not open cron and at to other users ([#49](https://github.com/net2share/sshtun-user/issues/49)) ([5b271b8](https://github.com/net2share/sshtun-user/commit/5b271b84391b8cac2352dd139ab5ab3dc6fd4281))
* end the connections of deleted users in containers ([#48](https://github.com/net2share/sshtun-user/issues/48)) ([7b6f612](https://github.com/net2share/sshtun-user/commit/7b6f6128aaa343262d8093b9a3d634c76206e125))
* **sshd:** set up servers that nobody has connected to yet ([#46](https://github.com/net2share/sshtun-user/issues/46)) ([0971f94](https://github.com/net2share/sshtun-user/commit/0971f946af1d809fa4e9d9ffae422092d1a24630))
* **sshd:** set up servers that were installed in FIPS mode ([#47](https://github.com/net2share/sshtun-user/issues/47)) ([ed2a3ae](https://github.com/net2share/sshtun-user/commit/ed2a3ae85b317b26062e520ffd2dc66b8809d7eb))
* update go-corelib to v0.1.20 ([#51](https://github.com/net2share/sshtun-user/issues/51)) ([5a73c47](https://github.com/net2share/sshtun-user/commit/5a73c47785c6a69006bcc1a78c99f07fdb201bd5))

## [0.3.15](https://github.com/net2share/sshtun-user/compare/v0.3.14...v0.3.15) (2026-12-29)


### Bug Fixes

* delete only the users that sshtun-user created ([#44](https://github.com/net2share/sshtun-user/issues/44)) ([5ac0d22](https://github.com/net2share/sshtun-user/commit/5ac0d22c42889a564da5cdc05d9e57b353ab1637))

## [0.3.14](https://github.com/net2share/sshtun-user/compare/v0.3.13...v0.3.14) (2026-12-29)


### Bug Fixes

* **sshd:** do not lock everybody out when setting up in FIPS mode ([#43](https://github.com/net2share/sshtun-user/issues/43)) ([e9c1e26](https://github.com/net2share/sshtun-user/commit/e9c1e2607bd4ce3ba1c4ee50ae55a4825327fc7c))
* **sshd:** offer post-quantum key exchanges ([#41](https://github.com/net2share/sshtun-user/issues/41)) ([65d321d](https://github.com/net2share/sshtun-user/commit/65d321d24d04c0d1974934322a10bc39e896a08c))

## [0.3.13](https://github.com/net2share/sshtun-user/compare/v0.3.12...v0.3.13) (2026-12-29)


### Bug Fixes

* ask in the menu before configuring sshd ([#37](https://github.com/net2share/sshtun-user/issues/37)) ([1677154](https://github.com/net2share/sshtun-user/commit/16771547d0d9cc25774ab8db0b525840a332b4d4))
* delete tunnel users who are connected ([#39](https://github.com/net2share/sshtun-user/issues/39)) ([477a259](https://github.com/net2share/sshtun-user/commit/477a259521ac92363995ff0ed8de47203d254881))
* keep other lines in cron.deny and at.deny ([#38](https://github.com/net2share/sshtun-user/issues/38)) ([23bc494](https://github.com/net2share/sshtun-user/commit/23bc494d6b1b1541deb6f77e8095d61da822ad88))
* **menu:** fit the menu on small terminals ([#40](https://github.com/net2share/sshtun-user/issues/40)) ([a69ab0a](https://github.com/net2share/sshtun-user/commit/a69ab0ac6f910171d9587540bf94ccbe9488d8d6))
* show errors in the form and say what a deletion removes ([#35](https://github.com/net2share/sshtun-user/issues/35)) ([c5e830d](https://github.com/net2share/sshtun-user/commit/c5e830dd8840a0b0b9208feadbe7a0d65c4f65eb))

## [0.3.12](https://github.com/net2share/sshtun-user/compare/v0.3.11...v0.3.12) (2026-12-25)


### Bug Fixes

* **sshd:** keep the sites that tunnel users visit out of the log ([#33](https://github.com/net2share/sshtun-user/issues/33)) ([139bf9d](https://github.com/net2share/sshtun-user/commit/139bf9dfeaed510095f275786bbed4a6441d2a09))

## [0.3.11](https://github.com/net2share/sshtun-user/compare/v0.3.10...v0.3.11) (2026-12-24)


### Bug Fixes

* **sshd:** keep failed logins of one tunnel user from locking out the others ([#32](https://github.com/net2share/sshtun-user/issues/32)) ([81314af](https://github.com/net2share/sshtun-user/commit/81314afa8814c3da243e6f5f65706a9a4957cb1a))


### Documentation

* add the MIT license ([#30](https://github.com/net2share/sshtun-user/issues/30)) ([ccd536b](https://github.com/net2share/sshtun-user/commit/ccd536ba3aaee187eff65c55d668d3cd33541e40))

## [0.3.10](https://github.com/net2share/sshtun-user/compare/v0.3.9...v0.3.10) (2026-12-23)


### Bug Fixes

* **fail2ban:** cover the ports sshd listens on ([#28](https://github.com/net2share/sshtun-user/issues/28)) ([e2453e8](https://github.com/net2share/sshtun-user/commit/e2453e80ff9ad9093aa5962eace56eba91a6023d))

## [0.3.9](https://github.com/net2share/sshtun-user/compare/v0.3.8...v0.3.9) (2026-12-23)


### Bug Fixes

* check user names, passwords and keys, and undo a failed configure ([#26](https://github.com/net2share/sshtun-user/issues/26)) ([1df6427](https://github.com/net2share/sshtun-user/commit/1df6427c580accf4ff04f846fb6359382ff9dbe7))

## [0.3.8](https://github.com/net2share/sshtun-user/compare/v0.3.7...v0.3.8) (2026-12-23)


### Bug Fixes

* make the fail2ban jail work, and repair the broken one ([#24](https://github.com/net2share/sshtun-user/issues/24)) ([0cc8651](https://github.com/net2share/sshtun-user/commit/0cc865144fe08a32caa451773a7dec6164e2eca0))

## [0.3.7](https://github.com/net2share/sshtun-user/compare/v0.3.6...v0.3.7) (2026-12-22)


### Bug Fixes

* **menu:** keep pasted passwords and keys; build on Go 1.26 ([#21](https://github.com/net2share/sshtun-user/issues/21)) ([2981dbb](https://github.com/net2share/sshtun-user/commit/2981dbb26c8c3c10045bccec52179847034b059b))
* print the real version and build time ([#22](https://github.com/net2share/sshtun-user/issues/22)) ([2f9b457](https://github.com/net2share/sshtun-user/commit/2f9b45727aff54641b9d5d333733a0227b366e49))

## [0.3.6](https://github.com/net2share/sshtun-user/compare/v0.3.5...v0.3.6) (2026-12-22)


### Bug Fixes

* keep key-mode users off passwords; switch modes cleanly ([#19](https://github.com/net2share/sshtun-user/issues/19)) ([69fc419](https://github.com/net2share/sshtun-user/commit/69fc41935252904990e2dae9c553acd6e5206dff))

## [0.3.5](https://github.com/net2share/sshtun-user/compare/v0.3.4...v0.3.5) (2026-02-26)


### Bug Fixes

* add CTR cipher fallbacks for older SSH clients ([#16](https://github.com/net2share/sshtun-user/issues/16)) ([ceeda35](https://github.com/net2share/sshtun-user/commit/ceeda356e98eb26cac4e30ef72ff0647459c52e3))

## [0.3.4](https://github.com/net2share/sshtun-user/compare/v0.3.3...v0.3.4) (2026-01-29)


### Code Refactoring

* migrate to go-corelib fullscreen TUI components ([#14](https://github.com/net2share/sshtun-user/issues/14)) ([473788f](https://github.com/net2share/sshtun-user/commit/473788fa90bcd84df1a64dc0d120f35214746c5b))

## [0.3.3](https://github.com/net2share/sshtun-user/compare/v0.3.2...v0.3.3) (2026-01-27)


### Features

* expose uninstall menu in embedded mode ([#12](https://github.com/net2share/sshtun-user/issues/12)) ([a5fc9dc](https://github.com/net2share/sshtun-user/commit/a5fc9dc0cf2a7fa3322c9b61e2ce37c29e817341))

## [0.3.2](https://github.com/net2share/sshtun-user/compare/v0.3.1...v0.3.2) (2026-01-24)


### Bug Fixes

* **ci:** update build path in release workflow ([#10](https://github.com/net2share/sshtun-user/issues/10)) ([1790f95](https://github.com/net2share/sshtun-user/commit/1790f95d5b41c0c1a9870f58a6dd55cb17964f55))

## [0.3.1](https://github.com/net2share/sshtun-user/compare/v0.3.0...v0.3.1) (2026-01-24)


### Features

* rewrite CLI with Cobra and shared go-corelib/tui ([#8](https://github.com/net2share/sshtun-user/issues/8)) ([2fff26b](https://github.com/net2share/sshtun-user/commit/2fff26bc05acbcb825a2bd46db64e727f1c71c9e))

## [0.3.0](https://github.com/net2share/sshtun-user/compare/v0.2.0...v0.3.0) (2026-01-24)


### Features

* export CLI as reusable pkg/cli module ([#6](https://github.com/net2share/sshtun-user/issues/6)) ([e33b9be](https://github.com/net2share/sshtun-user/commit/e33b9beda5bcaa903d150b925b066c816da15b45))


### Documentation

* Add "Using as a Go Module" section to README ([e33b9be](https://github.com/net2share/sshtun-user/commit/e33b9beda5bcaa903d150b925b066c816da15b45))
* update readme ([#4](https://github.com/net2share/sshtun-user/issues/4)) ([93c48bb](https://github.com/net2share/sshtun-user/commit/93c48bbd22033acdb449e067f42c4e3917dc5322))

## [0.2.0](https://github.com/net2share/sshtun-user/compare/v0.1.0...v0.2.0) (2026-01-23)


### Features

* add CLI subcommands and interactive menu for user management ([#2](https://github.com/net2share/sshtun-user/issues/2)) ([8fb611d](https://github.com/net2share/sshtun-user/commit/8fb611d89fb9c4d15fcddd652780cd07e4f6ac75))

## 0.1.0 (2026-01-23)


### Features

* initial Go implementation of sshtun-user ([656268a](https://github.com/net2share/sshtun-user/commit/656268a33ea2ac0e580b7c76aa691dc5e89b7d9c))
