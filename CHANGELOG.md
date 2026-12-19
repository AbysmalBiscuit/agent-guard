# Changelog

## [0.1.10](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.9...v0.1.10) (2026-12-19)


### Features

* **config:** add a switch for the stop audit ([#61](https://github.com/AbysmalBiscuit/agent-guard/issues/61)) ([e824d6e](https://github.com/AbysmalBiscuit/agent-guard/commit/e824d6e483e6c548e8fbe618ce02be47a3e84265))


### Bug Fixes

* **changeset:** copy the base tree only when a check asks for it ([#58](https://github.com/AbysmalBiscuit/agent-guard/issues/58)) ([d236ce3](https://github.com/AbysmalBiscuit/agent-guard/commit/d236ce327d57a2220e983e3980b5c7734df5666d))

## [0.1.9](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.8...v0.1.9) (2026-10-22)


### Bug Fixes

* require mise 2026.9.16 for the plugin lock ([#53](https://github.com/AbysmalBiscuit/agent-guard/issues/53)) ([aad6e00](https://github.com/AbysmalBiscuit/agent-guard/commit/aad6e00a76d849d06dbf46c426c5ad3da7e07591)), closes [#52](https://github.com/AbysmalBiscuit/agent-guard/issues/52)

## [0.1.8](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.7...v0.1.8) (2026-10-22)


### Bug Fixes

* **audit:** stop dead-code false positives ([#46](https://github.com/AbysmalBiscuit/agent-guard/issues/46)) ([81ffe34](https://github.com/AbysmalBiscuit/agent-guard/commit/81ffe34822752c044698e9f095e719c5721ce661)), closes [#44](https://github.com/AbysmalBiscuit/agent-guard/issues/44)
* **plugin:** ignore import blocks in jscpd clones ([#47](https://github.com/AbysmalBiscuit/agent-guard/issues/47)) ([1d490c2](https://github.com/AbysmalBiscuit/agent-guard/commit/1d490c2e341eef0230963e24887a6f76b5c0e0bb)), closes [#43](https://github.com/AbysmalBiscuit/agent-guard/issues/43)

## [0.1.7](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.6...v0.1.7) (2026-10-21)


### Features

* **plugin:** run the Stop audit by hand ([#40](https://github.com/AbysmalBiscuit/agent-guard/issues/40)) ([bc2f365](https://github.com/AbysmalBiscuit/agent-guard/commit/bc2f3659c482abd0ba5c3f58167cdaea9e7b6a02)), closes [#37](https://github.com/AbysmalBiscuit/agent-guard/issues/37)


### Bug Fixes

* keep the former hook path working ([#36](https://github.com/AbysmalBiscuit/agent-guard/issues/36)) ([f516008](https://github.com/AbysmalBiscuit/agent-guard/commit/f5160080f8c7922f0be887ca00cb3af6452034ed)), closes [#35](https://github.com/AbysmalBiscuit/agent-guard/issues/35)

## [0.1.6](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.5...v0.1.6) (2026-10-21)


### Features

* check changed file length ([#29](https://github.com/AbysmalBiscuit/agent-guard/issues/29)) ([315724f](https://github.com/AbysmalBiscuit/agent-guard/commit/315724f3e0b00fade4bdee2cd162bdd41f4333c8))


### Bug Fixes

* **plugin:** run jscpd on selected file types ([#31](https://github.com/AbysmalBiscuit/agent-guard/issues/31)) ([1301f59](https://github.com/AbysmalBiscuit/agent-guard/commit/1301f59dd6948369a85345f75b1564d9422a441d))

## [0.1.5](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.4...v0.1.5) (2026-10-21)


### Features

* audit opted-in python changesets ([#11](https://github.com/AbysmalBiscuit/agent-guard/issues/11)) ([909a963](https://github.com/AbysmalBiscuit/agent-guard/commit/909a963301c0705d8335762179684b656b8d0817))
* audit python changesets for clones and cycles ([#12](https://github.com/AbysmalBiscuit/agent-guard/issues/12)) ([80e9076](https://github.com/AbysmalBiscuit/agent-guard/commit/80e90766f280391f7e5733762269c90b7c612545))

## [0.1.4](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.3...v0.1.4) (2026-10-12)


### Features

* add grok build plugin package ([#7](https://github.com/AbysmalBiscuit/agent-guard/issues/7)) ([2faf5ba](https://github.com/AbysmalBiscuit/agent-guard/commit/2faf5ba3b03a3ef2976adafdc2fb40fdc383d5e4))

## [0.1.3](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.2...v0.1.3) (2026-10-09)


### Bug Fixes

* use full name as codex plugin developer ([#5](https://github.com/AbysmalBiscuit/agent-guard/issues/5)) ([c3f41ec](https://github.com/AbysmalBiscuit/agent-guard/commit/c3f41ec24455f7adb86b0564d9005849128c7432))

## [0.1.2](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.1...v0.1.2) (2026-10-07)


### Bug Fixes

* deny find and grep only where fd and rg exist ([#3](https://github.com/AbysmalBiscuit/agent-guard/issues/3)) ([ae585dd](https://github.com/AbysmalBiscuit/agent-guard/commit/ae585dd72f36532c64b3747ecbc43342d0ed42bd))

## [0.1.1](https://github.com/AbysmalBiscuit/agent-guard/compare/v0.1.0...v0.1.1) (2026-09-30)


### Features

* add agent-guard plugin for claude and codex ([91722a2](https://github.com/AbysmalBiscuit/agent-guard/commit/91722a2c94616911e8c3523cdd433794e6fec2d8))
* add install script for uv and fallow ([0cf82d7](https://github.com/AbysmalBiscuit/agent-guard/commit/0cf82d7130927df3c40441283ffff458ca5a5dd0))
* bootstrap ast-grep and fallow on session start ([#2](https://github.com/AbysmalBiscuit/agent-guard/issues/2)) ([1008269](https://github.com/AbysmalBiscuit/agent-guard/commit/10082696d121039690757f5b8b6baef69ba1c491))


### Bug Fixes

* **ci:** pin setup-uv to an existing tag ([30d6338](https://github.com/AbysmalBiscuit/agent-guard/commit/30d6338ef900f9155e4c123057d3ea7cd50b58ec))
* mark shebang scripts executable ([ab5f64e](https://github.com/AbysmalBiscuit/agent-guard/commit/ab5f64e702d0dd4f627abfb3d6b4a6d0b422d672))


### Documentation

* add readme and gpl-3.0 license ([ed10c27](https://github.com/AbysmalBiscuit/agent-guard/commit/ed10c27331a1b4eee5d03bf97a3e492a46c3cc48))
