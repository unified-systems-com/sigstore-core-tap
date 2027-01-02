# Changelog

## [0.8.1](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.8.0...v0.8.1) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([10d1ee7](https://github.com/unified-systems-com/sigstore-core-tap/commit/10d1ee79e30aaed1a685d48ca0b9ce06a2b92ccb))
* require tap 0.10.0 ([24b2679](https://github.com/unified-systems-com/sigstore-core-tap/commit/24b267954a9ab5942b5652dab9cfaf81f470eeb7))

## [0.8.0](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.7.0...v0.8.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* requires tap 0.10 and identity_core 0.3.0; tap 0.9 and earlier are no longer supported.

### Bug Fixes

* run on tap 0.10 ([e6bb46a](https://github.com/unified-systems-com/sigstore-core-tap/commit/e6bb46a5cadeded27cce6e556809ab443ecea635))

## [0.7.0](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.6.0...v0.7.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* verify_bundle and verify_dsse_bundle take a required keyword argument run_context (pass the run's ctx; it replaced the scratch_env mapping in review). Callers (github-core, samsite) must pass it.

### Bug Fixes

* **deps:** update dependency sigstore to v4.6.0 ([fda3937](https://github.com/unified-systems-com/sigstore-core-tap/commit/fda393790ea763a4d83d5932520d73ec83c43313))
* raise the tap floor to v0.7.1 (tap[#1760](https://github.com/unified-systems-com/sigstore-core-tap/issues/1760)); identity_core to v0.2.1 ([3b379b0](https://github.com/unified-systems-com/sigstore-core-tap/commit/3b379b0216a985b2bfa635b876f15466836e0604))
* raise the tap floor to v0.7.1 (tap[#1760](https://github.com/unified-systems-com/sigstore-core-tap/issues/1760)); identity_core to v0.2.1 ([3a548fc](https://github.com/unified-systems-com/sigstore-core-tap/commit/3a548fc371deff249439ff49c1a559407ac5bbac))
* take the run context, so the TUF cache is the run's own scratch ([b5d668c](https://github.com/unified-systems-com/sigstore-core-tap/commit/b5d668c53cd0f171113e305496f23b37e1c82287))

## [0.6.0](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.5.5...v0.6.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* needs TAP >= 0.6.0 and identity_core >= 0.2.0; a database holding the pre-reset chain must be reloaded.

### Features

* reset to one 0001_baseline at the TAP 0.6.0 floor ([bf45b98](https://github.com/unified-systems-com/sigstore-core-tap/commit/bf45b985ab445f49f07b90205d4e741c999f6883))

## [0.5.5](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.5.4...v0.5.5) (2026-11-25)


### Bug Fixes

* ship the history event-time migration on the tap v0.5.0 floor ([ce2bc9a](https://github.com/unified-systems-com/sigstore-core-tap/commit/ce2bc9a8c7f3c0ec147a2d263cc6970945125615))
* ship the history event-time migration on the tap v0.5.0 floor ([aff3cba](https://github.com/unified-systems-com/sigstore-core-tap/commit/aff3cbad1b19f613b431d0b42bb2d820a0c84ea3))

## [0.5.4](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.5.3...v0.5.4) (2026-11-24)


### Features

* declare event time for every model (tap v0.4.7) ([0815c27](https://github.com/unified-systems-com/sigstore-core-tap/commit/0815c2790fe39d64b253da0cde45eb9be2868c47))
* declare event time for every model (tap v0.4.7) ([49264a5](https://github.com/unified-systems-com/sigstore-core-tap/commit/49264a5e983811cf2aa72e47350734981173561b))
* tap v0.4.9 — spine copies migration, format "1" documents ([9cb2712](https://github.com/unified-systems-com/sigstore-core-tap/commit/9cb2712f46cce267badfe63f5f94c23d60c70a65))
* tap v0.4.9 — spine copies migration, format "1" documents ([ff62855](https://github.com/unified-systems-com/sigstore-core-tap/commit/ff628558f4b5c660ae75d82342174a0fe99e9fd5))


### Bug Fixes

* **deps:** pin dependency sigstore to ==4.5.1 ([dcd0962](https://github.com/unified-systems-com/sigstore-core-tap/commit/dcd0962681a92b99d5035bddfd87540a66441cd3))
* **deps:** pin dependency sigstore to ==4.5.1 ([0edaf16](https://github.com/unified-systems-com/sigstore-core-tap/commit/0edaf16704cf01dc2d8c1601e25712664eb3b50b))

## [0.5.3](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.5.2...v0.5.3) (2026-11-14)


### Features

* declare Dimension nodes for this plugin's dimension keys ([56e5365](https://github.com/unified-systems-com/sigstore-core-tap/commit/56e5365ad81ef7eeb51a86c1bed597479ecf08f2))
* declare Dimension nodes for this plugin's dimension keys (sigstore.platform, sigstore.ca_kind, sigstore.log_kind) ([716764f](https://github.com/unified-systems-com/sigstore-core-tap/commit/716764f1ab0aeb2b31fb91218bb4eb5c4a863475))

## [0.5.2](https://github.com/unified-systems-com/sigstore-core-tap/compare/v0.5.1...v0.5.2) (2026-11-05)


### Bug Fixes

* **ci-record:** pin identity_core at v0.1.6, whose dist is identity-core-tap ([d5ca439](https://github.com/unified-systems-com/sigstore-core-tap/commit/d5ca439df06b534e08f88b5925c1466912aab1bc))
* **ci-record:** pin identity_core at v0.1.6, whose dist is identity-core-tap ([58bf542](https://github.com/unified-systems-com/sigstore-core-tap/commit/58bf542cd80d98c756887af6c0aec008998f8087))
