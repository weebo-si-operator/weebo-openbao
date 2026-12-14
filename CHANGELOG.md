# Changelog
All notable changes to this project will be documented in this file. See [conventional commits](https://www.conventionalcommits.org/) for commit guidelines.

- - -
## [v0.2.2](https://github.com/weebo-si-operator/weebo-openbao/compare/75727805f57e4ab02cc3088a399a3525ee0161c2..v0.2.2) - 2026-12-14
#### Bug Fixes
- (**image**) core-runtime of 2026-12-14, glibc findings accepted - ([ea68b03](https://github.com/weebo-si-operator/weebo-openbao/commit/ea68b030909796e1a4420fca7131668dbcbc29d6)) - Max Batleforc, Claude Opus 5.5
- (**image**) core-runtime of 2026-12-02 (pam-libs CVE-2026-137898) - ([7572780](https://github.com/weebo-si-operator/weebo-openbao/commit/75727805f57e4ab02cc3088a399a3525ee0161c2)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.2.1](https://github.com/weebo-si-operator/weebo-openbao/compare/313e59b02e8e67f14d08a8a74cb13d877f414b16..v0.2.1) - 2026-12-07
#### Build system
- (**deps**) move to weebo-operator-kit v0.38.0 - ([649ccb6](https://github.com/weebo-si-operator/weebo-openbao/commit/649ccb6dec007204797d67ee15b180bba2aa90f6)) - Max Batleforc, Claude Opus 5.5
#### Miscellaneous Chores
- (**deps**) weebo-operator-kit v0.34.0 (allow-list patterns per dimension) - ([7a5a247](https://github.com/weebo-si-operator/weebo-openbao/commit/7a5a247be6963dc5c4129dba16acc2028e339893)) - Max Batleforc, Claude Fable 5.2
- (**deps**) drop unused dependencies, clear cargo warnings - ([02202b9](https://github.com/weebo-si-operator/weebo-openbao/commit/02202b94c0c3d5900d1afc73990aef3385f5cde0)) - Max Batleforc, Claude Opus 5.5
- (**deps**) weebo-operator-kit v0.33.0 (kube 5, k8s-openapi 0.29) - ([a0ffe81](https://github.com/weebo-si-operator/weebo-openbao/commit/a0ffe81147910a8dbd35ed7459f61fd6ebafe864)) - Max Batleforc, Claude Opus 5.5
- (**deps**) mise upgrade - ([313e59b](https://github.com/weebo-si-operator/weebo-openbao/commit/313e59b02e8e67f14d08a8a74cb13d877f414b16)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.2.0](https://github.com/weebo-si-operator/weebo-openbao/compare/68c3e0c678f333b3479d393939076d520c669442..v0.2.0) - 2026-11-14
#### Features
- (**chart**) networkPolicy.kind CiliumNetworkPolicy (kit v0.32.0) - ([2c0b071](https://github.com/weebo-si-operator/weebo-openbao/commit/2c0b07185bcaef9c96d547b28b78af5d021dc33a)) - Max Batleforc, Claude Opus 5.5
#### Documentation
- (**grant**) a subject's role is grant_<name>_<index>, by its position - ([68c3e0c](https://github.com/weebo-si-operator/weebo-openbao/commit/68c3e0c678f333b3479d393939076d520c669442)) - Max Batleforc, Claude Opus 5.5
#### Tests
- (**live**) sealed, every reconcile stops on VaultSealed and writes nothing (RFC 0007 §6.P n°11) - ([c9d40da](https://github.com/weebo-si-operator/weebo-openbao/commit/c9d40dae85728ce3ab6184b34e2be773b059be75)) - Max Batleforc, Claude Opus 5.5
- (**perf**) weekly weebo-kit-perf budget, Budget::small_cluster() (RFC 0007 §10.3) - ([02c441b](https://github.com/weebo-si-operator/weebo-openbao/commit/02c441b8ef26ca1783cda5cb8c5f2fe8d82ec6c5)) - Max Batleforc, Claude Opus 5.5
#### Refactoring
- (**domain**) drop four template reason codes weebo-openbao never emits - ([4dfa0ab](https://github.com/weebo-si-operator/weebo-openbao/commit/4dfa0abb59939d7d84d84617ff19a4e7b48dc0c9)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.5](https://github.com/weebo-si-operator/weebo-openbao/compare/93c5056ed3b6185f7803c19c8381cb154afd9dfb..v0.1.5) - 2026-11-13
#### Bug Fixes
- (**image**) core-runtime base with libgcc 16.2.1-3.2, the v0.1.4 publish failed grype - ([93c5056](https://github.com/weebo-si-operator/weebo-openbao/commit/93c5056ed3b6185f7803c19c8381cb154afd9dfb)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.4](https://github.com/weebo-si-operator/weebo-openbao/compare/af1467a797b1c4177ab1c3aefe2238a7af6fdd63..v0.1.4) - 2026-11-13
#### Bug Fixes
- (**organization**) the Deleted Event names each namespace once - ([89bb047](https://github.com/weebo-si-operator/weebo-openbao/commit/89bb047cdd10cf2034206f319bf3a394b4169f98)) - Max Batleforc, Claude Opus 5.5
#### Tests
- (**policy**) the weebo layout renders the Terraform org policies (RFC 0007 §6.P n°5) - ([af1467a](https://github.com/weebo-si-operator/weebo-openbao/commit/af1467a797b1c4177ab1c3aefe2238a7af6fdd63)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.3](https://github.com/weebo-si-operator/weebo-openbao/compare/7e4d17d13114cd36e25945956c97f8a036de0119..v0.1.3) - 2026-11-06
#### Bug Fixes
- (**chart**) pull the image from the weebo-si-operator org - ([7e4d17d](https://github.com/weebo-si-operator/weebo-openbao/commit/7e4d17d13114cd36e25945956c97f8a036de0119)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.2](https://github.com/weebo-si-operator/weebo-openbao/compare/7e2b7c70e6fc58bee47c765fba8ffe3086a757e3..v0.1.2) - 2026-11-06
#### Bug Fixes
- (**chart**) drop the template's leftover CRDs and NOTES - ([7e2b7c7](https://github.com/weebo-si-operator/weebo-openbao/commit/7e2b7c70e6fc58bee47c765fba8ffe3086a757e3)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.1](https://github.com/weebo-si-operator/weebo-openbao/compare/483e960cf90ab6b38fb9651de2ca9b671914d46c..v0.1.1) - 2026-11-06
#### Bug Fixes
- (**image**) accept CVE-2026-84243 (glibc, no fix) until 2026-12-06 - ([483e960](https://github.com/weebo-si-operator/weebo-openbao/commit/483e960cf90ab6b38fb9651de2ca9b671914d46c)) - Max Batleforc, Claude Opus 5.5

- - -

## [v0.1.0](https://github.com/weebo-si-operator/weebo-openbao/compare/143fc45ef5af0bc18225e5040c80fbe4ab003cb7..v0.1.0) - 2026-11-06
#### Features
- (**api**) the spaces' kinds and their CEL rules - ([5b02f42](https://github.com/weebo-si-operator/weebo-openbao/commit/5b02f421f797793ecfa52553f361d88a45cc3fc2)) - Max Batleforc, Claude Opus 5.5
- (**chart**) read only the release namespace's named Secrets (kit v0.30.0) - ([e127efa](https://github.com/weebo-si-operator/weebo-openbao/commit/e127efa3afd18bee3c3d7f73002827320edbce32)) - Max Batleforc, Claude Opus 5.5
- (**domain**) render rules into policy HCL with a closed alphabet - ([33fee5a](https://github.com/weebo-si-operator/weebo-openbao/commit/33fee5a7bef5cd8ef993720ea5a28b49a5373173)) - Max Batleforc, Claude Opus 5.5
- (**grant**) reconcile OpenbaoAccessGrant - ([1dd72c2](https://github.com/weebo-si-operator/weebo-openbao/commit/1dd72c2f98284bed6349a892da55ff1e2b58cb64)) - Max Batleforc, Claude Opus 5.5
- (**namespace**) find what a missing organization or grant left (decision 20) - ([5a604ba](https://github.com/weebo-si-operator/weebo-openbao/commit/5a604ba35c9e475904cc5c992763ebf58ff41ccc)) - Max Batleforc, Claude Opus 5.5
- (**namespace**) reconcile OpenbaoNamespace - ([8a03305](https://github.com/weebo-si-operator/weebo-openbao/commit/8a03305d4bf8041f6d965f97e8af38ef35673bbd)) - Max Batleforc, Claude Opus 5.5
- (**openbao**) the SpaceAdmin port and its OpenBao adapter - ([7d58786](https://github.com/weebo-si-operator/weebo-openbao/commit/7d58786be23c2ae1f198b8e2f5c776825c2b3008)) - Max Batleforc, Claude Opus 5.5
- (**organization**) reconcile OpenbaoOrganization - ([b89f4f1](https://github.com/weebo-si-operator/weebo-openbao/commit/b89f4f14e6f4c0362350a957cdb4f6797d7b2b8b)) - Max Batleforc, Claude Opus 5.5
- levels, layouts and the in-use finalizers - ([772dbdd](https://github.com/weebo-si-operator/weebo-openbao/commit/772dbdd7ab14dc0e82c37ad3c6d68b995aa4915a)) - Max Batleforc, Claude Opus 5.5
- OpenbaoInstance on the operator's login, template placeholders out - ([be552c5](https://github.com/weebo-si-operator/weebo-openbao/commit/be552c556bbd62187433b16174b42d341d45349d)) - Max Batleforc, Claude Opus 5.5
- scaffold from the weebo-operator-kit v0.29.0 template - ([143fc45](https://github.com/weebo-si-operator/weebo-openbao/commit/143fc45ef5af0bc18225e5040c80fbe4ab003cb7)) - Max Batleforc, Claude Opus 5.5
#### Bug Fixes
- release a held level or instance as soon as nothing cites it - ([1932486](https://github.com/weebo-si-operator/weebo-openbao/commit/1932486fbb35ebc833ed2faf8d652752bfaab26a)) - Max Batleforc, Claude Opus 5.5
#### Tests
- the spaces on a real OpenBao 2.7.1 (task test:live-openbao) - ([d39b564](https://github.com/weebo-si-operator/weebo-openbao/commit/d39b564798bf9ed30bad382dc9366a8e4cb1ef70)) - Max Batleforc, Claude Opus 5.5

- - -

Changelog generated by [cocogitto](https://github.com/cocogitto/cocogitto).