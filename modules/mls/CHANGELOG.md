# mls — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL:** `framing.unprotectPublic` refuses bytes after the `PublicMessage`, and `framing.decryptSenderData` bytes after the three fields of `SenderData`, with `error.Malformed` (both were ignored). **Fix:** `Group.unprotectApplication` copies the plaintext out before it uses up the ratchet key, so a message is no longer lost when the caller's allocator fails; `RatchetTree.addLeaf` changes nothing and leaves the leaf to the caller when it runs out of memory (it kept the leaf, and half of the unmerged-leaves lists).
- **2026-12-22** — **Fix (RFC 9420 §12.4.3):** a Commit that changes the committer's signature key (`CreateCommitParams.leaf_content`, §7.5) and adds a member signed the `GroupInfo` with the OLD key, while the tree it describes already holds the new one, so every invited member refused the Welcome. It is signed with the key of the new leaf now.
- **2026-12-22** — **BEHAVIOURAL, SECURITY:** The creator of a group could crash an invited member with an
  epoch number at the end of its range. Affected: tags 2026-08-15 to 2026-12-19.
  A group at epoch 2^64 - 1 refuses to create, process or externally join a Commit with `error.WrongEpoch`;
  the epoch is the inviter's number, and the `+ 1` was an integer overflow. **Fix:** an UpdatePath with more
  nodes than any tree has levels is refused (`error.Malformed`) before its keys are compared. **Performance:**
  key uniqueness over the whole tree, duplicate PSK ids in one Commit and the capability rules
  (`required_capabilities`, a leaf's extensions) no longer compare every pair of lists whose length the sender
  picks.
- **2026-12-22** — **BREAKING, SECURITY:** An unauthenticated Welcome or `GroupInfo` with an empty ratchet
  tree made the receiver read out of bounds. Affected: tags 2026-08-15 to 2026-12-19.
  `treemath.Error` has a new member, `InvalidNodeIndex`: `direct_path`, `copath` and
  `common_ancestor_semantic` return it for a start node outside the tree (they trapped or never ended);
  `parent` and `sibling` return `null` there. No `Group` error set changed. **BEHAVIOURAL:**
  `RatchetTree.decode` refuses (`error.Malformed`) a `ratchet_tree` whose last node is blank, or of zero nodes
  (§12.4.3.3; zero nodes made the tree hash of an unauthenticated Welcome or `GroupInfo` read out of bounds),
  and an `unmerged_leaves` entry that is blank, is not below its parent node, or is missing from a non-blank
  node in between (§12.4.3.1). **ADDITIVE:** `treehash.treeHashExcluding`. **Fix:** `treeHash`, `resolution`,
  `filteredDirectPath`, `parentHash`, `updateLeaf`, `removeLeaf`, `processUpdatePath` and `applyUpdatePath`
  return an error for an index outside the tree; `removeLeaf` freed nodes twice when its reallocation failed.
  **Performance:** `validateParentHashes` no longer copies the whole tree for each parent node, nor compares
  the unmerged leaves again for each leaf with the same parent hash.
- **2026-12-22** — **BEHAVIOURAL:** `Reader.readEnum` of an exhaustive enum returns `error.Malformed` for a tag without a name (undefined behaviour before); an `ExpandWithLabel` output longer than `255 * Nh` bytes is `error.LabelTooLong`; `protectPrivate` with a `padding_len` that does not fit an `opaque<V>` is `error.VectorTooLong` (an overflow before). **Fix:** a hand-built `Reader`/`Writer` with `pos` past its buffer is an error; `PublicMessage.encodedLen` no longer counts a `membership_tag` that `encode` does not write; `decodeVarVec` frees the elements already decoded when a later one is malformed.
- **2026-12-09** — **Added:** the ML-DSA suites of draft-ietf-mls-pq-ciphersuites-08, `0x0020` (X-Wing, ChaCha20-Poly1305, ML-DSA-44), `0x0021` (ML-KEM-768, AES-256-GCM, ML-DSA-65), `0x0022` (ML-KEM-1024, AES-256-GCM, ML-DSA-87), in `suite.pq_supported`; `suite.MlDsa(M, …)` / `MlDsa44`/`65`/`87` adapt std's `std.crypto.sign.mldsa`: keygen, signing (through `SecretKey.signer`) and verification run one frame down under their own burns, because std wipes nothing (every signature left rho' on the dead stack, a key recovery with the public signature). `PublicKey`/`Signature` hold encodings only. `CipherSuite.signatureKeyPair` builds a pair in place when the scheme offers `generateDeterministicInto`. `CipherSuite.wipeSignatureKeyPair` zeroes a whole signature key pair. Tests: FIPS 204 widths, byte-exact to std, negative cases; `src/stackprobe_mldsa_test.zig` (clean); ctgrind row `mldsa` (57 in-file, all std's reference-level contexts). These suites need a thread stack of about 1.2 MiB (ML-DSA-87 keygen).
- **2026-12-09** — **Fixed (review of the PQ suites):** admission refuses a non-canonical post-quantum HPKE key (`PqKem.validatePublicKey`, from `hpke`); `keyschedule.externalInitSenderDeterministic` takes `hpke.schedule.Ephemeral(S.Kem)` (unchanged type for the DHKEM suites, now usable for PQ ones); KEM key pairs and node secrets held on the stack by `create`, `fromWelcome`, `createCommit` and TreeKEM are wiped (every suite).
- **2026-12-09** — **Added:** the post-quantum KEM suites of draft-ietf-mls-pq-ciphersuites-08, `0x0010`-`0x0017` (X-Wing, MLKEM768-P256, MLKEM1024-P384, ML-KEM-768/1024 with Ed25519/ECDSA signatures), in `suite.pq_supported` (not `supported`: the code points are requested, not assigned); `suite.PqKem(K)` adapts `hpke`'s PQ KEMs; `CipherSuite.Nenc`, `kemKeyPairFromParts`, `wipeKemKeyPair`. **Fixed (all suites):** the external init's `kem_output` is checked against `Nenc`, not `Npk`; the `external_pub` buffer holds a two-byte length; TreeKEM `decryptPath` now wipes the node private key it derives. New dep: none (the KEMs are `hpke`'s).
- **2026-12-09** — **NO CONSUMER-VISIBLE CHANGE:** tests only — `src/wipespy_test.zig`: a `testkit.WipeSpy` as the group's / secret tree's allocator (ReleaseFast only, `optimizedOnly`) observes the heap wipes right before `free` that no safe-build test could see: `EpochTree.deinit` (node array, both ratchets of a leaf), the sent-private `authenticated_content`, `ApplicationMessage.deinit`, the epoch history array (grown-out and final). Removing all seven wipes (delta mutants 22-24, 69, 87, 105, 108) fails all four tests.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — the key-schedule, tag, tree-derivation and signing helpers on their own (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-25** — **NO CONSUMER-VISIBLE CHANGE:** tests only — 13 tests from the delta mutation run (receiver checks of ReInit/branch successors, whole-tree capability checks, lifetime bounds, secret-tree wiring and ratchet exhaustion, padding, trailing bytes, the handshake guard of `unprotectApplication`, an Ed448 suite row); no production line moved.
- **2026-11-25** — **Performance + behaviour change:** Ed25519 suites (`0x0001`, `0x0003`) sign through `ct25519.signEd25519` (the same signature bytes as std's `KeyPair.sign`) and verify through `ct25519.verifyEd25519Strict`: a small `PrivateMessage` protect+open 1.36 → 0.67× OpenMLS, protect alone 1.32 → 0.48× (interleaved A/B in the bench shield). **Behaviour change:** Ed25519 verification is now strict, as OpenMLS's (`ed25519-dalek` `verify_strict`) — non-canonical `R`, a small-order public key and signatures that only pass the cofactored equation are refused (`SignWithLabel` output of any RFC 8032 signer still verifies). New dep `ct25519`. No API change.
- **2026-11-23** — **Added:** `suite.Ed448.KeyPair.generateDeterministicInto(out, &seed)`, the seed by pointer and the key pair through `out` (the std-shaped `generateDeterministic(seed)` stays, now a wrapper of it). `secrettree.EpochTree.init` copies the epoch's encryption secret straight into its heap node instead of through an optional temporary on the stack. ctgrind counts unchanged, digests re-pinned.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — Constant time: new ctgrind target `group` in `src/ctgrind_harness.zig` — `Group.protectApplication` twice after a real create + Add + Welcome, the sender's `EpochSecrets` and Ed25519 key tainted (secret tree built and ratchet advanced under taint), opened by an untainted second member. 2 in-file contexts (std Ed25519 signing), 3 on the portable `cpu=x86_64` build. No code change.

- **2026-11-21** — ReInit and subgroup branching (RFC 9420 §11.2/§11.3): new `Group.reinit` (set when an adopted Commit carried a ReInit; the group then refuses to send, new `error.GroupReinitialized`), `createSuccessor`/`SuccessorParams`, `reinitialize(S2, …)` (suite may change; new `error.NotReinitialized`), `branch`, `successorPsk`, `joinSuccessor(S2, usage, …)` with §11.2/§11.3's receiver checks (new `error.InvalidSuccessor`; `WelcomeParams.successor`/`Successor`). A resumption PSK with usage `reinit`/`branch` is admitted in exactly a successor's first Commit. **Source-breaking:** three new `group.Error` values.

- **2026-11-21** — A `Group`'s retained memory no longer grows with every adopted Commit (was about 5 KB per epoch): the new epoch's state (ratchet tree with every byte field, GroupContext extensions, path secrets) is deep-copied into a fresh epoch arena and the Commit's own arena is released when the Commit returns; only the resumption-PSK history (on `gpa`) grows, one entry per epoch. **Source-breaking:** the `Group.epoch_arenas` field is removed. Behaviour change: a leaf returned by `updateLeaf` is valid until the next Commit is adopted (it was valid until `deinit`).

- **2026-11-21** — Cipher suites `0x0004` (`MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448`) and `0x0006` (`MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448`) are instantiated: `suite.Mls256X448Aes256GcmSha512Ed448`, `suite.Mls256X448ChaCha20Poly1305Sha512Ed448` (`hpke.X448Kem`, Ed448 from the `ed448` module — new dep — wrapped as `suite.Ed448`), added to `suite.supported`: all seven registry suites. The four suite-filtered vector files now carry all seven suites' upstream records. `keyschedule`'s HPKE `suite_id` comes from `hpke.schedule.suiteIdOf`.

- **2026-11-21** — §7.3/§10.1 admission validation in `Group`: new `Policy.check_capabilities` (GroupContext `required_capabilities` and the credential types in use, against every leaf, at every epoch transition and on join), `Policy.check_lifetime` (`createCommit` checks added KeyPackages against `io`'s real-time clock; `processCommit` against new `CommitParams.now` when given), `Policy.credential_validator` / new `CredentialValidator` (§5.3.1 hook on every admitted leaf, new `error.CredentialRejected` — **source-breaking** for an exhaustive switch over `group.Error`). Behaviour change: §7.2's default extension types in a leaf no longer need a `capabilities.extensions` entry (they were refused before); a joined tree's leaves now get the leaf-only rules; a Commit adding an expired KeyPackage, or one whose credential type some member does not list, is refused (`error.LeafNodeInvalid`).

- **2026-11-21** — `Group.createCommit` can change the committer's leaf content (§7.5): new `CreateCommitParams.leaf_content` / `Group.LeafContent` (new signature key pair, credential, capabilities, extensions; deep-copied; forces the path). Behaviour change: `processCommit` now applies §7.3's leaf-only extension rule (`Policy.check_leaf_extensions_supported`) to the committer's path leaf as it already did to Add and Update leaves (`error.LeafNodeInvalid`).

- **2026-11-21** — `Group` drives the epoch's §9 secret tree: new `protectApplication`/`unprotectApplication` (application data as `MLSMessage(PrivateMessage)`, OpenMLS's out-of-order 5 / forward 1000 defaults: `group.out_of_order_tolerance`, new `Policy.maximum_forward_distance`), and proposals/Commits can be sent as `PrivateMessage` (`ProposeParams.framing`/`CreateCommitParams.framing`, new `HandshakeFraming`/`PrivateFraming`, default `.public_message`) and are accepted that way by `processCommit`. New `secrettree.EpochTree` (§9.2 deletion: only unconsumed node secrets are held), new `framing.ProtectPrivateParams.signature` (a pre-made signature, for a Commit). **Source-breaking:** `group.Error.PrivateHandshakeNotSupported` is removed (an exhaustive `switch` naming it no longer compiles), and `createProposal` takes `*Self` instead of `*const Self`. Behaviour change: the first `PrivateMessage` of an epoch wipes `secrets.encryption_secret` (the tree holds the root).

- **2026-11-20** — `treemath` gains RFC 9420 Appendix C's `common_ancestor_semantic` and `common_ancestor_direct` (cross-checked against each other on every node pair of full trees up to 64 leaves); no existing behaviour changes.
- **2026-11-17** — Behaviour change: in the NIST-curve suites (0x0002/0x0005/0x0007) a KeyPackage `init_key` or a leaf / path `encryption_key` that is not a valid P-256/P-384/P-521 point is refused at admission (`error.LeafNodeInvalid`, the X25519 low-order refusal's points: `createCommit`, `processCommit`, a Welcome's tree, an external join) instead of being admitted and failing at the first encapsulation to it. Uses `hpke`'s new `validatePublicKey`.
- **2026-11-17** — Cipher suite `0x0005` (`MLS_256_DHKEMP521_AES256GCM_SHA512_P521`) is instantiated: `suite.Mls256P521Aes256GcmSha512P521` (`hpke.P521Kem`, `aesgcm.Aes256Gcm`, HKDF/HMAC-SHA512, ECDSA from the `p521` module — new dep) and added to `suite.supported`, which now holds five of the seven registry suites (X448/Ed448 wait for an X448 KEM in `hpke`). The suite-filtered vector files are re-filtered to suites {1, 2, 3, 5, 7}. The upstream P-521 vectors write private keys as minimal integers (65 bytes), and the KAT harnesses left-pad them. SPEC: new "Cipher suites" section; delta mutation 11/11 killed (card 51/52, 1 eq); ctgrind counts unchanged, source pins re-pinned.
- **2026-11-17** — Cipher suite `0x0007` (`MLS_256_DHKEMP384_AES256GCM_SHA384_P384`) is instantiated: `suite.Mls256P384Aes256GcmSha384P384` (`hpke.P384Kem`, `aesgcm.Aes256Gcm`, HKDF/HMAC-SHA384, ECDSA from the `p384` module — new dep) and added to `suite.supported`. The suite-filtered vector files are re-filtered to suites {1, 2, 3, 7}.
- **2026-11-17** — Cipher suite `0x0002` (`MLS_128_DHKEMP256_AES128GCM_SHA256_P256`) is instantiated: `suite.Mls128P256Aes128GcmSha256P256` (`hpke.P256Kem`, `aesgcm.Aes128Gcm`, ECDSA from the `p256` module — new dep) and added to `suite.supported`, so every official vector file runs for it too. **BREAKING:** the signature encodings are now the suite's (RFC 9420 §5.1.1/§5.1.2). New `S.encodeSignature`/`decodeSignature` (EdDSA `R || S`, ECDSA DER), `S.encodePublicKey`/`decodePublicKey` (EdDSA raw, ECDSA uncompressed SEC1 only; a compressed or hybrid point is `error.WrongKeyLength`), `S.signatureKeyPair(priv, out)` and the widths `Nspk`/`Nssk`. `S.Nx` is now the MAXIMUM signature width. Every verifier and signer in `tree`/`keypackage`/`framing`/`welcome`/`treekem`/`group` goes through them, and a signature that does not parse is still `error.WrongKeyLength`. **BREAKING:** `treekem.applyUpdatePath` takes `comptime S` first. It used to hash parent hashes with `suite.default`'s SHA-256 whatever the group's suite was (finding; harmless only while every wired suite used SHA-256). `Group.create`/`fromWelcome` rebuild KEM key pairs with `hpke`'s new `Kem.keyPairFromSecret`, and a NIST scalar outside `[1, n-1]` is `error.PrivateKeyMismatch`. ECDSA signatures are not reproducible, so the vector checks for these suites verify signatures instead of comparing their bytes (crypto-basics, message-protection). The suite-filtered vector files are re-filtered to suites {1, 2, 3}. Tests: `welcome.json`'s teeth case now flips `group_id` (a middle-byte flip could land in a length prefix and silently skip the case).
- **2026-11-17** — tests: RFC 9420 §10.1's "the cipher suite and protocol version of the KeyPackage match those in the GroupContext" MUST was implemented on both sides (`createCommit` and `processCommit` return `error.KeyPackageMismatch`) but no test reached it. Two new `group.zig` tests pin both fields on both paths with a re-signed KeyPackage whose only fault is that field. A `0x0003` KeyPackage has the same key and signature widths as a `0x0001` group's, so this comparison is the only thing that tells them apart. No code change.
- **2026-11-17** — Cipher suite `0x0003` (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`) is instantiated: `suite.Mls128X25519ChaCha20Poly1305Sha256Ed25519` (the `chachapoly` AEAD via `hpke.ChaCha20Poly1305`). New `suite.supported` lists every instantiated suite; every official vector file the module drives for `0x0001` (crypto-basics, key-schedule, psk_secret, secret-tree, message-protection, transcript-hashes, welcome, tree-validation, treekem, passive-client-welcome, passive-client-handling-commit, plus the commit-generation KATs over treekem/handling-commit) now runs once per `supported` suite. The suite-filtered embedded files (`tree-validation`, `treekem`, `passive-client-welcome`, `passive-client-handling-commit`) are re-filtered from the same upstream commit to suites {1, 3}; `tree-operations` and `passive-client-random` exist upstream for `0x0001` only. `keyschedule`'s external-init `suite_id` takes its KDF id from `hpke.kdf.Of(S.Nh)` instead of a fixed HKDF-SHA256. Suite selection stays a compile-time choice: a `Welcome`/`GroupInfo` for another suite is still `error.CipherSuiteMismatch`.
- **2026-10-19** — AES-GCM moved from `std.crypto.aead.aes_gcm` to the zig-libs `aesgcm` module (new dep; Zig 0.17 #36256). The default suite uses `aesgcm.Aes128Gcm`; `keyschedule.zig` AEAD-id detection accepts both the `aesgcm` and the std types. Same bytes on the wire.
- **2026-10-18** — Ported to Zig 0.17.0. `X25519.KeyPair.generateDeterministic` no longer returns an error union (`try` dropped on Kem key pairs); `ArrayList` literal replaced by field assignment in `reserveAdoption` (new `pointer_stability` field); `@typeInfo` `decl_names`/`field_names`; `EnumSet.empty`. `example/main.zig` wraps the Kem `generateDeterministic` in `@as(anyerror!…)`.
- **2026-10-10** — tests: deterministic fuzz driver `MLS_FUZZ` (`src/fuzz_test.zig`): `mls-decode` (KeyPackage / Welcome / Commit MLSMessages of a real exchange, damaged, through the decoders and the joiner) and `mls-group` (a two-member group: a genuine Welcome joins and a genuine Commit advances the member; every flipped Welcome/Commit bit is refused, a refused Commit leaves the member able to take the genuine one). 25,000 runs each (`.scale` 8), ReleaseSafe, clean.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `ks`, `tree`, `priv`, ReleaseFast, suite 0x0001). `ks` taints the init, commit and PSK secrets through `deriveEpoch`; `tree` taints the encryption secret through every node secret, the ratchet base, `Ratchet` and `Window`; `priv` taints the content key/nonce, sender-data secret and signing key through `protectPrivate`, `decryptSenderData` and `decryptContent`. `ks` and `tree`: 0 in-file contexts; `priv`: 4, std's Ed25519 signing internals and the AES-GCM tag-verify outcome. TreeKEM path secrets and HPKE are the `hpke` module's rows. No code change.
- **2026-10-09** — **NO CONSUMER-VISIBLE CHANGE:** `check-secret-api` closed at 0 findings. `treekem.Staged(S).Node` is renamed `PathNode` (it shadowed the public `tree.Node` in the lint and made the public ratchet tree look secret-bearing); `framing.membershipTag`/`verifyMembershipTag`, `keyschedule.zeroSecret` and `welcome.GroupSecrets` (slices only) / `Welcome.findSecret` carry `secret-api-ok` markers with their reasons. No burn or signature changed, so no new probe.

- **2026-10-09** — **BREAKING:** dead-stack sweep of mls's own API. Secret inputs go in by `*const`, secret results come out through an `out` parameter, and every public entry point zeroes the stack its body dirtied (`src/burn.zig`: 4 KiB HKDF/MAC/AEAD paths, 48 KiB KEM/HPKE/signature paths, 96 KiB `Group` operations). Changed: `crypto.ExpandWithLabel{,Scratch}`/`DeriveSecret` (now `out: *[Nh]u8`)/`DeriveTreeSecret` (secret by pointer), `SignWithLabel{,Alloc}` (key pair by pointer), `DecryptWithLabel{,Scratch}` (`skR` by pointer); `keyschedule.extractInitCommit`/`joinerSecret`/`memberSecret`/`welcomeSecret`/`epochSecret`/`deriveEpoch`/`deriveEpochFromJoiner`/`pskSecret`/`externalKeyPair`/`externalInitSender{,Deterministic}`/`externalInitReceiver` (out params), `mlsExporter`/`confirmationTag`/`membershipTag`/`verify*Tag` (key by pointer); `secrettree.childSecret`/`nodeSecret`/`ratchetBaseSecret`/`senderDataKeys`, `Ratchet.init`/`current`, `Window.init`/`get` (out params); `welcome.welcomeKeyNonce`, `encryptGroupInfo`/`decryptGroupInfo`, `decryptGroupSecrets`, `join(…, params: *const JoinParams, out: *Joined)`; `treekem.stageUpdatePath(…, out: *Staged)`, `sealUpdatePath(…, staged: *const Staged, …)`, `Staged.pathSecretFor(…, out) bool`; every params struct field holding a key (`signature_key_pair`, `encryption_key_pair`, `leaf_key_pair`, `path_secret_0`, `membership_key`, `key_nonce`, `sender_data_secret`, `init_key_pair`, `Group` `encryption_priv`/`init_priv`) is now `*const`; `Group.create`/`fromWelcome`/`joinByExternalCommit` land the group in `out` and `Group.epochAuthenticator` writes to `out`. New `src/stackprobe_test.zig` (30 entry points, ReleaseFast): before, every one but `EncryptWithLabel`, `externalKeyPair` and `epochAuthenticator` left epoch secrets, path/node secrets, HPKE/signature private keys, ratchet keys or HMAC pads on the dead stack (e.g. `Group.joinByExternalCommit` all 12 epoch secrets up to 18 KiB deep); after, 0 on all 30, and 191 residues with the burns cut to 64 B (the probe sees them). `example/` and `example-apps/mls-chat` follow the new shapes.

- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE:** follows `hpke`'s pointer/out-param API (dead-stack sweep): HPKE private keys go to `openBase`/`setupBaseR` by pointer, `setupBaseS`/`setupBaseR` write into a local `Setup`/`Context` that is wiped on return, key pairs are derived into out-params. mls's own API is unchanged — `externalKeyPair` still returns the pair by value and `DecryptWithLabel*` still take `skR` by value; both belong to mls's own dead-stack sweep (not done yet).

- **2026-10-06** — **BEHAVIOURAL:** a small-order X25519 HPKE key is refused at admission. A
  KeyPackage whose `init_key` or leaf `encryption_key` is the all-zero point (or any other
  small-order encoding) was accepted by an Add, after which every path Commit reaching that
  leaf failed (`DhFailed`/`Malformed`) until it was removed. Now `createCommit` and
  `processCommit` refuse such an Add or Update, and the external joiner's own KeyPackage, with
  `error.LeafNodeInvalid`; `processCommit` refuses one in an UpdatePath (`LeafNodeInvalid` for
  the leaf, `InvalidUpdatePath` for a parent node); `fromWelcome` and `joinByExternalCommit`
  refuse an imported tree carrying one (`LeafNodeInvalid`). Detected as std's
  `error.IdentityElement` from X25519 with a fixed scalar; X25519-KEM suites only; not a
  `Policy` switch. 4 tests added (detector, `createCommit`, `processCommit` genuine + 4
  insider forgeries, Welcome tree), RED before. Closes the SPEC Backlog item of the same day.


- **2026-10-06** — **Fixed a double free reachable from a received Commit.** A Commit whose
  proposal list names the same PreSharedKeyID twice made `validateProposalList` free its
  scratch encoding twice — explicitly, and again through its own `errdefer` — on both
  `createCommit` and `processCommit` (after authentication, so any member could send it).
  Mutation run: 40 of 41 killed, 1 equivalent; 4 tests added and 2 extended (insider-forged
  Commits refused by each path rule's own error, proposal authentication, an external
  Commit's signature, the remaining §12.2 list rules and §7.3 encryption-key uniqueness via
  `createCommit`, `join`'s PSK-list identity, `applyUpdatePath`'s §7.9.2 check). SPEC:
  done/resolved Backlog entries moved under "Done"; the long-lived-group memory growth is
  now named in "Where we are behind".

- **2026-09-11** — **BREAKING + BEHAVIOURAL.** `Group.processCommit` and `Group.createCommit` are
  transactional: a Commit is adopted whole or not at all, and a refusal at any step leaves the
  group exactly as it was. Until now a failure after the tree had been mutated set a poison
  flag and every later call returned `error.GroupPoisoned` — and an unauthenticated stranger
  could trigger that for every member with one message: an external Commit is signed with a key
  it carries itself, so one with a foreign `ExternalInit` passes every check up to the
  confirmation tag, by which time the tree has been merged. Both paths now build the new epoch
  on a working copy (`fork`: the tree's containers in an arena of their own, its byte fields
  still aliased) and swap it in after the last fallible step. **API:** `error.GroupPoisoned`
  and the `poisoned` field are removed; nothing in the repository referenced either,
  `example-apps/mls-chat` included. Measured with allocation-failure sweeps, one fresh object
  per failure point: the group was left changed at 24 of 34 points (member Commit), 19 of 26
  (external Commit) and 53 of 64 (`createCommit`); now at 0 of 40, 0 of 31 and 0 of 68. A
  member that lacks a PSK can take the same Commit again once the PSK arrives. Every arena the
  group owns now wipes its memory on release, so a refused Commit leaves no copy of the path
  secret it decrypted (1 live copies → 0). The sweeps also found 17 leaked
  allocations on `createCommit`'s failure paths (`treekem.sealUpdatePath`, `buildWelcome`),
  fixed here. Cost: in the measured shape a receiver's retained memory grows by ~5.2 KB per
  epoch instead of ~2.8 KB (per-Commit arena slack) — see `SPEC.md`'s Backlog.

- **2026-09-08** — `treemath.zig`'s port of RFC 9420 Appendix C now carries the IETF
  Trust's own copyright notice instead of resting on the merger doctrine. The file has always
  said openly that it translates the RFC's Python listing line for line; what changed is what
  that rests on. The IETF Trust claims copyright in the code inside its documents and grants
  it under the Revised BSD License (BCP 78 / TLP 5.0 §4.c defines "Code Components", and
  Appendix C is introduced as "The following python code demonstrates the tree
  computations") — so the author of the licence disagrees with the merger reading, and the
  weakest place to run that reading is an admitted line-for-line port. `modules/mls/NOTICE`
  item 2 reproduces the three conditions and the disclaimer; the source file carries the
  copyright line, as clause 1 asks. The condition is "keep the notice" and nothing else: no
  restriction on use, and the collection stays MIT. This also removes a disagreement inside
  the repository — `modules/ctap2pin/NOTICE` already cited RFC code under the same Trust
  terms.

- **2026-09-08** — `fuzzMessageInput`'s header stamp had never executed, for a third
  independent reason. The knob is drawn AFTER the byte draw, `Smith.slice` leaves the seed
  exhausted, and an exhausted `value(u8)` is the weight minimum — measured **0 of 14 seeds**
  stamped. The corpus gains one seed that can only decode because the branch ran: the complete
  `public_message` frame with its version and wire-format octets zeroed, plus the word `1`
  (`1 & 3 != 0` enables the stamp, `1 >> 5` selects `mls_public_message`). `fuzzMessageInput`
  now returns whether it stamped, so the guard pins `stamped` and `stamped_accepted` as exact
  counts from the same call the harness makes; `accepted` goes 5 → 6 and the five wire formats
  are unchanged. Tests only.

- **2026-09-07** — The three untrusted-wire fuzz targets — `MLSMessage.decode`,
  `RatchetTree.decode` and `LeafNode.decode` — had never seen a message, a tree or a leaf.
  Each drew `smith.bytes(&buf)` and then a ranged length, which returns the range minimum
  when fewer than eight input octets remain, so the length was 0 on every input; with no
  corpus, the lane ran exactly one round per target: `decode("")`. The draw is now one
  `smith.slice(&buf)` and each target carries a corpus built by this module's own encoder.
  ⭐ The `MLSMessage` harness also carried a comment claiming "three iterations in four get
  a well-formed 4-byte header written over the front". That branch had never executed once,
  for two independent reasons: it was guarded by `len >= 4` with `len == 0`, and the knob
  beside it was a ranged draw made after the input was exhausted, so it was 0 and the
  `!= 0` test was false. The stamp is now a documented `--fuzz`-only amplifier that cannot
  claim a rate, and the real headers come from the corpus. Measured: 13/13, 5/5 and 6/6
  non-empty seeds reach their decoder where 0 did; `MLSMessage` accepts 5 of 14 seeds
  covering all **5** §17.2 wire formats, `RatchetTree` accepts 3 of 6 carrying **8**
  non-blank nodes, `LeafNode` accepts 3 of 7 covering **3** distinct `leaf_node_source`
  discriminants. The second number is pinned in each guard because a zero-length
  `ratchet_tree<V>` is a *legal* frame — an accepted count alone would score a seed that
  walks no node the same as a tree with three real ones. ⭐ The corpus also puts the §7.1
  `unmerged_leaves` bound (`validateUnmergedLeaves`, the attacker-chosen array subscript a
  hostile `Welcome` reaches) inside the fuzz target for the first time.

- **2026-09-06** — **`NOTICE` rests the `src/data/` vectors on the IETF Trust's
  written grant instead of on merger doctrine, and becomes a third-party
  attribution.** The 15 JSON files come from the MLS working group's interop
  repository, which has no licence file — the old reasoning was "conformance
  data is not copyrightable expression", and the file even recorded that the
  IETF route did not reach. It does: BCP 78 §1.a makes a communication addressed
  to an IETF working group a Contribution, and TLP 5.0 §3.a licenses everyone to
  redistribute Contributions in full (§3.a(i)) or as unmodified portions with
  attribution to IETF (§3.a(iii)). Measured against upstream the same day: 9 of
  the 15 files are byte-identical (2 583 432 B), 5 are proper subsets whose every
  retained record is unmodified, and `tree-operations.json` holds all 5 upstream
  records unmodified but re-serialised — recorded, because §3.d grants no licence
  to modify. Root `NOTICE` §1 lists this module, 25 entries to 26. **No code
  changed.**

- **2026-08-12** — `create` and the commit path draw `init_secret` and `path_secret_0` with
  `io.randomSecure` rather than `io.random`. Not breaking — both functions
  already returned an error union, so `error.EntropyUnavailable` joins an
  inferred set and no signature changed. `std.Io.random` is a CSPRNG whose
  contract permits a silent fallback to a weaker seed (`std/Io.zig:2462`),
  and the default `Io.Threaded` takes it, seeding from pid + wall clock + an
  ASLR pointer. `init_secret` is the root of the epoch key schedule and
  `path_secret_0` carries the ratchet tree's forward secrecy, so both fail
  closed now instead of quietly accepting a degraded seed.
  ⚠ Not covered by this change: `S.Kem.generateKeyPair(params.io)` on the
  next line bottoms out in `io.random` **inside std**, which no call-site
  change here can reach.
- **2026-08-11** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against the
  mlswg/mls-implementations official interop test vectors.
- **2026-07-29** — External Commits (RFC 9420 §12.4.3.2) — joining a group **without an
  invitation**. Until now the only way in was a Welcome, which requires
  an existing member to have added you; an external Commit lets a
  newcomer join from a published `GroupInfo` alone. New
  `Group.joinByExternalCommit` (sender) and a `new_member_commit` branch
  through `processCommit` (receiver), plus
  `tree.RatchetTree.assignBlankLeaf` — the leftmost blank leaf, expanding
  right per §7.7 when there is none, which is the one step sender and
  receiver must compute identically and independently. `createCommit` is
  now a wrapper over a shared `commitInner`, so the regular and external
  paths cannot drift apart. §12.2's second validation procedure is a
  genuine whitelist (exactly one ExternalInit, at most one Remove, PSKs,
  nothing else) rather than the regular Commit's blacklist, and §8.3's
  external `init_secret` replaces the previous epoch's on both sides.
  Two receiver-enforced rules live in §12.4.3.2 rather than §12.2 and are
  easy to miss when building the whitelist from §12.2 alone: "the Commit
  MUST NOT include any proposals by reference"
  (`error.ProposalByReferenceInExternalCommit`) and "External Commits
  MUST contain a path field" (`error.ExternalCommitRequiresPath`). The
  second coincides with §12.4's `needs_path` today but is independent of
  it, and only the path rule is unconditional — so the distinct error is
  pinned by its own test, or the unconditional rule would quietly become
  an accident of proposal typing. **There is no upstream external-Commit
  test vector**, so this lands round-trip-anchored: a stranger joins from
  a published `GroupInfo`, every existing member processes the Commit,
  all three reach the same `epoch_authenticator` by opposite halves of
  §8.3, and the newcomer then commits again. Reject tests **re-sign** a
  real external Commit with the joiner's own key after spoiling it, which
  is what an attacker can actually do — §6.1 verifies a
  `new_member_commit` with the key carried inside the message — so they
  reach §12.4.2's validation rather than failing earlier on the
  signature. Not covered: resumption PSKs in an external join
  (`error.PskNotAvailable` — there is no history to resolve against), and
  resync where the receiver is the member being removed.
