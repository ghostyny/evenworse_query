# POC/
> L2 | Parent: ../CLAUDE.md

The complete PoC. One Swift file carries the whole primitive; the two plists are
the minimum a real device install needs. Nothing here is a library: `main.swift`
is the executable, so it keeps top-level code and every helper is file-private.

Member list

main.swift: the escape. `MCM.load()` dlsym-resolves the 11 required
  containermanager/libxpc/libSystem symbols (`container_query_*`,
  `container_copy_sandbox_token`, `xpc_string_create`, `xpc_release`,
  `sandbox_extension_consume`; `sandbox_extension_release` stays optional).
  `mintClass7Token()` does one class-7 query (own group id, part 3, flags
  `0x8100000000`, **no** `container_query_operation_set_part_domain`).
  `queryBounded()` bounds `container_query_get_single_result` with a wall clock
  because a symlinked part directory can wedge the daemon. `CachesSwap` moves
  `<own group>/Library/Caches` aside and installs the symlink; restore runs on
  every exit path through `defer`, so the swap is reversible. `entitledAppGroups()`
  reads the app's own `com.apple.security.application-groups` through
  `SecTaskCreateFromSelf`/`SecTaskCopyValueForEntitlement`, resolved dynamically
  because SecTask is not in the public iOS SDK headers. `runMain()` prints one
  `[PASS]`/`[FAIL]` line per step and exits non-zero on any FAIL.

Info.plist: the minimum app metadata (`CFBundleExecutable` =
  `mcm-class7-poc`, `arm64` required). `build.sh` rewrites the bundle id.

PoC.entitlements: the one capability the primitive needs,
  `com.apple.security.application-groups` with the placeholder `__APP_GROUP_ID__`
  that `build.sh` substitutes from `$APP_GROUP`. `com.apple.security.app-sandbox`
  is present but its correct value is unverified; the README's "Entitlements"
  section states why the control step, not the key, is the real assertion.

Laws: complete membership · one line per file · parent link · technical terms first

[PROTOCOL]: Update this header on change, then check CLAUDE.md
