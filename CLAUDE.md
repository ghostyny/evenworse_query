# mcm-class7-sandbox-escape — standalone public PoC of the ContainerManager class-7 part-path sandbox escape

Swift 6.4 + iPhoneOS SDK 27.2 + arm64 (`arm64-apple-ios17.0`) + POSIX/Darwin + bash. No third-party dependency. The MCM symbols are resolved at run time with `dlopen`/`dlsym`, so the app links no private dylib.

<directory>
POC/ - the whole PoC (4 files: `main.swift`, `Info.plist`, `PoC.entitlements`, `CLAUDE.md`)
build.sh - the single host-side build entry point (type-check, arm64 iOS link, optional codesign+install hint)
</directory>
<config>
.gitignore - Xcode / Swift / signing artifacts; `build/` is never committed
LICENSE - MIT
README.md - the writeup: bug, affected builds with image-VA addresses, mint chain, root cause, device reach, ceiling, reproduction
</config>

Two rules hold for every file here:

1. **Reach claims carry a label.** `[O]` is observed in the named image or receipt; `[I]` is inferred. Addresses are image VAs in the named image, never file offsets, never runtime addresses.
2. **Nothing claims a device result that was not produced here.** The host-side proof is the type-check and link; the device reach table is quoted from the campaign receipt, not re-observed.

Laws: minimal · standalone · every claim labelled · never claim an unrun test.

[PROTOCOL]: Update this header on change, then check CLAUDE.md
