# evenworse_query

Proof of concept for a class-7 `ContainerManager` sandbox escape on iOS.

A sandboxed app can use a symlink inside its own app group to query another app's container or a `SystemGroup` and obtain a `sandbox_extension` token.

## Components

- `containermanagerd` / `ContainerManagerCommon`
- `libsystem_containermanager`
- `POC/main.swift`

## Build

```sh
APP_GROUP=group.example.mcmclass7poc ./build.sh
```

## Run

```sh
./build/mcm-class7-poc --group group.example.mcmclass7poc
```
