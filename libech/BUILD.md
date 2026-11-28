# libech — build notes

## 16 KB page alignment is mandatory

Go's `-buildmode=c-shared` produces `PT_LOAD` segments aligned to **4 KB** by
default, regardless of the NDK version. That library installs fine and then
**fails to load at runtime** on any app whose `targetSdk >= 35` running on a
16 KB-page arm64/x86_64 device: Android refuses the `dlopen`/`System.loadLibrary`
and the process either throws or dies immediately.

The symptom is an instant crash on app launch with no useful Java stack trace —
the failure happens in the dynamic loader before any of our code runs, so the
usual "look at the Kotlin stack" debugging path shows nothing.

### Fix

Pass the linker flag explicitly for the 64-bit ABIs:

```sh
export CGO_LDFLAGS="-Wl,-z,max-page-size=16384"
CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC=aarch64-linux-android21-clang \
  go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o libech.so ./libech/
```

`armeabi-v7a` is 32-bit only and keeps the 4 KB default; the flag is harmless
there but unnecessary.

### How to verify (do not trust the flag)

Read the real program headers:

```sh
readelf -lW libech.so | awk '/^  LOAD/{print $NF}' | sort -u
```

Every `LOAD` alignment must be `0x4000` (16384). A value of `0x1000` means the
build is broken for modern devices even though nothing in CI's compile step
complained.

CI enforces this in `.github/workflows/ech-proxy-libech.yml` (step
"Verify 16 KB page alignment") so a regression fails the build instead of
shipping a library that crashes on launch.

## Verified consumer requirement

EhViewer (the host app this library is primarily built for) declares
`compileSdk = 36`, `targetSdk = 36`, `minSdk = 23`, and sets
`android:extractNativeLibs="false"`, so its native libraries are loaded straight
from the APK. Both conditions make correct segment alignment non-optional.
