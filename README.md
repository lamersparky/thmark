<img width="256" height="256" alt="thmark cpp threescore" src="https://github.com/user-attachments/assets/d96be44b-a2c4-4891-a24f-b695be1c8cd0" />


# THMARK 1.3.0: THREESCORE

THMARK marks files and development-build artifacts with a deterministic, locally generated chip-style PNG. In 1.3.0, that PNG is also the complete verification record. The name **THREESCORE** refers to the self-contained seal.

## What it does

- Reads the original file and calculates its SHA-512 fingerprint without modifying it.
- Derives 18 internal nine-digit slots from the content fingerprint. These drive the chip artwork.
- Generates a 256 x 256 RGBA PNG directly in C++ with a small filename label.
- Embeds the verification record in a standard PNG `tEXt` chunk under the keyword `THREESCORE`.
- Verifies the artifact using only the artifact and its THREESCORE PNG. No separate manifest is required.
- Supports multiple files in one marking command.
- Uses a built-in bitmap font, SHA-512 implementation, CRC/Adler routines, and PNG encoder. No external libraries, network, SVG, or image service is required.

The filename is a label, not part of the content fingerprint. Identical contents produce the same central chip design. Renaming changes the label. Modified contents produce a different fingerprint and normally different artwork.

## Build

```zsh
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic thmark.cpp -o thmark
```

Or use CMake:

```zsh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Mark

```zsh
./thmark mark ./build/lamer-ai ./dist/lamer-ai-win.zip ./dist/lamer-ai-android.apk
```

Each artifact gets one companion file:

```text
lamer-ai
lamer-ai.threescore.png
```

The artifact itself is never modified.

## Verify

```zsh
./thmark verify ./build/lamer-ai
```

THMARK reads the embedded record from `./build/lamer-ai.threescore.png`. An explicit seal path can also be supplied:

```zsh
./thmark verify ./renamed-build ./release/lamer-ai.threescore.png
```

The embedded record retains the original filename, so verification can still work after the artifact is renamed or moved, provided the matching seal is supplied.

## What's inside the PNG

The PNG contains the visible chip artwork plus a `THREESCORE` text chunk containing the format version, SHA-512 algorithm, full artifact fingerprint, original byte size, original filename, and a SHA-512 integrity check over the record. Ordinary PNG viewers ignore the metadata and display the artwork normally.

PNG chunk CRCs and the record checksum detect accidental corruption or modification. They are not a digital signature: an attacker who can replace the artifact and seal can generate a matching pair. THREESCORE proves that the artifact matches the fingerprint embedded in the supplied seal; it does not prove who created or published that seal. Publisher authenticity requires a separately trusted digital signature.

## Exit codes

- `0`: marking succeeded or artifact verified.
- `1`: operation error, invalid seal, or artifact mismatch.
- `2`: command-line usage error.
