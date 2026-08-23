# cpp-base58check-encoder - Shaggyv1 Project - Open-Source Project

A C++ command-line utility implementing the Base58Check encoding and decoding format, typically used in cryptocurrency systems (such as Bitcoin addresses) to serialize binary payloads securely with checksum validation.

## Project Features

- **No external dependencies**: Pure C++ standard library.
- **Embedded SHA-256**: Includes a custom, self-contained implementation of the SHA-256 algorithm.
- **Double-SHA256 Checksums**: Automatically calculates and validates the 4-byte checksum appended to the payload.
- **Base58 Mapping**: Excludes visually ambiguous characters (`0`, `O`, `I`, `l`) to prevent typographical errors.
- **Leading Zeros padding**: Accurately preserves leading zero bytes by prepending the corresponding `'1'` character.

## Repository Layout

```text
cpp-base58check-encoder/
├── src/
│   └── base58.cpp
└── README.md
```

## Compilation

Compile using any standard C++ compiler with `-std=c++11` or higher.

Using `g++`:

```bash
g++ -std=c++11 src/base58.cpp -o base58
```

## Running the Project

### Encode Base58Check (-e)

Pass the version byte (hex) and the payload (hex):

```bash
# Encode version 0x00 and a 20-byte RIPEMD-160 hash
./base58 -e 00 010966776006953d5567439e5e39f86a0d273bea
```

Output:
```text
Encoded Base58Check: 112LqScq9K46w1kGednS8SycwzZt
```

### Decode and Validate (-d)

Pass the Base58Check string to decode and verify:

```bash
# Valid checksum query
./base58 -d 112LqScq9K46w1kGednS8SycwzZt
```

Output:
```text
Decoded:   SUCCESS (Checksum Valid)
Version:   0x00
Payload:   010966776006953d5567439e5e39f86a0d273bea
```

```bash
# Corrupted checksum query (e.g. changing the last char 't' to 'x')
./base58 -d 112LqScq9K46w1kGednS8SycwzZx
```

Output:
```text
Decoded:   FAILED (Invalid format or corrupted checksum)
```

## Protocol Details

Base58Check payload layout:
`[1 byte version] [var-size bytes payload] [4 bytes double-SHA256 checksum]`
The 4-byte checksum is the first 4 bytes of `SHA256(SHA256(version + payload))`.

---
*Released under the MIT License by Sassywow.*

---
*Released under the MIT License by Shaggyv1.*
