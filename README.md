<p align="center">
  <img width="694" src="docs/logo.svg" alt="libsodium-cpp: cryptography for modern C++">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-17%20%7C%2023-0f766e?style=flat-square" alt="C++17 and C++23">
  <img src="https://img.shields.io/badge/libsodium-1.0.23-10b981?style=flat-square" alt="libsodium 1.0.23">
  <img src="https://img.shields.io/badge/wrapper-one%20header-0ea5e9?style=flat-square" alt="the wrapper is one header">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3fb950?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-api">API</a> ·
  <a href="#-errors">Errors</a> ·
  <a href="#-differences-from-the-c-api">Differences from C</a>
</p>

<h1></h1>

<img align="right" width="50%" src="docs/typed.svg" alt="The same job: 16 lines in C, 4 with libsodium-cpp">

**The libsodium you know, without the pain of C.**

A small C++17/C++23 wrapper for [libsodium](https://github.com/jedisct1/libsodium) 1.0.23, the cryptography library in C: encryption, signatures, passwords, hashes.

- **Easy:** one line to encrypt, one line to decrypt, the nonce is made for you.
- **Safe:** a public key, a secret key, a nonce and a signature are different types, and secret keys clear themselves.
- **Clear:** errors are values (`std::expected`) with a reason, not `-1`, or exceptions with `sodium::orThrow`.
- **Small:** one header, C++17 or C++23.

<br clear="right">

## 🚀 Quick start

### Step 1. Add it to your project

<details>
<summary><b>As a subfolder</b></summary>
<br>

```cmake
add_subdirectory(libsodium-cpp)
target_link_libraries(my_app PRIVATE libsodium_cpp::libsodium_cpp)
```

</details>

<details>
<summary><b>As an installed package</b></summary>
<br>

First `cmake --install build --prefix <folder>`, then:

```cmake
find_package(libsodium_cpp CONFIG REQUIRED) # with -DCMAKE_PREFIX_PATH=<folder>
target_link_libraries(my_app PRIVATE libsodium_cpp::libsodium_cpp)
```

The install puts `sodium.h`, the library and the two C++17 headers in `libsodium_cpp` subfolders, so it does not overwrite the files of a system libsodium.

</details>

### Step 2. Use it

```cpp
#include <sodium.hpp>
#include <iostream>

int main()
{
    const auto key = sodium::SecretKey::generate();

    auto boxed = sodium::encrypt("The cat sat", key); // the nonce is made for you and is at the start of the result
    if (!boxed) {
        std::cerr << "encrypt: " << boxed.error().message << '\n';
        return 1;
    }
    auto text = sodium::decrypt(*boxed, key);
    if (!text) { // a wrong key, or even one changed bit
        std::cerr << "decrypt: " << text.error().message << '\n';
        return 1;
    }
    std::cout << sodium::toBase64(*boxed) << " -> " << sodium::asText(*text) << '\n';

    // Logging in: only `stored` is in the database.
    const std::string stored = sodium::orThrow(sodium::hashPassword("secret password"));
    std::cout << stored << (sodium::verifyPassword("wrong password", stored) ? " yes" : " no") << '\n';
}
```

A file encrypted with a password, here with exceptions (`orThrow` throws `std::system_error`):

```cpp
namespace fs = std::filesystem;

// The salt (16 bytes), the header (24 bytes), then the parts. Each one has 17 bytes more than the data in it.
constexpr std::size_t kChunk = 1 << 16;
constexpr auto kCost = sodium::PasswordCost::moderate();

void encryptFile(const fs::path& from, const fs::path& to, std::string_view password)
{
    std::ifstream in(from, std::ios::binary);
    std::uintmax_t left = fs::file_size(from); // an exception when there is no file
    std::ofstream out(to, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit); // a full disk is an exception too

    const auto salt = sodium::Salt::generate();
    const auto key = sodium::orThrow(sodium::deriveKey<sodium::StreamKey>(password, salt, kCost));
    auto enc = sodium::orThrow(sodium::StreamEncryptor::create(key));
    out << sodium::asText(salt) << sodium::asText(enc.header());
    std::string buffer(kChunk, '\0');
    do {
        const auto n = static_cast<std::size_t>(std::min<std::uintmax_t>(left, kChunk));
        if (!in.read(buffer.data(), n)) // the size counts: in MSVC a read error looks like the end of the file
            throw std::runtime_error("read error");
        left -= n;
        const auto tag = left == 0 ? sodium::StreamTag::Final : sodium::StreamTag::Message;
        out << sodium::asText(sodium::orThrow(enc.push(std::string_view(buffer.data(), n), tag)));
    } while (left != 0);
    out.close();
}

void decryptFile(const fs::path& from, const fs::path& to, std::string_view password)
{
    std::ifstream in(from, std::ios::binary);
    std::ofstream out(to, std::ios::binary);
    out.exceptions(std::ios::badbit | std::ios::failbit);

    std::string salt(sodium::Salt::size(), '\0'), header(sodium::StreamHeader::size(), '\0');
    if (!in.read(salt.data(), salt.size()).read(header.data(), header.size()))
        throw std::runtime_error("read error");
    const auto key = sodium::orThrow(
        sodium::deriveKey<sodium::StreamKey>(password, sodium::orThrow(sodium::Salt::fromBytes(salt)), kCost));
    auto dec = sodium::orThrow(
        sodium::StreamDecryptor::create(sodium::orThrow(sodium::StreamHeader::fromBytes(header)), key));
    std::string buffer(kChunk + 17, '\0');
    while (!dec.finished()) { // a cut file ends with an exception: an empty part is too_short
        in.read(buffer.data(), buffer.size());
        out << sodium::asText(sodium::orThrow(dec.pull(std::string_view(buffer.data(), in.gcount()))).data);
    }
    out.close();
}
```

The data from `pull` is checked, but only `finished()` says that all of it has come. When decrypting a file ends with an error, delete what was already written. `to` must be a different file than `from`: opening it for writing deletes its content.

## 📖 API

Everything is in the namespace `sodium`. `Result<T>` is `std::expected<T, sodium::Error>`, `Bytes` is `std::vector<std::uint8_t>`. `sodium_init` is called for you.

| Function | What it does |
|---|---|
| `encrypt(message, SecretKey, ad = {})`, `decrypt(...)` | one secret key, XChaCha20-Poly1305 (IETF); the result is 40 bytes longer |
| `encrypt(message, BoxPublicKey to, BoxSecretKey from)`, `decrypt(..., from, to)` | for the owner of the key, who knows the sender (`crypto_box`); +40 bytes |
| `encryptWithNonce`, `decryptWithNonce` | the same with your own nonce, which is not in the result; only for protocols that require it |
| `seal(message, BoxPublicKey)`, `openSealed(..., BoxKeyPair)` | for the owner of the key, without a sender; +48 bytes |
| `sign(message, SignSecretKey)`, `verify(message, Signature, SignPublicKey)` | an Ed25519 signature next to the message |
| `hash<N>(data)`, `keyedHash<N>(data, HashKey)`, `Hasher<N>` | BLAKE2b, 16 to 64 bytes (32 by default); `Hasher` counts part by part |
| `hashPassword(password, cost)`, `verifyPassword(password, hash)` | a text for the database, Argon2id |
| `needsRehash(hash, cost)` | a normal `bool`: should you save a new hash at the next good login |
| `deriveKey<Key>(password, Salt, cost)` | a `SecretKey`, `StreamKey` or `HashKey` from a password |
| `StreamEncryptor`, `StreamDecryptor` | files and connections part by part (`crypto_secretstream`) |
| `randomBytes(n)`, `equal(a, b)` | random bytes; a comparison in constant time |
| `toHex`, `fromHex`, `toBase64`, `fromBase64` | in constant time, so also for keys; four variants of `Base64` |

`ad` is additional data: not secret, not in the result, but it must be the same when you decrypt (a file name, a version).

| Type | What it is |
|---|---|
| `SecretKey`, `BoxSecretKey`, `SignSecretKey`, `HashKey`, `StreamKey` | secret keys: you can only move them, they are cleared after a move and at the end of their life, and you cannot print them; only `bytes()` gives the bytes |
| `BoxKeyPair`, `SignKeyPair` | `publicKey` and `secretKey`; `generate()` or `fromSecretKey(key)` |
| `Nonce`, `BoxNonce`, `Salt` | random bytes from `generate()` |
| `BoxPublicKey`, `SignPublicKey`, `Signature`, `Digest<N>`, `StreamHeader` | public bytes; `==` in constant time |

Every type can be made from saved bytes with `fromBytes`, which checks the size. The input can be any `std::string`, `std::string_view`, string literal, or a `std::vector`, `std::array` or `span` of bytes, without a cast. `asText(bytes)` shows the result as text.

Do not use one `Hasher` object or one stream from two threads at the same time. Everything else works from any thread.

Encryption with one key is XChaCha20-Poly1305 and not `secretbox`: it has additional data and a standard construction (AEAD), and the nonce has 24 bytes, so a random one will not repeat.

## 🚨 Errors

`Error` has a `code` (`std::error_code`) and a `message`. C always returns `-1`; here you know what is wrong.

| Code | When |
|---|---|
| `sodium::errc::authentication_failed` | a wrong key, nonce or `ad`, a changed message, a part in the wrong order; no data |
| `sodium::errc::too_short` | shorter than the shortest encrypted message |
| `sodium::errc::bad_signature` | the signature does not match the message and the key |
| `sodium::errc::bad_public_key` | a public key for which everybody would know the secret |
| `sodium::errc::wrong_password` | a wrong password |
| `sodium::errc::bad_password_hash` | the text is not a password hash |
| `sodium::errc::bad_encoding` | wrong hex or base64 |
| `sodium::errc::stream_finished` | a stream after the last part or after a move |
| `std::errc::invalid_argument` | a wrong size, a key with only zeros, a key after a move, a password cost out of range |
| `std::errc::not_enough_memory` | Argon2 did not get memory |
| `std::errc::message_size` | longer than libsodium allows |

Two things are outside `Result`. When `sodium_init` fails (a broken system lock), the first call throws `std::system_error(errc::init_failed)`. When the system gives no random numbers, libsodium ends the program (`abort`).

## 🔍 Differences from the C API

These differences from C are there on purpose:

<details>
<summary><b>Show all 10 differences</b></summary>
<br>

1. `encrypt` makes a random nonce itself and puts it at the start of the result. In C the caller does this. The next bytes are the same as in C.
2. A key with only zeros is rejected. C encrypts with it.
3. A signing key with halves that do not match is rejected. C signs with it and so gives away the secret.
4. A key and a stream after a move are cleared and give an error.
5. After the last part, `push` and `pull` give `stream_finished`. C goes on.
6. `verifyPassword` tells apart a wrong password, a broken hash and no memory. In C it is always `-1`. Text after a zero byte in the hash is an error, and C skips it. Only zeros at the end, as in a buffer filled by C, are fine.
7. `needsRehash` is also true for a text that is not a hash. C then returns `-1`.
8. Too long data is `message_size`. C ends the program (`abort`). `toHex` and `toBase64` throw `std::length_error`.
9. You can call `Hasher::digest()` many times and go on. In C a second `_final` fails.
10. A cast number in `Base64` always means one of the four variants. C ends the program.

</details>

## 🔧 For developers

<details>
<summary><b>Build and test</b></summary>
<br>

You need CMake 3.24 or newer, a C++17 compiler (MSVC 2022, GCC, Clang) and Git. CMake downloads libsodium (git, the release tag from the first `GIT_TAG` in `CMakeLists.txt`) and builds a static library. It also downloads two headers that replace missing types in C++17: [tl::expected](https://github.com/TartanLlama/expected) v1.3.1 and [span-lite](https://github.com/martinmoene/span-lite) v0.11.0. C++23 does not use them.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
```

```powershell
cmake --build build --config Release
```

```powershell
ctest --test-dir build -C Release --output-on-failure
```

</details>

<details>
<summary><b>CI</b></summary>
<br>

- **CI** (`.github/workflows/ci.yml`) builds the project and runs the tests on every push to `main` and every PR: GCC and Clang on Ubuntu, MSVC on Windows, in Debug and Release (C++23), GCC in C++17, and GCC with ASan and UBSan (leaks, double free, access outside a buffer, undefined behavior). After the tests it installs the package and builds `test/consumer` with `find_package`, like another project would.
- **Upstream** (`.github/workflows/upstream.yml`) checks every Monday if there is a newer libsodium release tag. If yes, it updates the first `GIT_TAG`, builds, runs the tests and opens an issue `Upstream <tag>: tests passed/failed` with the result and a ready change for `CMakeLists.txt` (one issue for each release). You can also start it by hand (Actions → Upstream → Run workflow).

</details>

## 🚧 Limits

- Only keys are cleared. A decrypted message (`Bytes`), a password and the result of `key.bytes()` copied somewhere else are normal memory: when you need to, clear it with `sodium_memzero`.
- Not supported: key exchange (`crypto_kx`), subkeys (`crypto_kdf`), signatures part by part, keys from a seed, a tag separate from the message, AES-GCM and AEGIS, your own random generators, `crypto_core` and `crypto_stream`. You can use the raw C API after `#include <sodium.hpp>`; before the first such call you must call `sodium_init()` yourself.
- `fromHex` and `fromBase64` do not skip spaces or line ends.
- A `HashKey` has 32 bytes; C takes up to 64.
- In a 32-bit program, a password hash that needs more than 2 GiB of memory is `bad_password_hash`.
- The SSE, AVX and AES-NI code is included and is chosen by the processor while the program runs. Left out are: assembler (`.S`), the ARM cryptographic extensions, with MinGW GCC also AVX (GCC bug 54412 can crash the program), and with GCC and ASan AVX-512 (a similar bug).
- `Bytes` is a normal `std::vector`: when there is no memory for the result, it throws `std::bad_alloc`.

## 📄 License

libsodium uses the ISC license and is linked statically here. The wrapper itself uses the MIT license (file `LICENSE`). The two C++17 headers installed with the package have their own licenses: tl::expected CC0, span-lite Boost Software License 1.0.

---

🤖 AI model used: Claude Opus 5.6 eXtra
