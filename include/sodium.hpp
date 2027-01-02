#pragma once
// C++17/C++23 RAII wrapper for libsodium 1.0.23: encryption with one key or with a key pair, signatures, hashes,
// passwords, encrypted streams, hex and base64. Every kind of key, nonce and signature is a type of its own, so they
// cannot be swapped; secret keys are wiped when they die. C says only "-1": errors here name the cause
// (sodium::errc) as std::error_code.
//
// sodium_init is called for you. If it fails, which it does only when the system's lock is broken, the first call
// throws std::system_error(errc::init_failed). Without a working source of random numbers C ends the program.

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

namespace sodium {

// Everything up to shared::Wiped is shared by the C++17 and C++23 variants below: one category object, so error
// codes compare equal in a program that mixes both standards.

// C has no codes at all; these are the causes the wrapper can tell apart: e.code == sodium::errc::wrong_password.
enum class errc {
    authentication_failed = 1, // wrong key, nonce or additional data, or the message was changed
    bad_signature,             // not made by this key for this message
    too_short,                 // shorter than any encrypted message: cut, or not a message at all
    bad_public_key,            // a point nobody can have the secret key of
    wrong_password,
    bad_password_hash, // not a string made by hashPassword
    bad_encoding,      // not hex, or not this variant of base64
    stream_finished,   // the final chunk is behind, or the stream was moved from
    init_failed,
};

} // namespace sodium

template <>
struct std::is_error_code_enum<sodium::errc> : std::true_type {};

namespace sodium {

inline const std::error_category& category() noexcept
{
    struct Category : std::error_category {
        const char* name() const noexcept override { return "sodium"; }
        std::string message(int c) const override
        {
            switch (static_cast<errc>(c)) {
            case errc::authentication_failed: return "wrong key, or the message was changed";
            case errc::bad_signature: return "the signature does not match the message and the public key";
            case errc::too_short: return "too short for an encrypted message";
            case errc::bad_public_key: return "unusable public key";
            case errc::wrong_password: return "wrong password";
            case errc::bad_password_hash: return "not a password hash";
            case errc::bad_encoding: return "invalid hex or base64 text";
            case errc::stream_finished: return "the stream has already ended";
            case errc::init_failed: return "libsodium cannot be initialized";
            }
            return "unknown error";
        }
    };
    static const Category c;
    return c;
}

inline std::error_code make_error_code(errc e) noexcept { return {static_cast<int>(e), category()}; }

struct Error {
    std::error_code code; // compare: e.code == sodium::errc::authentication_failed
    std::string message;  // code.message(), or a clearer text for the errors the wrapper itself finds
};

using Bytes = std::vector<std::uint8_t>;

// What a guess of a password costs: the attacker, and you at every login. The numbers are libsodium's own.
struct PasswordCost {
    unsigned long long passes; // 1 .. 4294967295
    std::size_t memory;        // bytes, 8192 .. 4398046510080 (2147483648 in a 32-bit program)

    static constexpr PasswordCost interactive() noexcept // 64 MiB: a login on a web page
    {
        return {crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE};
    }
    static constexpr PasswordCost moderate() noexcept // 256 MiB
    {
        return {crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE};
    }
    static constexpr PasswordCost sensitive() noexcept // 1 GiB, seconds: a key that protects files
    {
        return {crypto_pwhash_OPSLIMIT_SENSITIVE, crypto_pwhash_MEMLIMIT_SENSITIVE};
    }
};

enum class StreamTag : std::uint8_t {
    Message = crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
    Push = crypto_secretstream_xchacha20poly1305_TAG_PUSH,   // the end of a group of chunks, not of the stream
    Rekey = crypto_secretstream_xchacha20poly1305_TAG_REKEY, // forget the key used so far, use a new one from here on
    Final = crypto_secretstream_xchacha20poly1305_TAG_FINAL, // the last chunk
};

enum class Base64 {
    Original = sodium_base64_VARIANT_ORIGINAL, // the usual one: + / and = at the end
    OriginalNoPadding = sodium_base64_VARIANT_ORIGINAL_NO_PADDING,
    UrlSafe = sodium_base64_VARIANT_URLSAFE, // - _ for addresses and file names
    UrlSafeNoPadding = sodium_base64_VARIANT_URLSAFE_NO_PADDING,
};

namespace shared {

// Every function that uses keys, random numbers or hashes comes through here first, on any thread.
inline void init()
{
    static const bool ok = sodium_init() >= 0;
    if (!ok)
        throw std::system_error(errc::init_failed);
}

// A secret in place, wiped when it dies and when it is moved from. All zeros means empty.
template <class T>
class Wiped {
    static_assert(std::is_trivially_copyable_v<T>);

public:
    Wiped() { init(); } // so nothing secret exists before sodium_init
    Wiped(Wiped&& other) noexcept : value_(other.value_) { other.wipe(); }
    Wiped& operator=(Wiped&& other) noexcept
    {
        if (this != &other) {
            value_ = other.value_;
            other.wipe();
        }
        return *this;
    }
    ~Wiped() { wipe(); }

    void wipe() noexcept { sodium_memzero(&value_, sizeof value_); }
    bool empty() const noexcept
    {
        return sodium_is_zero(reinterpret_cast<const unsigned char*>(&value_), sizeof value_) != 0;
    }
    T* get() noexcept { return &value_; }
    const T* get() const noexcept { return &value_; }

private:
    T value_{};
};

} // namespace shared
} // namespace sodium

// C++23: std::expected and std::span. Older: the header-only tl::expected and span-lite (which
// itself uses std::span in C++20), fetched by CMake and installed next to this header.
// Each variant opens its own inline namespace, so a program mixing C++17 and C++23 targets gets
// distinct symbols instead of one inline function name with two different return types.
#if __has_include(<version>)
#include <version>
#endif
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#include <expected>
#include <span>
namespace sodium { inline namespace cxx23 {
using std::expected;
using std::span;
using std::unexpected;
#else
#include <nonstd/span.hpp>
#include <tl/expected.hpp>
namespace sodium { inline namespace cxx17 {
using nonstd::span;
using tl::expected;
using tl::unexpected;
#endif

template <class T>
using Result = expected<T, Error>;

// The exception API for every function: throws std::system_error(code, message).
template <class T>
T orThrow(Result<T> r)
{
    if (!r) {
        const Error& e = r.error();
        if (e.message == e.code.message())
            throw std::system_error(e.code); // what() would repeat the same text twice
        throw std::system_error(e.code, e.message);
    }
    if constexpr (!std::is_void_v<T>)
        return std::move(*r);
}

// What every function reads: a std::string, std::string_view or literal (without the NUL at its end), a std::vector,
// std::array or span of std::uint8_t, a public key, a signature, a digest. Does not own the bytes: like a
// std::string_view, it is for parameters. Secret keys do not convert: for them write key.bytes().
class Input : public span<const std::uint8_t> {
    using Span = span<const std::uint8_t>;

public:
    Input() = default;

    template <class T, std::enable_if_t<std::is_convertible_v<const T&, Span>, int> = 0>
    Input(const T& data) : Span(data)
    {
    }

    // Classes only. Not a char*: in f(p, n) the size n would be taken for the next parameter. Say
    // std::string_view(p, n).
    template <class T, std::enable_if_t<std::is_class_v<T> && !std::is_convertible_v<const T&, Span> &&
                                            std::is_convertible_v<const T&, std::string_view>, int> = 0>
    Input(const T& text)
        : Span(reinterpret_cast<const std::uint8_t*>(std::string_view(text).data()), std::string_view(text).size())
    {
    }

    // A literal or a constant array: all of it, but for one NUL at its end. A NUL inside is data.
    template <std::size_t N>
    Input(const char (&text)[N]) : Input(std::string_view(text, text[N - 1] == '\0' ? N - 1 : N))
    {
    }

    // A buffer, not text: it would be read up to its first NUL. Say how much of it is data:
    // std::string_view(buf, n). A const buffer looks just like a literal, so there it is up to you.
    template <std::size_t N>
    Input(char (&)[N]) = delete;

    // {pointer, size} and {first, last}, as for a span.
    template <class It, std::enable_if_t<std::is_constructible_v<Span, It, std::size_t>, int> = 0>
    Input(It first, std::size_t size) : Span(first, size)
    {
    }
    template <class It, class End,
              std::enable_if_t<!std::is_integral_v<End> && std::is_constructible_v<Span, It, End>, int> = 0>
    Input(It first, End last) : Span(first, last)
    {
    }
};

// Bytes as text, without a copy: std::string s(asText(bytes)). Valid as long as the bytes.
inline std::string_view asText(span<const std::uint8_t> bytes) noexcept
{
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

namespace detail {

inline unexpected<Error> fail(std::error_code e) { return unexpected<Error>(Error{e, e.message()}); }
inline unexpected<Error> fail(std::errc e, const char* why)
{
    return unexpected<Error>(Error{std::make_error_code(e), why});
}
inline unexpected<Error> movedFrom() { return fail(std::errc::invalid_argument, "the secret key was moved from"); }
inline unexpected<Error> tooLong() { return fail(std::errc::message_size, "longer than libsodium allows"); }

// Never NULL, which an empty span may hold: some C functions are declared nonnull even for an empty input.
inline const std::uint8_t* notNull(Input s) noexcept
{
    static const std::uint8_t none = 0;
    return s.empty() ? &none : s.data();
}
inline const char* notNull(std::string_view s) noexcept { return s.empty() ? "" : s.data(); }

// The longest message, with room for everything added to it in one vector. Below the lengths at which C calls abort();
// only a stream has a lower limit, which push() and pull() check.
constexpr std::size_t kMaxMessage = static_cast<std::size_t>(PTRDIFF_MAX) - 128;
static_assert(kMaxMessage <= crypto_aead_xchacha20poly1305_ietf_MESSAGEBYTES_MAX);
static_assert(kMaxMessage <= crypto_box_MESSAGEBYTES_MAX);

struct Access;

} // namespace detail

// N public bytes: a nonce, a salt, a public key, a signature or a digest. Copy, compare and pass it on like a value.
template <class Tag, std::size_t N, bool Random = false>
class Fixed {
public:
    static constexpr std::size_t size() noexcept { return N; }

    explicit constexpr Fixed(const std::array<std::uint8_t, N>& bytes) noexcept : bytes_(bytes) {}

    // Errors: std::errc::invalid_argument (not N bytes).
    static Result<Fixed> fromBytes(Input in)
    {
        if (in.size() != N)
            return detail::fail(std::errc::invalid_argument, "wrong number of bytes");
        std::array<std::uint8_t, N> bytes;
        std::copy(in.begin(), in.end(), bytes.begin());
        return Fixed(bytes);
    }

    // Only for nonces and salts.
    static Fixed generate()
    {
        static_assert(Random, "only nonces and salts are random bytes");
        shared::init();
        std::array<std::uint8_t, N> bytes;
        randombytes_buf(bytes.data(), N);
        return Fixed(bytes);
    }

    const std::uint8_t* data() const noexcept { return bytes_.data(); }
    const std::uint8_t* begin() const noexcept { return data(); }
    const std::uint8_t* end() const noexcept { return data() + N; }

    // In constant time, so a digest made with a key can be checked with it.
    friend bool operator==(const Fixed& a, const Fixed& b) noexcept { return sodium_memcmp(a.data(), b.data(), N) == 0; }
    friend bool operator!=(const Fixed& a, const Fixed& b) noexcept { return !(a == b); }

private:
    std::array<std::uint8_t, N> bytes_;
};

// N secret bytes. Move-only; wiped when it dies and when it is moved from. It does not print, compare or convert to
// Input: bytes() is the only way out. After a move from it every function gives std::errc::invalid_argument.
template <class Tag, std::size_t N>
class Secret {
    // A signing key ends with its public key; all others are plain random bytes.
    static constexpr bool kSigning = N == crypto_sign_SECRETKEYBYTES;

public:
    static constexpr std::size_t size() noexcept { return N; }

    static Secret generate()
    {
        static_assert(!kSigning, "use SignKeyPair::generate()");
        Secret key;
        randombytes_buf(key.bytes_.get()->data(), N);
        return key;
    }

    // A key saved before. The caller's copy stays as it is: wipe it with sodium_memzero.
    // Errors: std::errc::invalid_argument (not N bytes; only zeros; a signing key whose two halves do not belong
    // together: C signs with such a key, and the signatures then give the secret away).
    static Result<Secret> fromBytes(Input in)
    {
        if (in.size() != N)
            return detail::fail(std::errc::invalid_argument, "wrong number of bytes");
        Secret key;
        std::uint8_t* const p = key.bytes_.get()->data();
        std::copy(in.begin(), in.end(), p);
        if (key.empty())
            return detail::fail(std::errc::invalid_argument, "only zeros: not a key");
        if constexpr (kSigning) {
            Secret again;
            std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk;
            crypto_sign_seed_keypair(pk.data(), again.bytes_.get()->data(), p);
            if (sodium_memcmp(again.bytes_.get()->data(), p, N) != 0)
                return detail::fail(std::errc::invalid_argument, "the two halves of the signing key do not match");
        }
        return key;
    }

    // To save the key, or for the C API. Zeros after a move from it. Pass it straight on: `auto` makes a copy, which is
    // yours to sodium_memzero. An array and not a span, so that `auto k = SecretKey::generate().bytes()` is that copy,
    // and not a view of a key already wiped. A reference or span made from it is valid only as long as the key. Its ==
    // is not in constant time: use equal().
    const std::array<std::uint8_t, N>& bytes() const noexcept { return *bytes_.get(); }
    bool empty() const noexcept { return bytes_.empty(); } // true after a move from it

private:
    friend struct detail::Access;
    Secret() = default;
    shared::Wiped<std::array<std::uint8_t, N>> bytes_;
};

using SecretKey = Secret<struct SecretKeyTag, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>; // encrypt
using Nonce = Fixed<struct NonceTag, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, true>;

using BoxPublicKey = Fixed<struct BoxPublicKeyTag, crypto_box_PUBLICKEYBYTES>;
using BoxSecretKey = Secret<struct BoxSecretKeyTag, crypto_box_SECRETKEYBYTES>;
using BoxNonce = Fixed<struct BoxNonceTag, crypto_box_NONCEBYTES, true>;

using SignPublicKey = Fixed<struct SignPublicKeyTag, crypto_sign_PUBLICKEYBYTES>;
using SignSecretKey = Secret<struct SignSecretKeyTag, crypto_sign_SECRETKEYBYTES>;
using Signature = Fixed<struct SignatureTag, crypto_sign_BYTES>;

template <std::size_t N>
using Digest = Fixed<struct DigestTag, N>;
using HashKey = Secret<struct HashKeyTag, crypto_generichash_KEYBYTES>;

using Salt = Fixed<struct SaltTag, crypto_pwhash_SALTBYTES, true>;

using StreamKey = Secret<struct StreamKeyTag, crypto_secretstream_xchacha20poly1305_KEYBYTES>;
using StreamHeader = Fixed<struct StreamHeaderTag, crypto_secretstream_xchacha20poly1305_HEADERBYTES>;

namespace detail {

// Lets this header's functions fill a key in place, without a copy left on the stack.
struct Access {
    template <class Key>
    static Key empty()
    {
        return Key();
    }
    template <class Key>
    static std::uint8_t* data(Key& key) noexcept
    {
        return key.bytes_.get()->data();
    }
};

// The first bytes of a message that is known to be long enough.
template <class T>
T front(Input in)
{
    std::array<std::uint8_t, T::size()> bytes;
    std::copy_n(in.data(), bytes.size(), bytes.begin());
    return T(bytes);
}

// `prefix`, then what C writes: `extra` bytes of its own and the encrypted message.
template <class C>
Result<Bytes> lock(Input prefix, Input message, std::size_t extra, C call)
{
    if (message.size() > kMaxMessage)
        return tooLong();
    Bytes out(prefix.size() + extra + message.size());
    std::copy(prefix.begin(), prefix.end(), out.begin());
    if (call(out.data() + prefix.size()) != 0)
        return fail(errc::bad_public_key); // the only failure C has here
    return out;
}

// The other way round. C checks the message before it writes a byte of it, and on a failure nothing is handed out.
template <class C>
Result<Bytes> unlock(Input boxed, std::size_t extra, C call)
{
    if (boxed.size() < extra)
        return fail(errc::too_short);
    Bytes out(boxed.size() - extra);
    if (call(out.data()) != 0)
        return fail(errc::authentication_failed);
    return out;
}

inline Result<Bytes> encrypt(Input prefix, Input message, const Nonce& nonce, const SecretKey& key, Input ad)
{
    if (key.empty())
        return movedFrom();
    return lock(prefix, message, crypto_aead_xchacha20poly1305_ietf_ABYTES, [&](std::uint8_t* out) {
        return crypto_aead_xchacha20poly1305_ietf_encrypt(out, nullptr, notNull(message), message.size(), notNull(ad),
                                                          ad.size(), nullptr, nonce.data(), key.bytes().data());
    });
}

inline Result<Bytes> encrypt(Input prefix, Input message, const BoxNonce& nonce, const BoxPublicKey& to,
                             const BoxSecretKey& from)
{
    if (from.empty())
        return movedFrom();
    return lock(prefix, message, crypto_box_MACBYTES, [&](std::uint8_t* out) {
        return crypto_box_easy(out, notNull(message), message.size(), nonce.data(), to.data(), from.bytes().data());
    });
}

} // namespace detail

// n random bytes, good for keys. Never fails (see the top of this file).
inline Bytes randomBytes(std::size_t n)
{
    shared::init();
    Bytes out(n);
    // C takes less than 4 GiB at once on Windows and calls abort() above that.
    for (std::size_t at = 0; at < n;) {
        const std::size_t part = std::min<std::size_t>(n - at, 1 << 20);
        randombytes_buf(out.data() + at, part);
        at += part;
    }
    return out;
}

// True when both are the same. The time does not depend on where they differ, only on the sizes.
[[nodiscard]] inline bool equal(Input a, Input b) noexcept
{
    return a.size() == b.size() && sodium_memcmp(detail::notNull(a), detail::notNull(b), a.size()) == 0;
}

// ---- One secret key: XChaCha20-Poly1305 (IETF) ----

// Encrypts and authenticates `message`. The result is a fresh random nonce, then what C's _encrypt gives: the
// encrypted message and a tag, 40 bytes more in all. `ad` is additional data that is not secret and not stored, but
// must be the same when decrypting: a file name, a version, who sent it.
// Errors: std::errc::invalid_argument (key moved from), message_size.
// Like any std::vector, the results of all functions here can throw std::bad_alloc.
inline Result<Bytes> encrypt(Input message, const SecretKey& key, Input ad = {})
{
    const Nonce nonce = Nonce::generate();
    return detail::encrypt(nonce, message, nonce, key, ad);
}

// The same with your own nonce, which is not put in the result: only for a protocol that says what the nonce is.
// The same nonce used twice with one key gives both messages away.
inline Result<Bytes> encryptWithNonce(Input message, const Nonce& nonce, const SecretKey& key, Input ad = {})
{
    return detail::encrypt({}, message, nonce, key, ad);
}

// Errors: authentication_failed, too_short, std::errc::invalid_argument (key moved from).
inline Result<Bytes> decryptWithNonce(Input boxed, const Nonce& nonce, const SecretKey& key, Input ad = {})
{
    if (key.empty())
        return detail::movedFrom();
    return detail::unlock(boxed, crypto_aead_xchacha20poly1305_ietf_ABYTES, [&](std::uint8_t* out) {
        return crypto_aead_xchacha20poly1305_ietf_decrypt(out, nullptr, nullptr, detail::notNull(boxed), boxed.size(),
                                                          detail::notNull(ad), ad.size(), nonce.data(),
                                                          key.bytes().data());
    });
}

// Decrypts what encrypt() made. Errors: authentication_failed, too_short, std::errc::invalid_argument (key moved from).
inline Result<Bytes> decrypt(Input boxed, const SecretKey& key, Input ad = {})
{
    if (boxed.size() < Nonce::size())
        return detail::fail(errc::too_short);
    return decryptWithNonce(boxed.subspan(Nonce::size()), detail::front<Nonce>(boxed), key, ad);
}

// ---- Public keys: X25519, XSalsa20-Poly1305 (crypto_box) ----

struct BoxKeyPair {
    BoxPublicKey publicKey; // for everybody who writes to you
    BoxSecretKey secretKey;

    static BoxKeyPair generate() { return *fromSecretKey(BoxSecretKey::generate()); }

    // The public key is computed. Errors: std::errc::invalid_argument (key moved from).
    static Result<BoxKeyPair> fromSecretKey(BoxSecretKey key)
    {
        if (key.empty())
            return detail::movedFrom();
        std::array<std::uint8_t, BoxPublicKey::size()> pk;
        crypto_scalarmult_base(pk.data(), key.bytes().data());
        return BoxKeyPair{BoxPublicKey(pk), std::move(key)};
    }
};

// Encrypts a message to the owner of `to`, who can check that it came from the owner of `from`. The result is a fresh
// random nonce, then what crypto_box_easy gives: 40 bytes more than the message.
// Errors: bad_public_key, std::errc::invalid_argument (key moved from), message_size.
inline Result<Bytes> encrypt(Input message, const BoxPublicKey& to, const BoxSecretKey& from)
{
    const BoxNonce nonce = BoxNonce::generate();
    return detail::encrypt(nonce, message, nonce, to, from);
}

// The same with your own nonce, which is not put in the result; never use it twice with the same two keys.
inline Result<Bytes> encryptWithNonce(Input message, const BoxNonce& nonce, const BoxPublicKey& to,
                                      const BoxSecretKey& from)
{
    return detail::encrypt({}, message, nonce, to, from);
}

// Errors: authentication_failed, too_short, std::errc::invalid_argument (key moved from).
inline Result<Bytes> decryptWithNonce(Input boxed, const BoxNonce& nonce, const BoxPublicKey& from,
                                      const BoxSecretKey& to)
{
    if (to.empty())
        return detail::movedFrom();
    return detail::unlock(boxed, crypto_box_MACBYTES, [&](std::uint8_t* out) {
        return crypto_box_open_easy(out, detail::notNull(boxed), boxed.size(), nonce.data(), from.data(),
                                    to.bytes().data());
    });
}

// Decrypts what encrypt() made. Errors: authentication_failed, too_short, std::errc::invalid_argument (key moved from).
inline Result<Bytes> decrypt(Input boxed, const BoxPublicKey& from, const BoxSecretKey& to)
{
    if (boxed.size() < BoxNonce::size())
        return detail::fail(errc::too_short);
    return decryptWithNonce(boxed.subspan(BoxNonce::size()), detail::front<BoxNonce>(boxed), from, to);
}

// Encrypts to the owner of `to` without a sender: nobody can tell who wrote it, and the writer cannot read it again.
// 48 bytes more than the message. Errors: bad_public_key, std::errc::message_size.
inline Result<Bytes> seal(Input message, const BoxPublicKey& to)
{
    shared::init();
    return detail::lock({}, message, crypto_box_SEALBYTES, [&](std::uint8_t* out) {
        return crypto_box_seal(out, detail::notNull(message), message.size(), to.data());
    });
}

// Decrypts what seal() made. Errors: authentication_failed, too_short, std::errc::invalid_argument (key moved from).
inline Result<Bytes> openSealed(Input boxed, const BoxKeyPair& to)
{
    if (to.secretKey.empty())
        return detail::movedFrom();
    return detail::unlock(boxed, crypto_box_SEALBYTES, [&](std::uint8_t* out) {
        return crypto_box_seal_open(out, detail::notNull(boxed), boxed.size(), to.publicKey.data(),
                                    to.secretKey.bytes().data());
    });
}

// ---- Signatures: Ed25519 ----

struct SignKeyPair {
    SignPublicKey publicKey; // for everybody who checks your signatures
    SignSecretKey secretKey;

    static SignKeyPair generate()
    {
        SignSecretKey key = detail::Access::empty<SignSecretKey>();
        std::array<std::uint8_t, SignPublicKey::size()> pk;
        crypto_sign_keypair(pk.data(), detail::Access::data(key));
        return {SignPublicKey(pk), std::move(key)};
    }

    // The public key is the second half of the secret one. Errors: std::errc::invalid_argument (key moved from).
    static Result<SignKeyPair> fromSecretKey(SignSecretKey key)
    {
        if (key.empty())
            return detail::movedFrom();
        const auto pk = detail::front<SignPublicKey>(Input(key.bytes()).subspan(crypto_sign_SEEDBYTES));
        return SignKeyPair{pk, std::move(key)};
    }
};

// The signature travels next to the message, which stays readable. Errors: std::errc::invalid_argument (key moved from).
inline Result<Signature> sign(Input message, const SignSecretKey& key)
{
    if (key.empty())
        return detail::movedFrom();
    std::array<std::uint8_t, Signature::size()> bytes;
    crypto_sign_detached(bytes.data(), nullptr, detail::notNull(message), message.size(), key.bytes().data());
    return Signature(bytes);
}

// Errors: bad_signature.
[[nodiscard]] inline Result<void> verify(Input message, const Signature& signature, const SignPublicKey& key)
{
    shared::init();
    if (crypto_sign_verify_detached(signature.data(), detail::notNull(message), message.size(), key.data()) != 0)
        return detail::fail(errc::bad_signature);
    return {};
}

// ---- Hashes: BLAKE2b. Not for passwords: they need hashPassword ----

// A hash of data that comes in pieces. Digests of 16 to 64 bytes; each size is a different hash, not a cut one.
// A copy goes on from the same place.
template <std::size_t N = crypto_generichash_BYTES>
class Hasher {
    static_assert(N >= crypto_generichash_BYTES_MIN && N <= crypto_generichash_BYTES_MAX, "a digest has 16 to 64 bytes");

public:
    Hasher() : Hasher(nullptr, 0) {}

    // Only who knows the key can make or check the digest. Errors: std::errc::invalid_argument (key moved from).
    static Result<Hasher> keyed(const HashKey& key)
    {
        if (key.empty())
            return detail::movedFrom();
        return Hasher(key.bytes().data(), key.size());
    }

    Hasher(const Hasher&) = default;
    Hasher& operator=(const Hasher&) = default;
    ~Hasher() { sodium_memzero(&state_, sizeof state_); }

    void update(Input data) noexcept { crypto_generichash_update(&state_, detail::notNull(data), data.size()); }

    // The hash of everything so far. More data can follow.
    Digest<N> digest() const noexcept
    {
        Hasher last(*this); // C's _final wipes the state it is given
        std::array<std::uint8_t, N> bytes;
        crypto_generichash_final(&last.state_, bytes.data(), N);
        return Digest<N>(bytes);
    }

private:
    Hasher(const std::uint8_t* key, std::size_t size)
    {
        shared::init();
        crypto_generichash_init(&state_, key, size, N);
    }
    crypto_generichash_state state_;
};

template <std::size_t N = crypto_generichash_BYTES>
Digest<N> hash(Input data)
{
    Hasher<N> h;
    h.update(data);
    return h.digest();
}

// Compare digests with ==, which takes constant time. Errors: std::errc::invalid_argument (key moved from).
template <std::size_t N = crypto_generichash_BYTES>
Result<Digest<N>> keyedHash(Input data, const HashKey& key)
{
    auto h = Hasher<N>::keyed(key);
    if (!h)
        return unexpected<Error>(h.error());
    h->update(data);
    return h->digest();
}

// ---- Passwords: Argon2id ----

namespace detail {

inline bool valid(PasswordCost c) noexcept
{
    return c.passes >= crypto_pwhash_OPSLIMIT_MIN && c.passes <= crypto_pwhash_OPSLIMIT_MAX &&
           c.memory >= crypto_pwhash_MEMLIMIT_MIN && c.memory <= crypto_pwhash_MEMLIMIT_MAX;
}
inline unexpected<Error> badCost() { return fail(std::errc::invalid_argument, "password cost out of range"); }

// C reads a C string and says the same EINVAL for a wrong password and for a string of another kind. NULs at the end
// are fine: the buffer that C fills has them.
inline bool isPasswordHash(std::string_view s) noexcept
{
    const auto starts = [s](std::string_view prefix) { return s.substr(0, prefix.size()) == prefix; };
    return (starts(crypto_pwhash_argon2id_STRPREFIX) || starts(crypto_pwhash_argon2i_STRPREFIX)) &&
           s.find_first_not_of('\0', s.find('\0')) == std::string_view::npos;
}

} // namespace detail

// The text to keep in a database: it holds the salt and the cost. Different at every call.
// Errors: std::errc::not_enough_memory, invalid_argument (cost), message_size (password over 4 GiB).
inline Result<std::string> hashPassword(std::string_view password, PasswordCost cost = PasswordCost::interactive())
{
    shared::init();
    if (!detail::valid(cost))
        return detail::badCost();
    if (password.size() > crypto_pwhash_PASSWD_MAX)
        return detail::tooLong();
    char out[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(out, detail::notNull(password), password.size(), cost.passes, cost.memory) != 0)
        return detail::fail(std::make_error_code(std::errc::not_enough_memory)); // the only failure left
    return std::string(out);
}

// Is it the password `hash` was made from? Takes the memory and time written in `hash`, so take it only from your own
// database. Errors: wrong_password, bad_password_hash, std::errc::not_enough_memory (nothing is known about the
// password then), message_size. In a 32-bit program a hash that needs more than 2 GiB is bad_password_hash too.
[[nodiscard]] inline Result<void> verifyPassword(std::string_view password, std::string_view hash)
{
    shared::init();
    if (password.size() > crypto_pwhash_PASSWD_MAX)
        return detail::tooLong();
    if (!detail::isPasswordHash(hash))
        return detail::fail(errc::bad_password_hash);
    const std::string text(hash);
    errno = 0;
    if (crypto_pwhash_str_verify(text.c_str(), detail::notNull(password), password.size()) == 0)
        return {};
    if (errno == EINVAL)
        return detail::fail(errc::wrong_password);
    if (errno == 0) // C leaves errno alone when it cannot read the string
        return detail::fail(errc::bad_password_hash);
    return detail::fail(std::error_code(errno, std::generic_category()));
}

// True when `hash` was made with another cost, or is not a password hash: after the next good login store
// hashPassword(password, cost), which also says when the cost is out of range.
[[nodiscard]] inline bool needsRehash(std::string_view hash, PasswordCost cost = PasswordCost::interactive())
{
    return !detail::isPasswordHash(hash) ||
           crypto_pwhash_str_needs_rehash(std::string(hash).c_str(), cost.passes, cost.memory) != 0;
}

// A key made from a password: SecretKey, StreamKey or HashKey. The same password, salt and cost always give the same
// key, so keep the salt and both numbers of the cost next to the encrypted data (they are not secret).
// Errors: std::errc::not_enough_memory, invalid_argument (cost), message_size (password over 4 GiB).
template <class Key>
Result<Key> deriveKey(std::string_view password, const Salt& salt, PasswordCost cost)
{
    static_assert(std::is_same_v<Key, SecretKey> || std::is_same_v<Key, StreamKey> || std::is_same_v<Key, HashKey>,
                  "deriveKey makes a SecretKey, a StreamKey or a HashKey");
    if (!detail::valid(cost))
        return detail::badCost();
    if (password.size() > crypto_pwhash_PASSWD_MAX)
        return detail::tooLong();
    Key key = detail::Access::empty<Key>();
    if (crypto_pwhash(detail::Access::data(key), Key::size(), detail::notNull(password), password.size(), salt.data(),
                      cost.passes, cost.memory, crypto_pwhash_ALG_ARGON2ID13) != 0)
        return detail::fail(std::make_error_code(std::errc::not_enough_memory)); // the only failure left
    return key;
}

// ---- Streams and files: XChaCha20-Poly1305, chunk by chunk (crypto_secretstream) ----

// Encrypts a file or a connection in chunks that cannot be changed, swapped, repeated or left out unnoticed. Write
// header() first, then every chunk; the reader must get the chunks cut in the same places. The last one goes with
// StreamTag::Final. Move-only.
class StreamEncryptor {
public:
    // Errors: std::errc::invalid_argument (key moved from).
    static Result<StreamEncryptor> create(const StreamKey& key)
    {
        if (key.empty())
            return detail::movedFrom();
        return StreamEncryptor(key);
    }

    // Not secret. A new one for every stream, so one key can encrypt many files.
    const StreamHeader& header() const noexcept { return header_; }

    // 17 bytes more than the chunk. `ad` is additional data that is not stored but must be the same when decrypting.
    // Errors: stream_finished (after the final chunk, or a move from this object), std::errc::message_size (over
    // 256 GiB). After an exception (std::bad_alloc) the same chunk can be pushed again.
    Result<Bytes> push(Input chunk, StreamTag tag = StreamTag::Message, Input ad = {})
    {
        if (state_.empty())
            return detail::fail(errc::stream_finished);
        if (chunk.size() > crypto_secretstream_xchacha20poly1305_MESSAGEBYTES_MAX)
            return detail::tooLong();
        auto out = detail::lock({}, chunk, crypto_secretstream_xchacha20poly1305_ABYTES, [&](std::uint8_t* p) {
            return crypto_secretstream_xchacha20poly1305_push(state_.get(), p, nullptr, detail::notNull(chunk),
                                                              chunk.size(), detail::notNull(ad), ad.size(),
                                                              static_cast<std::uint8_t>(tag));
        });
        if (out && tag == StreamTag::Final)
            state_.wipe();
        return out;
    }

private:
    explicit StreamEncryptor(const StreamKey& key) : header_(start(*state_.get(), key)) {}
    static StreamHeader start(crypto_secretstream_xchacha20poly1305_state& state, const StreamKey& key)
    {
        std::array<std::uint8_t, StreamHeader::size()> header;
        crypto_secretstream_xchacha20poly1305_init_push(&state, header.data(), key.bytes().data());
        return StreamHeader(header);
    }

    shared::Wiped<crypto_secretstream_xchacha20poly1305_state> state_; // before header_, which fills it
    StreamHeader header_;
};

struct StreamChunk {
    Bytes data;
    StreamTag tag;
};

// Decrypts the chunks of a StreamEncryptor, in the same order. Move-only.
class StreamDecryptor {
public:
    // A wrong key or header shows at the first chunk. Errors: std::errc::invalid_argument (key moved from).
    static Result<StreamDecryptor> create(const StreamHeader& header, const StreamKey& key)
    {
        if (key.empty())
            return detail::movedFrom();
        StreamDecryptor d;
        crypto_secretstream_xchacha20poly1305_init_pull(d.state_.get(), header.data(), key.bytes().data());
        return d;
    }

    // Errors: authentication_failed (changed, out of order, or a wrong key or header), too_short, stream_finished
    // (after the final chunk, or a move from this object), std::errc::message_size (over 256 GiB). After an error the
    // position stays, as in C: only the right next chunk is accepted.
    Result<StreamChunk> pull(Input chunk, Input ad = {})
    {
        if (state_.empty())
            return detail::fail(errc::stream_finished);
        constexpr std::size_t extra = crypto_secretstream_xchacha20poly1305_ABYTES;
        if (chunk.size() > extra && chunk.size() - extra > crypto_secretstream_xchacha20poly1305_MESSAGEBYTES_MAX)
            return detail::tooLong();
        std::uint8_t tag = 0;
        auto data = detail::unlock(chunk, extra, [&](std::uint8_t* p) {
            return crypto_secretstream_xchacha20poly1305_pull(state_.get(), p, nullptr, &tag, chunk.data(), chunk.size(),
                                                              detail::notNull(ad), ad.size());
        });
        if (!data)
            return unexpected<Error>(std::move(data.error()));
        if (static_cast<StreamTag>(tag) == StreamTag::Final) {
            state_.wipe();
            finished_ = true;
        }
        return StreamChunk{std::move(*data), static_cast<StreamTag>(tag)};
    }

    // True once the final chunk has come. If the input ends and this is false, the end of the stream was cut off:
    // no error can say so before.
    [[nodiscard]] bool finished() const noexcept { return finished_; }

private:
    StreamDecryptor() = default;
    shared::Wiped<crypto_secretstream_xchacha20poly1305_state> state_;
    bool finished_ = false;
};

// ---- Text: in constant time, so good for keys too ----

inline std::string toHex(Input data)
{
    if (data.size() > detail::kMaxMessage / 2)
        throw std::length_error("sodium::toHex");
    std::string out(data.size() * 2 + 1, '\0'); // C writes a NUL too
    sodium_bin2hex(&out[0], out.size(), detail::notNull(data), data.size());
    out.pop_back();
    return out;
}

// Big and small letters; no spaces, no 0x. Errors: bad_encoding.
inline Result<Bytes> fromHex(std::string_view text)
{
    Bytes out(text.size() / 2 + 1); // never empty: C wants a pointer
    std::size_t size = 0;
    if (sodium_hex2bin(out.data(), out.size(), detail::notNull(text), text.size(), nullptr, &size, nullptr) != 0)
        return detail::fail(errc::bad_encoding);
    out.resize(size);
    return out;
}

namespace detail {
// Always one of the four variants, also for a cast number: C calls abort() for any other.
inline int variant(Base64 v) noexcept { return (static_cast<int>(v) & 6) | 1; }
} // namespace detail

inline std::string toBase64(Input data, Base64 variant = Base64::Original)
{
    if (data.size() > detail::kMaxMessage / 2)
        throw std::length_error("sodium::toBase64");
    std::string out(sodium_base64_encoded_len(data.size(), detail::variant(variant)), '\0'); // counts the NUL
    sodium_bin2base64(&out[0], out.size(), detail::notNull(data), data.size(), detail::variant(variant));
    out.pop_back();
    return out;
}

// Exactly this variant, without spaces or line ends. Errors: bad_encoding.
inline Result<Bytes> fromBase64(std::string_view text, Base64 variant = Base64::Original)
{
    Bytes out(text.size() / 4 * 3 + 3);
    std::size_t size = 0;
    if (sodium_base642bin(out.data(), out.size(), detail::notNull(text), text.size(), nullptr, &size, nullptr,
                          detail::variant(variant)) != 0)
        return detail::fail(errc::bad_encoding);
    out.resize(size);
    return out;
}

}} // namespace sodium::cxx23 or sodium::cxx17
