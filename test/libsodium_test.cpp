#undef NDEBUG // keep asserts in Release builds
#include <sodium.hpp>

#include <algorithm>
#include <array>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <optional>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>
#ifdef _MSC_VER
#include <crtdbg.h>
#endif

// The wrapper must give what the C API gives, above all on bad input. C answers with 0 or -1 and only the password
// functions set errno, so there are the bytes, that answer and errno to compare.
// Deliberate differences (fixes):
//  1. encrypt() makes the nonce and puts it in front; C leaves both to the caller. After the nonce the bytes are C's.
//  2. A key of zeros only is refused; C encrypts with it.
//  3. A signing key whose halves do not belong together is refused; C signs with it and so gives the secret away.
//  4. A key or stream that was moved from is wiped and gives an error.
//  5. After the final chunk push() and pull() give stream_finished; C goes on.
//  6. verifyPassword tells a wrong password, a broken hash and no memory apart, whatever errno was before; C returns
//     -1 for all, with errno unchanged for a broken hash. Text after a NUL in the hash is refused; C reads only up to it.
//  7. needsRehash is true also for a hash that cannot be read, where C gives -1.
//  8. A message that is too long is std::errc::message_size; C calls abort().
//  9. Hasher::digest() can be called again, and more data can follow; in C the second _final fails.
// 10. A Base64 variant made by a cast is one of the four; C calls abort().

namespace {

using namespace std::string_view_literals;
using sodium::Bytes;
using sodium::errc;
using sodium::Input;
using sodium::orThrow;
using sodium::PasswordCost;
using sodium::StreamTag;
using In = sodium::span<const std::uint8_t>;

constexpr PasswordCost kCheap{1, 8192};
int compared = 0, refused = 0;

Bytes bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }
Bytes bytes(In s) { return Bytes(s.begin(), s.end()); }
Bytes unhex(std::string_view s) { return orThrow(sodium::fromHex(s)); }

Bytes cat(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// New vectors of exactly n bytes, so that ASan sees a read past the end.
Bytes head(const Bytes& b, std::size_t n) { return Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(n)); }
Bytes tail(const Bytes& b, std::size_t from) { return Bytes(b.begin() + static_cast<std::ptrdiff_t>(from), b.end()); }

template <class R, class E>
bool fails(const R& r, E why)
{
    ++refused;
    return !r && r.error().code == why && !r.error().message.empty();
}

// Both give the same bytes, or both refuse, and then the wrapper says why.
template <class E>
void same(const sodium::Result<Bytes>& ours, const std::optional<Bytes>& c, E why)
{
    ++compared;
    assert(ours.has_value() == c.has_value());
    if (c)
        assert(*ours == *c);
    else
        assert(fails(ours, why));
}

// Calls check(bad) for every copy of `good` with one bit changed, and for one with a byte more.
template <class F>
void damaged(const Bytes& good, F check)
{
    for (std::size_t i = 0; i < good.size(); ++i)
        for (int bit = 0; bit < 8; ++bit) {
            Bytes bad = good;
            bad[i] = static_cast<std::uint8_t>(bad[i] ^ (1 << bit));
            check(bad);
        }
    Bytes longer = good;
    longer.push_back(0);
    check(longer);
}

// Opens `good`, then every damaged copy of it and every beginning of it, with the wrapper and with C.
template <class Ours, class C>
void attack(const Bytes& good, std::size_t shortest, Ours ours, C c)
{
    assert(ours(good) && c(good));
    damaged(good, [&](const Bytes& bad) {
        assert(!c(bad));
        same(ours(bad), c(bad), errc::authentication_failed);
    });
    for (std::size_t n = 0; n < good.size(); ++n) {
        const Bytes cut = head(good, n);
        assert(!c(cut));
        same(ours(cut), c(cut), n < shortest ? errc::too_short : errc::authentication_failed);
    }
}

// Longer than C allows. Only the size is looked at, never the bytes.
Input tooLong(std::size_t n = SIZE_MAX)
{
    static const std::uint8_t b = 0;
    return Input(&b, n);
}

const std::size_t kSizes[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513, 5000,
                              100000}; // over 65535, to see a length cut to 16 bits

// ---- Raw C ----

// C declares the encrypted input nonnull, even for a length of 0. Messages and additional data may be NULL.
const std::uint8_t* notNull(In s)
{
    static const std::uint8_t none = 0;
    return s.empty() ? &none : s.data();
}

Bytes cEncrypt(In m, In nonce, In key, In ad)
{
    Bytes out(m.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long size = 0;
    assert(crypto_aead_xchacha20poly1305_ietf_encrypt(out.data(), &size, m.data(), m.size(), ad.data(), ad.size(),
                                                      nullptr, nonce.data(), key.data()) == 0);
    assert(size == out.size());
    return out;
}

std::optional<Bytes> cDecrypt(In c, In nonce, In key, In ad)
{
    Bytes out(c.size()); // never empty when C reads it: 16 bytes too many
    unsigned long long size = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(out.data(), &size, nullptr, notNull(c), c.size(), ad.data(), ad.size(),
                                                   nonce.data(), key.data()) != 0)
        return {};
    out.resize(static_cast<std::size_t>(size));
    return out;
}

std::optional<Bytes> cBox(In m, In nonce, In to, In from)
{
    Bytes out(m.size() + crypto_box_MACBYTES);
    if (crypto_box_easy(out.data(), m.data(), m.size(), nonce.data(), to.data(), from.data()) != 0)
        return {};
    return out;
}

std::optional<Bytes> cBoxOpen(In c, In nonce, In from, In to)
{
    Bytes out(c.size());
    if (crypto_box_open_easy(out.data(), notNull(c), c.size(), nonce.data(), from.data(), to.data()) != 0)
        return {};
    out.resize(c.size() - crypto_box_MACBYTES);
    return out;
}

std::optional<Bytes> cSealOpen(In c, In pk, In sk)
{
    Bytes out(c.size());
    if (crypto_box_seal_open(out.data(), notNull(c), c.size(), pk.data(), sk.data()) != 0)
        return {};
    out.resize(c.size() - crypto_box_SEALBYTES);
    return out;
}

using CStream = crypto_secretstream_xchacha20poly1305_state;

Bytes cPush(CStream& s, In m, StreamTag tag, In ad)
{
    Bytes out(m.size() + crypto_secretstream_xchacha20poly1305_ABYTES);
    assert(crypto_secretstream_xchacha20poly1305_push(&s, out.data(), nullptr, m.data(), m.size(), ad.data(), ad.size(),
                                                      static_cast<unsigned char>(tag)) == 0);
    return out;
}

std::optional<Bytes> cPull(CStream& s, In c, In ad, StreamTag* tag = nullptr)
{
    Bytes out(c.size());
    unsigned char t = 0;
    if (crypto_secretstream_xchacha20poly1305_pull(&s, out.data(), nullptr, &t, notNull(c), c.size(), ad.data(),
                                                   ad.size()) != 0)
        return {};
    out.resize(c.size() - crypto_secretstream_xchacha20poly1305_ABYTES);
    if (tag)
        *tag = static_cast<StreamTag>(t);
    return out;
}

// ---- Types: what must not compile ----

template <class... A>
auto encrypts(int) -> decltype(sodium::encrypt(std::declval<A>()...), std::true_type{});
template <class... A>
std::false_type encrypts(...);
template <class... A>
constexpr bool kEncrypts = decltype(encrypts<A...>(0))::value;

template <class T>
auto prints(int) -> decltype(std::declval<std::ostream&>() << std::declval<const T&>(), std::true_type{});
template <class T>
std::false_type prints(...);

static_assert(kEncrypts<Bytes, sodium::SecretKey> && kEncrypts<const char (&)[3], sodium::SecretKey, std::string>);
static_assert(kEncrypts<std::string, sodium::BoxPublicKey, sodium::BoxSecretKey>);
static_assert(!kEncrypts<Bytes, Bytes> && !kEncrypts<Bytes, sodium::StreamKey> && !kEncrypts<Bytes, sodium::HashKey>);
static_assert(!kEncrypts<Bytes, sodium::Nonce>);
static_assert(!kEncrypts<sodium::SecretKey, sodium::SecretKey>);                      // a key is not a message
static_assert(!kEncrypts<Bytes, sodium::BoxSecretKey, sodium::BoxPublicKey>);         // swapped
static_assert(!kEncrypts<Bytes, sodium::SignPublicKey, sodium::BoxSecretKey>);        // a key for something else
static_assert(!kEncrypts<char (&)[3], sodium::SecretKey>);                            // a buffer, not a text
static_assert(!std::is_constructible_v<sodium::Nonce, sodium::BoxNonce>);             // both 24 bytes
static_assert(!std::is_constructible_v<sodium::SignPublicKey, sodium::BoxPublicKey>); // both 32 bytes
static_assert(!std::is_convertible_v<std::array<std::uint8_t, 24>, sodium::Nonce>);
static_assert(!std::is_default_constructible_v<sodium::Nonce>);

template <class Key>
constexpr bool kKept = !std::is_copy_constructible_v<Key> && !std::is_copy_assignable_v<Key> &&
                       !std::is_default_constructible_v<Key> && std::is_nothrow_move_constructible_v<Key> &&
                       std::is_nothrow_move_assignable_v<Key> && !std::is_constructible_v<Input, Key> &&
                       !std::is_constructible_v<std::string_view, Key> && !decltype(prints<Key>(0))::value;
static_assert(kKept<sodium::SecretKey> && kKept<sodium::BoxSecretKey> && kKept<sodium::SignSecretKey> &&
              kKept<sodium::HashKey> && kKept<sodium::StreamKey>);
static_assert(!std::is_copy_constructible_v<sodium::StreamEncryptor> &&
              !std::is_copy_constructible_v<sodium::StreamDecryptor>);

// ---- Constants: C's own ----

static_assert(static_cast<int>(StreamTag::Message) == crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
static_assert(static_cast<int>(StreamTag::Push) == crypto_secretstream_xchacha20poly1305_TAG_PUSH);
static_assert(static_cast<int>(StreamTag::Rekey) == crypto_secretstream_xchacha20poly1305_TAG_REKEY);
static_assert(static_cast<int>(StreamTag::Final) == crypto_secretstream_xchacha20poly1305_TAG_FINAL);
constexpr bool same(PasswordCost cost, unsigned long long passes, std::size_t memory)
{
    return cost.passes == passes && cost.memory == memory;
}
static_assert(same(PasswordCost::interactive(), crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE));
static_assert(same(PasswordCost::moderate(), crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE));
static_assert(same(PasswordCost::sensitive(), crypto_pwhash_OPSLIMIT_SENSITIVE, crypto_pwhash_MEMLIMIT_SENSITIVE));

// ---- Tests ----

void testThreads() // first, so that they all race to sodium_init
{
    std::vector<std::thread> threads;
    std::array<bool, 8> ok{};
    for (bool& mine : ok)
        threads.emplace_back([&mine] {
            const auto key = sodium::SecretKey::generate();
            mine = sodium::decrypt(orThrow(sodium::encrypt("x", key)), key).has_value();
        });
    for (std::thread& t : threads)
        t.join();
    for (const bool mine : ok)
        assert(mine);
    assert(sodium_init() == 1);
}

// libsodium's other generator keeps its state per thread, if the build tells it how. If not, threads repeat nonces.
void testOtherGenerator()
{
    assert(randombytes_set_implementation(&randombytes_internal_implementation) == 0);
    std::array<std::vector<std::string>, 4> made;
    std::vector<std::thread> threads;
    for (auto& mine : made)
        threads.emplace_back([&mine] {
            for (int i = 0; i < 50000; ++i)
                mine.emplace_back(sodium::asText(sodium::Nonce::generate()));
        });
    for (std::thread& t : threads)
        t.join();
    std::set<std::string> seen;
    for (const auto& mine : made)
        seen.insert(mine.begin(), mine.end());
    assert(seen.size() == made.size() * 50000);
}

// Each of these is the first call of a program: it must run sodium_init by itself.
int firstCall(int n)
{
    const std::array<std::uint8_t, 32> b{9};
    switch (n) {
    case 1: sodium::randomBytes(1); break;
    case 2: sodium::SecretKey::generate(); break;
    case 3: assert(sodium::SecretKey::fromBytes(b)); break;
    case 4: sodium::Nonce::generate(); break;
    case 5: sodium::BoxKeyPair::generate(); break;
    case 6: sodium::SignKeyPair::generate(); break;
    case 7: assert(sodium::seal("x", sodium::BoxPublicKey(b))); break;
    case 8: assert(!sodium::verify("x", sodium::Signature({}), sodium::SignPublicKey(b))); break;
    case 9: sodium::hash("x"); break;
    case 10: assert(sodium::hashPassword("x", kCheap)); break;
    case 11: assert(!sodium::verifyPassword("x", "x")); break;
    case 12: assert(sodium::deriveKey<sodium::SecretKey>("x", sodium::Salt({}), kCheap)); break;
    case 13: testOtherGenerator(); break;
    default: return 1;
    }
    assert(sodium_init() == 1); // 0 would mean that this is the first call
    return 0;
}

void testRandom()
{
    for (const std::size_t n : {0u, 1u, 32u, (1u << 20) - 1, 1u << 20, (1u << 20) + 16, 3u << 20}) {
        const Bytes a = sodium::randomBytes(n);
        assert(a.size() == n);
        if (n < 32)
            continue;
        assert(a != sodium::randomBytes(n));
        assert(tail(a, n - 16) != Bytes(16)); // filled to the end
    }
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) {
        assert(seen.insert(sodium::toHex(sodium::Nonce::generate())).second);
        assert(seen.insert(sodium::toHex(sodium::BoxNonce::generate())).second);
        assert(seen.insert(sodium::toHex(sodium::Salt::generate())).second);
        assert(seen.insert(sodium::toHex(sodium::SecretKey::generate().bytes())).second);
    }
}

// Every kind of secret key: its size, zeros, moves, and nothing left in memory.
template <class Key>
void checkSecret(Key key)
{
    const Bytes saved = bytes(key.bytes());
    assert(saved.size() == Key::size() && !key.empty());
    for (std::size_t n = 0; n < Key::size() + 3; ++n)
        if (n != Key::size())
            assert(fails(Key::fromBytes(Bytes(n, 1)), std::errc::invalid_argument));
    assert(fails(Key::fromBytes(Bytes(Key::size())), std::errc::invalid_argument)); // 2: zeros

    const auto copied = Key::fromBytes(saved)->bytes(); // this key is gone and wiped after the line
    static_assert(std::is_same_v<decltype(copied), const std::array<std::uint8_t, Key::size()>>); // no view of the dead key
    assert(bytes(copied) == saved);

    const In old = key.bytes(); // looks at the object, so it sees the wiping
    Key moved = std::move(key);
    assert(key.empty() && bytes(old) == Bytes(Key::size())); // 4
    assert(!moved.empty() && bytes(moved.bytes()) == saved);
    key = std::move(moved);
    assert(moved.empty() && bytes(moved.bytes()) == Bytes(Key::size()) && bytes(old) == saved);
    Key& self = key;
    key = std::move(self);
    assert(bytes(key.bytes()) == saved);

    alignas(Key) static unsigned char memory[sizeof(Key)];
    Key* const p = new (memory) Key(orThrow(Key::fromBytes(saved)));
    assert(!sodium_is_zero(memory, sizeof memory));
    p->~Key();
    assert(sodium_is_zero(memory, sizeof memory));
}

template <class T>
void checkPublic()
{
    for (std::size_t n = 0; n < T::size() + 3; ++n) {
        const Bytes in = sodium::randomBytes(n);
        const auto r = T::fromBytes(in);
        if (n != T::size()) {
            assert(fails(r, std::errc::invalid_argument));
            continue;
        }
        assert(r && bytes(*r) == in);
        damaged(in, [&](const Bytes& bad) {
            if (bad.size() == T::size())
                assert(*T::fromBytes(bad) != *r && !(*T::fromBytes(bad) == *r));
        });
        assert(*T::fromBytes(in) == *r && !(*T::fromBytes(in) != *r));
    }
}

void testTypes()
{
    checkSecret(sodium::SecretKey::generate());
    checkSecret(sodium::BoxSecretKey::generate());
    checkSecret(sodium::HashKey::generate());
    checkSecret(sodium::StreamKey::generate());
    checkSecret(sodium::SignKeyPair::generate().secretKey);
    checkPublic<sodium::Nonce>();
    checkPublic<sodium::BoxNonce>();
    checkPublic<sodium::BoxPublicKey>();
    checkPublic<sodium::SignPublicKey>();
    checkPublic<sodium::Signature>();
    checkPublic<sodium::Salt>();
    checkPublic<sodium::StreamHeader>();
    checkPublic<sodium::Digest<32>>();
}

void testEqual()
{
    const Bytes a = sodium::randomBytes(40);
    assert(sodium::equal(a, Bytes(a)) && sodium::equal({}, Bytes()) && sodium::equal("", Bytes()));
    damaged(a, [&](const Bytes& bad) { assert(!sodium::equal(a, bad) && !sodium::equal(bad, a)); });
    for (std::size_t n = 0; n < a.size(); ++n)
        assert(!sodium::equal(a, head(a, n)));
}

void testSecretKey()
{
    {
        // Upstream's test/default/aead_xchacha20poly1305
        const auto key =
            orThrow(sodium::SecretKey::fromBytes(unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")));
        const auto nonce = orThrow(sodium::Nonce::fromBytes(unhex("07000000404142434445464748494a4b4c4d4e4f50515253")));
        const Bytes ad = unhex("50515253c0c1c2c3c4c5c6c7");
        const std::string_view text = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
                                      "the future, sunscreen would be it.";
        const Bytes boxed = unhex(
            "f8ebea4875044066fc162a0604e171feecfb3d20425248563bcfd5a155dcc47bbda70b86e5ab9b55002bd1274c02db35321acd7af8"
            "b2e2d25015e136b7679458e9f43243bf719d639badb5feac03f80a19a96ef10cb1d15333a837b90946ba3854ee74da3f2585efc7e1"
            "e170e17e15e563e77601f4f85cafa8e5877614e143e68420");
        assert(orThrow(sodium::encryptWithNonce(text, nonce, key, ad)) == boxed);
        assert(orThrow(sodium::decryptWithNonce(boxed, nonce, key, ad)) == bytes(text));
    }

    const auto key = sodium::SecretKey::generate();
    for (const std::size_t n : kSizes)
        for (const std::size_t adSize : {0, 1, 16, 77, 70000}) {
            const Bytes m = sodium::randomBytes(n), ad = sodium::randomBytes(adSize);
            const auto nonce = sodium::Nonce::generate();
            const Bytes c = cEncrypt(m, nonce, key.bytes(), ad);
            same(sodium::encryptWithNonce(m, nonce, key, ad), c, errc{});
            same(sodium::decryptWithNonce(c, nonce, key, ad), m, errc{});
            const Bytes boxed = orThrow(sodium::encrypt(m, key, ad)); // 1: the nonce, then C's bytes
            assert(boxed == cat(head(boxed, 24), cEncrypt(m, head(boxed, 24), key.bytes(), ad)));
            assert(orThrow(sodium::decrypt(boxed, key, ad)) == m);
        }

    const Bytes ad = bytes("invoice.pdf");
    for (const std::size_t n : {0, 1, 70}) {
        const Bytes m = sodium::randomBytes(n);
        const Bytes boxed = orThrow(sodium::encrypt(m, key, ad));
        assert(boxed != orThrow(sodium::encrypt(m, key, ad)));
        attack(boxed, 40, [&](const Bytes& b) { return sodium::decrypt(b, key, ad); },
               [&](const Bytes& b) {
                   return b.size() < 24 ? std::nullopt : cDecrypt(tail(b, 24), head(b, 24), key.bytes(), ad);
               });
        const auto nonce = orThrow(sodium::Nonce::fromBytes(head(boxed, 24)));
        const Bytes c = tail(boxed, 24);
        attack(c, 16, [&](const Bytes& b) { return sodium::decryptWithNonce(b, nonce, key, ad); },
               [&](const Bytes& b) { return cDecrypt(b, nonce, key.bytes(), ad); });
        attack(ad, 0, [&](const Bytes& b) { return sodium::decrypt(boxed, key, b); },
               [&](const Bytes& b) { return cDecrypt(c, nonce, key.bytes(), b); });
        damaged(bytes(key.bytes()), [&](const Bytes& b) {
            if (b.size() == key.size())
                same(sodium::decrypt(boxed, orThrow(sodium::SecretKey::fromBytes(b)), ad), cDecrypt(c, nonce, b, ad),
                     errc::authentication_failed);
        });
    }

    assert(cEncrypt(ad, sodium::Nonce::generate(), Bytes(32), {}).size() == 27); // 2: C takes a key of zeros
    assert(fails(sodium::encrypt(tooLong(), key), std::errc::message_size));     // 8
    assert(fails(sodium::encryptWithNonce(tooLong(), sodium::Nonce::generate(), key), std::errc::message_size));

    auto gone = sodium::SecretKey::generate(); // 4
    const auto taken = std::move(gone);
    const Bytes boxed = orThrow(sodium::encrypt("x", taken));
    assert(fails(sodium::encrypt("x", gone), std::errc::invalid_argument));
    assert(fails(sodium::encryptWithNonce("x", sodium::Nonce::generate(), gone), std::errc::invalid_argument));
    assert(fails(sodium::decrypt(boxed, gone), std::errc::invalid_argument));
    assert(fails(sodium::decryptWithNonce(boxed, sodium::Nonce::generate(), gone), std::errc::invalid_argument));
}

void testBox()
{
    {
        // Upstream's test/default/box_easy
        const auto alice = orThrow(sodium::BoxSecretKey::fromBytes(
            unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")));
        const auto bob = orThrow(sodium::BoxPublicKey::fromBytes(
            unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")));
        const auto nonce = orThrow(sodium::BoxNonce::fromBytes(unhex("69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37")));
        const Bytes m = unhex(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffce5ecbaaf33bd751a1ac728d45e6c61296cdc3c0123"
            "3561f41db66cce314adb310e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde048977eb48f59ffd4924"
            "ca1c60902e52f0a089bc76897040e082f937763848645e0705");
        assert(sodium::toHex(orThrow(sodium::encryptWithNonce(m, nonce, bob, alice))) ==
               "f3ffc7703f9400e52a7dfb4b3d3305d98e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186ac0dfc17c98"
               "dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6b"
               "b3732bc0e9da99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74e355a5");
    }

    const auto alice = sodium::BoxKeyPair::generate(), bob = sodium::BoxKeyPair::generate();
    std::array<std::uint8_t, 32> pk;
    crypto_scalarmult_base(pk.data(), bob.secretKey.bytes().data());
    assert(bob.publicKey == sodium::BoxPublicKey(pk));
    const auto again =
        orThrow(sodium::BoxKeyPair::fromSecretKey(orThrow(sodium::BoxSecretKey::fromBytes(bob.secretKey.bytes()))));
    assert(again.publicKey == bob.publicKey && sodium::equal(again.secretKey.bytes(), bob.secretKey.bytes()));

    for (const std::size_t n : kSizes) {
        const Bytes m = sodium::randomBytes(n);
        const auto nonce = sodium::BoxNonce::generate();
        const auto c = cBox(m, nonce, bob.publicKey, alice.secretKey.bytes());
        same(sodium::encryptWithNonce(m, nonce, bob.publicKey, alice.secretKey), c, errc{});
        same(sodium::decryptWithNonce(*c, nonce, alice.publicKey, bob.secretKey), m, errc{});
        const Bytes boxed = orThrow(sodium::encrypt(m, bob.publicKey, alice.secretKey)); // 1
        assert(boxed == cat(head(boxed, 24), *cBox(m, head(boxed, 24), bob.publicKey, alice.secretKey.bytes())));
        assert(orThrow(sodium::decrypt(boxed, alice.publicKey, bob.secretKey)) == m);
        const Bytes sealed = orThrow(sodium::seal(m, bob.publicKey));
        same(sodium::openSealed(sealed, bob), cSealOpen(sealed, bob.publicKey, bob.secretKey.bytes()), errc{});
        assert(orThrow(sodium::openSealed(sealed, bob)) == m && sealed.size() == n + crypto_box_SEALBYTES);
        Bytes cSealed(n + crypto_box_SEALBYTES);
        assert(crypto_box_seal(cSealed.data(), m.data(), n, bob.publicKey.data()) == 0);
        same(sodium::openSealed(cSealed, bob), m, errc{});
    }

    for (const std::size_t n : {0, 1, 40}) {
        const Bytes m = sodium::randomBytes(n);
        const Bytes boxed = orThrow(sodium::encrypt(m, bob.publicKey, alice.secretKey));
        assert(boxed != orThrow(sodium::encrypt(m, bob.publicKey, alice.secretKey))); // a new nonce
        attack(boxed, 40, [&](const Bytes& b) { return sodium::decrypt(b, alice.publicKey, bob.secretKey); },
               [&](const Bytes& b) {
                   return b.size() < 24 ? std::nullopt
                                        : cBoxOpen(tail(b, 24), head(b, 24), alice.publicKey, bob.secretKey.bytes());
               });
        const auto nonce = orThrow(sodium::BoxNonce::fromBytes(head(boxed, 24)));
        const Bytes c = tail(boxed, 24);
        attack(c, 16,
               [&](const Bytes& b) { return sodium::decryptWithNonce(b, nonce, alice.publicKey, bob.secretKey); },
               [&](const Bytes& b) { return cBoxOpen(b, nonce, alice.publicKey, bob.secretKey.bytes()); });
        // X25519 ignores 1 bit of a public key and 5 bits of a secret one; both sides must agree on which.
        int accepted = 0;
        damaged(bytes(alice.publicKey), [&](const Bytes& b) {
            if (b.size() != 32)
                return;
            const auto r = sodium::decrypt(boxed, orThrow(sodium::BoxPublicKey::fromBytes(b)), bob.secretKey);
            same(r, cBoxOpen(c, nonce, b, bob.secretKey.bytes()), errc::authentication_failed);
            accepted += r.has_value();
        });
        assert(accepted == 1);
        damaged(bytes(bob.secretKey.bytes()), [&](const Bytes& b) {
            if (b.size() != 32)
                return;
            const auto r = sodium::decrypt(boxed, alice.publicKey, orThrow(sodium::BoxSecretKey::fromBytes(b)));
            same(r, cBoxOpen(c, nonce, alice.publicKey, b), errc::authentication_failed);
            accepted += r.has_value();
        });
        assert(accepted == 1 + 5);

        const Bytes sealed = orThrow(sodium::seal(m, bob.publicKey));
        assert(sealed != orThrow(sodium::seal(m, bob.publicKey)));
        attack(sealed, 48, [&](const Bytes& b) { return sodium::openSealed(b, bob); },
               [&](const Bytes& b) { return cSealOpen(b, bob.publicKey, bob.secretKey.bytes()); });
        assert(fails(sodium::openSealed(sealed, alice), errc::authentication_failed));
        assert(fails(sodium::decrypt(boxed, alice.publicKey, alice.secretKey), errc::authentication_failed));
    }

    // Points of low order: the shared secret would be the same for everybody.
    for (const std::string_view point : {"0000000000000000000000000000000000000000000000000000000000000000"sv,
                                         "0100000000000000000000000000000000000000000000000000000000000000"sv,
                                         "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"sv,
                                         "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"sv,
                                         "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"sv}) {
        const auto bad = orThrow(sodium::BoxPublicKey::fromBytes(unhex(point)));
        const auto nonce = sodium::BoxNonce::generate();
        same(sodium::encryptWithNonce("x", nonce, bad, alice.secretKey),
             cBox(bytes("x"), nonce, bad, alice.secretKey.bytes()), errc::bad_public_key);
        assert(fails(sodium::encrypt("x", bad, alice.secretKey), errc::bad_public_key));
        Bytes sealed(1 + crypto_box_SEALBYTES);
        assert(crypto_box_seal(sealed.data(), sealed.data(), 1, bad.data()) == -1);
        assert(fails(sodium::seal("x", bad), errc::bad_public_key));
        same(sodium::decryptWithNonce(Bytes(20), nonce, bad, alice.secretKey),
             cBoxOpen(Bytes(20), nonce, bad, alice.secretKey.bytes()), errc::authentication_failed);
    }

    assert(fails(sodium::encrypt(tooLong(), bob.publicKey, alice.secretKey), std::errc::message_size)); // 8
    assert(fails(sodium::seal(tooLong(), bob.publicKey), std::errc::message_size));

    auto gone = sodium::BoxKeyPair::generate(); // 4
    const Bytes sealed = orThrow(sodium::seal("x", gone.publicKey));
    const auto taken = std::move(gone);
    assert(sodium::openSealed(sealed, taken));
    assert(fails(sodium::openSealed(sealed, gone), std::errc::invalid_argument));
    assert(fails(sodium::encrypt("x", bob.publicKey, gone.secretKey), std::errc::invalid_argument));
    assert(fails(sodium::decrypt(Bytes(50), bob.publicKey, gone.secretKey), std::errc::invalid_argument));
    assert(fails(sodium::BoxKeyPair::fromSecretKey(std::move(gone.secretKey)), std::errc::invalid_argument));
}

void testSign()
{
    // RFC 8032, 7.1, tests 1 to 3; also in upstream's test/default/sign
    const struct {
        std::string_view seed, pk, message, signature;
    } vectors[] = {
        {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
         "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe"
         "24655141438e7a100b"},
        {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
         "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302a"
         "eeb00d291612bb0c00"},
        {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
         "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed2"
         "8dc027beceea1ec40a"},
    };
    for (const auto& v : vectors) {
        const auto key = orThrow(sodium::SignSecretKey::fromBytes(unhex(std::string(v.seed) + std::string(v.pk))));
        const auto signature = orThrow(sodium::sign(unhex(v.message), key));
        assert(sodium::toHex(signature) == v.signature);
        assert(sodium::verify(unhex(v.message), signature, orThrow(sodium::SignPublicKey::fromBytes(unhex(v.pk)))));
    }

    const auto alice = sodium::SignKeyPair::generate(), bob = sodium::SignKeyPair::generate();
    const auto again =
        orThrow(sodium::SignKeyPair::fromSecretKey(orThrow(sodium::SignSecretKey::fromBytes(alice.secretKey.bytes()))));
    assert(again.publicKey == alice.publicKey && alice.publicKey != bob.publicKey);

    const auto check = [](const Bytes& m, const Bytes& signature, const Bytes& pk, bool good) {
        const bool c = crypto_sign_verify_detached(signature.data(), m.data(), m.size(), pk.data()) == 0;
        const auto r = sodium::verify(m, orThrow(sodium::Signature::fromBytes(signature)),
                                      orThrow(sodium::SignPublicKey::fromBytes(pk)));
        ++compared;
        assert(c == good && r.has_value() == good);
        assert(good || fails(r, errc::bad_signature));
    };
    const Bytes pk = bytes(alice.publicKey);
    for (const std::size_t n : kSizes) {
        const Bytes m = sodium::randomBytes(n);
        const auto signature = orThrow(sodium::sign(m, alice.secretKey));
        std::array<std::uint8_t, crypto_sign_BYTES> c;
        crypto_sign_detached(c.data(), nullptr, m.data(), m.size(), alice.secretKey.bytes().data());
        assert(signature == sodium::Signature(c));
        check(m, bytes(signature), pk, true);
        check(m, bytes(signature), bytes(bob.publicKey), false);
    }
    const Bytes m = bytes("I owe Bob 10 euro");
    const Bytes signature = bytes(orThrow(sodium::sign(m, alice.secretKey)));
    damaged(m, [&](const Bytes& bad) { check(bad, signature, pk, false); });
    for (std::size_t n = 0; n < m.size(); ++n)
        check(head(m, n), signature, pk, false);
    damaged(signature, [&](const Bytes& bad) {
        if (bad.size() == signature.size())
            check(m, bad, pk, false);
    });
    damaged(pk, [&](const Bytes& bad) {
        if (bad.size() == pk.size())
            check(m, signature, bad, false);
    });
    check(m, Bytes(64), pk, false);
    check(m, signature, Bytes(32), false);

    // 3: every change to a signing key is seen.
    damaged(bytes(alice.secretKey.bytes()), [](const Bytes& bad) {
        assert(fails(sodium::SignSecretKey::fromBytes(bad), std::errc::invalid_argument));
    });
    Bytes mixed = bytes(alice.secretKey.bytes());
    std::copy(bob.publicKey.begin(), bob.publicKey.end(), mixed.begin() + 32);
    std::array<std::uint8_t, crypto_sign_BYTES> c;
    assert(crypto_sign_detached(c.data(), nullptr, m.data(), m.size(), mixed.data()) == 0); // C signs with it
    assert(fails(sodium::SignSecretKey::fromBytes(mixed), std::errc::invalid_argument));

    auto gone = sodium::SignKeyPair::generate(); // 4
    const auto taken = std::move(gone);
    assert(sodium::sign("x", taken.secretKey));
    assert(fails(sodium::sign("x", gone.secretKey), std::errc::invalid_argument));
    assert(fails(sodium::SignKeyPair::fromSecretKey(std::move(gone.secretKey)), std::errc::invalid_argument));
}

template <std::size_t N>
void checkHash()
{
    const auto key = sodium::HashKey::generate();
    const auto c = [](In data, In k) {
        Bytes out(N);
        assert(crypto_generichash(out.data(), N, data.data(), data.size(), k.data(), k.size()) == 0);
        return out;
    };
    for (const std::size_t n : kSizes) {
        const Bytes data = sodium::randomBytes(n);
        assert(bytes(sodium::hash<N>(data)) == c(data, {}));
        assert(bytes(orThrow(sodium::keyedHash<N>(data, key))) == c(data, key.bytes()));
        compared += 2;

        // In pieces, with a digest() after each: 9.
        sodium::Hasher<N> plain;
        auto keyed = orThrow(sodium::Hasher<N>::keyed(key));
        const std::size_t step = n / 7 + 1;
        for (std::size_t at = 0; at < n; at += step) {
            const Bytes piece = tail(head(data, std::min<std::size_t>(at + step, n)), at);
            plain.update(piece);
            plain.update({});
            keyed.update(piece);
            const Bytes sofar = head(data, std::min<std::size_t>(at + step, n));
            assert(bytes(plain.digest()) == c(sofar, {}));
            assert(bytes(keyed.digest()) == c(sofar, key.bytes()));
            compared += 2;
        }
        const auto copy = keyed;
        keyed.update("more");
        assert(bytes(copy.digest()) == c(data, key.bytes()) && copy.digest() == copy.digest());
        assert(keyed.digest() != copy.digest());
    }
}

void testHash()
{
    // RFC 7693, appendix A, and the same with a key (from Python's hashlib)
    assert(sodium::toHex(sodium::hash<64>("abc")) ==
           "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925a"
           "b92386edd4009923");
    const auto key =
        orThrow(sodium::HashKey::fromBytes(unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")));
    assert(sodium::toHex(orThrow(sodium::keyedHash("abc", key))) ==
           "d63a32d3e44738d7907f964316c241adaba0abfeabc32349677578a15a203f7f");
    checkHash<16>();
    checkHash<17>();
    checkHash<32>();
    checkHash<63>();
    checkHash<64>();

    using H = sodium::Hasher<>;
    alignas(H) static unsigned char memory[sizeof(H)];
    H* const p = new (memory) H(orThrow(H::keyed(key)));
    assert(!sodium_is_zero(memory, sizeof memory));
    p->~H();
    assert(sodium_is_zero(memory, sizeof memory)); // nothing left of the key

    auto gone = sodium::HashKey::generate(); // 4
    const auto taken = std::move(gone);
    assert(H::keyed(taken) && fails(H::keyed(gone), std::errc::invalid_argument));
    assert(fails(sodium::keyedHash("x", gone), std::errc::invalid_argument));
}

// 0 for the right password, else C's errno, or -1 when C did not set it.
int cVerify(const std::string& hash, std::string_view password)
{
    errno = 0;
    if (crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) == 0)
        return 0;
    return errno != 0 ? errno : -1;
}

void testPasswords()
{
    const std::string_view longOne = "^T5H$JYt39n%K*j:W]!1s?vg!:jGi]Ax?..l7[p0v:1jHTpla9;]bUN;?bWyCbtqg ";
    const std::error_code right, wrong = errc::wrong_password, broken = errc::bad_password_hash;
    // Upstream's test/default/pwhash_argon2id: tv3 (its .exp says which are refused), then str_tests
    const struct {
        std::string_view password, hash;
        std::error_code result;
    } vectors[] = {
        {"", "$argon2id$v=19$m=4096,t=0,p=1$X1NhbHQAAAAAAAAAAAAAAA$bWh++MKN1OiFHKgIWTLvIi1iHicmHH7+Fv3K88ifFfI", broken},
        {"", "$argon2id$v=19$m=2048,t=4,p=1$SWkxaUhpY21ISDcrRnYzSw$Mbg/Eck1kpZir5T9io7C64cpffdTBaORgyriLQFgQj8", wrong},
        {"", "$argon2id$v=19$m=4882,t=2,p=1$bA81arsiXysd3WbTRzmEOw$Nm8QBM+7RH1DXo9rvp5cwKEOOOfD2g6JuxlXihoNcpE", right},
        {longOne, "$argon2id$v=19$m=4096,t=0,p=1$PkEgMTYtYnl0ZXMgc2FsdA$ltB/ue1kPtBMBGfsysMpPigE6hiNEKZ9vs8vLNVDQGA",
         broken},
        {longOne, "$argon2id$v=19$m=4096,t=19,p=1$PkEgMTYtYnl0ZXMgc2FsdA$ltB/ue1kPtBMBGfsysMpPigE6hiNEKZ9vs8vLNVDQGA",
         right},
        {"K3S=KyH#)36_?]LxeR8QNKw6X=gFbxai$C%29V*",
         "$argon2id$v=19$m=4096,t=1,p=3$PkEgcHJldHR5IGxvbmcgc2FsdA$HUqx5Z1b/ZypnUrvvJ5UC2Q+T6Q1WwASK/Kr9dRbGA0", right},
        {"password", "$argon2id$m=65536,t=2,p=1$c29tZXNhbHQ$b2G3seW+uPzerwQQC+/E1K50CLLO7YXy0JRcaTuswRo", broken},
        {"password", "$argon2id$v=19$m=65536,t=2,p=1c29tZXNhbHQ$wWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA", broken},
        {"password", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQwWKIMhR9lyDFvRz9YTZweHKfbftvj+qf+YFY4NeBbtA", broken},
        {"password", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$8iIuixkI73Js3G1uMbezQXD0b8LG4SXGsOwoQkdAQIM", wrong},
        {"password", "$argon2id$v=19$m=256,t=3,p=1$MDEyMzQ1Njc$G5ajKFCoUzaXRLdz7UJb5wGkb2Xt+X5/GQjUYtS2+TE", right},
        {"passwore", "$argon2id$v=19$m=256,t=3,p=1$MDEyMzQ1Njc$G5ajKFCoUzaXRLdz7UJb5wGkb2Xt+X5/GQjUYtS2+TE", wrong},
        {"password", "$Argon2id$v=19$m=256,t=3,p=1$MDEyMzQ1Njc$G5ajKFCoUzaXRLdz7UJb5wGkb2Xt+X5/GQjUYtS2+TE", broken},
        {"password", "$argon2id$v=19$m=256,t=3,p=2$MDEyMzQ1Njc$G5ajKFCoUzaXRLdz7UJb5wGkb2Xt+X5/GQjUYtS2+TE", wrong},
        {"", "", broken},
        {"", "$argon2id$", broken},
    };
    const auto check = [&](std::string_view password, std::string_view hash) {
        const int c = cVerify(std::string(hash), password);
        for (const int stale : {0, EINVAL, ENOMEM}) { // 6
            errno = stale;
            const auto r = sodium::verifyPassword(password, hash);
            ++compared;
            assert(r.has_value() == (c == 0));
            if (r)
                continue;
            ++refused;
            const bool ours = hash.substr(0, 10) == "$argon2id$" || hash.substr(0, 9) == "$argon2i$";
            assert(r.error().code == (c == EINVAL && ours ? wrong : broken));
        }
    };
    for (const auto& v : vectors) {
        check(v.password, v.hash);
        const auto r = sodium::verifyPassword(v.password, v.hash);
        assert(r ? !v.result : r.error().code == v.result);
    }

    const std::string veryLong(70000, 'p');
    for (const std::string_view password : {""sv, "a"sv, "a\0b"sv, longOne, std::string_view(veryLong)}) {
        const std::string hash = orThrow(sodium::hashPassword(password, kCheap));
        assert(hash.substr(0, 27) == "$argon2id$v=19$m=8,t=1,p=1$");
        assert(hash != orThrow(sodium::hashPassword(password, kCheap)));
        assert(cVerify(hash, password) == 0 && sodium::verifyPassword(password, hash));
        assert(fails(sodium::verifyPassword(std::string(password) + "x", hash), errc::wrong_password));
        assert(fails(sodium::verifyPassword("a\0c"sv, hash), errc::wrong_password)); // not cut at the NUL
        char made[crypto_pwhash_STRBYTES];
        assert(crypto_pwhash_str(made, password.data(), password.size(), kCheap.passes, kCheap.memory) == 0);
        assert(sodium::verifyPassword(password, made));
        assert(cVerify(hash + '\0' + "x", password) == 0); // 6: C stops at the NUL
        assert(fails(sodium::verifyPassword(password, hash + '\0' + "x"), errc::bad_password_hash));
        assert(crypto_pwhash_str_needs_rehash((hash + '\0' + "x").c_str(), kCheap.passes, kCheap.memory) == 0);
        assert(sodium::needsRehash(hash + '\0' + "x", kCheap));
        const std::string buffer(made, sizeof made); // the whole buffer that C filled, with NULs to its end
        assert(sodium::verifyPassword(password, buffer) && !sodium::needsRehash(buffer, kCheap));
        assert(fails(sodium::verifyPassword(std::string(password) + "x", buffer), errc::wrong_password));
    }
    const std::string usual = orThrow(sodium::hashPassword("x"));
    assert(usual.substr(0, 31) == "$argon2id$v=19$m=65536,t=2,p=1$" && !sodium::needsRehash(usual));

    // A hash string damaged at every character and cut at every length, also read by needsRehash.
    const std::string hash = orThrow(sodium::hashPassword("password", {2, 16384}));
    const auto rehash = [&](const std::string& s) {
        for (const PasswordCost cost : {kCheap, PasswordCost{2, 16384}, PasswordCost{2, 16385}, PasswordCost{3, 16384},
                                        PasswordCost::interactive(), PasswordCost{4294967295u, 4398046510080u}}) {
            const int c = crypto_pwhash_str_needs_rehash(s.c_str(), cost.passes, cost.memory);
            const bool r = sodium::needsRehash(s, cost);
            ++compared;
            assert(r == (c != 0)); // 7
        }
    };
    for (std::size_t i = 0; i < hash.size(); ++i) {
        std::string bad = hash;
        for (const char ch : {'A', '1', '$', ' ', '\x80'}) {
            bad[i] = ch;
            check("password", bad);
            rehash(bad);
        }
        check("password", hash.substr(0, i));
        rehash(hash.substr(0, i));
    }
    rehash(hash);
    rehash(std::string(200, 'x'));
    rehash(hash + std::string(200, 'A'));
    assert(!sodium::needsRehash(hash, {2, 16384}) && sodium::needsRehash(hash, kCheap));
    assert(sodium::needsRehash("rubbish", kCheap) && sodium::needsRehash("", kCheap)); // 7

    const auto salt = sodium::Salt::generate();
    const auto derive = [&](auto key, std::string_view password, PasswordCost cost) {
        std::array<std::uint8_t, 32> c;
        assert(crypto_pwhash(c.data(), c.size(), password.data(), password.size(), salt.data(), cost.passes, cost.memory,
                             crypto_pwhash_ALG_ARGON2ID13) == 0);
        ++compared;
        assert(sodium::equal(key.bytes(), c));
    };
    for (const std::string_view password : {"a"sv, "a\0b"sv, longOne, std::string_view(veryLong)})
        for (const PasswordCost cost : {kCheap, PasswordCost{3, 100000}}) {
            derive(orThrow(sodium::deriveKey<sodium::SecretKey>(password, salt, cost)), password, cost);
            derive(orThrow(sodium::deriveKey<sodium::StreamKey>(password, salt, cost)), password, cost);
            derive(orThrow(sodium::deriveKey<sodium::HashKey>(password, salt, cost)), password, cost);
        }
    assert(!sodium::equal(orThrow(sodium::deriveKey<sodium::SecretKey>("a", salt, kCheap)).bytes(),
                          orThrow(sodium::deriveKey<sodium::SecretKey>("a", sodium::Salt::generate(), kCheap)).bytes()));
    assert(sodium::deriveKey<sodium::SecretKey>({}, salt, kCheap)); // a NULL password: C calls it nonnull

    for (const PasswordCost bad : {PasswordCost{0, 8192}, PasswordCost{4294967296u, 8192}, PasswordCost{1, 8191},
                                   PasswordCost{1, 4398046510081u}, PasswordCost{0, 0}}) {
        char out[crypto_pwhash_STRBYTES];
        assert(crypto_pwhash_str(out, "x", 1, bad.passes, bad.memory) == -1);
        assert(fails(sodium::hashPassword("x", bad), std::errc::invalid_argument));
        assert(fails(sodium::deriveKey<sodium::SecretKey>("x", salt, bad), std::errc::invalid_argument));
        assert(sodium::needsRehash(hash, bad)); // and then hashPassword says why
    }
    const std::string_view huge("x", crypto_pwhash_PASSWD_MAX + std::size_t{1}); // only its size is read
    assert(fails(sodium::hashPassword(huge, kCheap), std::errc::message_size));
    assert(fails(sodium::verifyPassword(huge, hash), std::errc::message_size));
    assert(fails(sodium::deriveKey<sodium::SecretKey>(huge, salt, kCheap), std::errc::message_size));
}

// Is a request for 512 GiB refused at once? Not on macOS, nor on a Linux told to promise any amount.
bool memoryIsLimited()
{
#ifdef _WIN32
    return true;
#else
    int mode = 1;
    if (std::FILE* const f = std::fopen("/proc/sys/vm/overcommit_memory", "r")) {
        if (std::fscanf(f, "%d", &mode) != 1)
            mode = 1;
        std::fclose(f);
    }
    return mode != 1;
#endif
}

void testNoMemory()
{
    if (!memoryIsLimited())
        return;
    // Not more: Argon2 first takes 1/512 of it for a table, and the Debug runtime of MSVC writes to all of that.
    const PasswordCost huge{1, std::size_t{512} << 30};
    assert(fails(sodium::hashPassword("x", huge), std::errc::not_enough_memory));
    assert(fails(sodium::deriveKey<sodium::SecretKey>("x", sodium::Salt::generate(), huge), std::errc::not_enough_memory));
    const std::string hash =
        "$argon2id$v=19$m=536870912,t=3,p=1$MDEyMzQ1Njc$G5ajKFCoUzaXRLdz7UJb5wGkb2Xt+X5/GQjUYtS2+TE";
    assert(cVerify(hash, "password") == ENOMEM);
    assert(fails(sodium::verifyPassword("password", hash), std::errc::not_enough_memory)); // 6: not "wrong password"
}

void testStream()
{
    const auto key = sodium::StreamKey::generate();
    auto enc = orThrow(sodium::StreamEncryptor::create(key));
    const auto header = enc.header();
    assert(header != orThrow(sodium::StreamEncryptor::create(key)).header());
    const auto cStart = [&](In h, In k) {
        CStream s;
        crypto_secretstream_xchacha20poly1305_init_pull(&s, h.data(), k.data());
        return s;
    };

    const struct {
        Bytes data;
        StreamTag tag;
        Bytes ad;
    } plain[] = {
        {bytes("first"), StreamTag::Message, {}},
        {{}, StreamTag::Message, {}},
        {{}, StreamTag::Message, {}}, // the same again, yet another chunk
        {bytes("with additional data"), StreamTag::Push, bytes("page 1")},
        {sodium::randomBytes(64), StreamTag::Rekey, {}},
        {sodium::randomBytes(65), StreamTag::Message, bytes("page 2")},
        {bytes("a tag of somebody else's"), static_cast<StreamTag>(0x40), {}},
        {bytes("last"), StreamTag::Final, {}},
    };
    std::vector<Bytes> chunks;
    CStream cEnc = cStart(header, key.bytes()); // C's writer with the same header
    for (const auto& p : plain) {
        assert(fails(enc.push(tooLong(crypto_secretstream_xchacha20poly1305_MESSAGEBYTES_MAX + 1), p.tag),
                     std::errc::message_size)); // 8, and the stream goes on
        chunks.push_back(orThrow(enc.push(p.data, p.tag, p.ad)));
        assert(chunks.back() == cPush(cEnc, p.data, p.tag, p.ad));
        ++compared;
    }
    assert(fails(enc.push("more"), errc::stream_finished)); // 5
    assert(fails(enc.push({}, StreamTag::Final), errc::stream_finished));
    const Bytes afterFinal = cPush(cEnc, bytes("more"), StreamTag::Message, {});

    auto dec = orThrow(sodium::StreamDecryptor::create(header, key));
    CStream cDec = cStart(header, key.bytes());
    const auto pull = [&](const Bytes& chunk, const Bytes& ad) -> sodium::Result<Bytes> {
        auto r = dec.pull(chunk, ad);
        if (!r)
            return sodium::unexpected<sodium::Error>(r.error());
        return std::move(r->data);
    };
    for (std::size_t i = 0; i < chunks.size(); ++i) {
        const Bytes& ad = plain[i].ad;
        assert(!dec.finished()); // the input could end here: the reader sees that something is missing
        for (std::size_t j = 0; j < chunks.size(); ++j) // repeated (j < i) or out of order, the chunks between left out
            if (j != i)
                same(pull(chunks[j], plain[j].ad), cPull(cDec, chunks[j], plain[j].ad), errc::authentication_failed);
        const auto refuse = [&](const Bytes& chunk, const Bytes& itsAd) {
            const auto c = cPull(cDec, chunk, itsAd);
            assert(!c);
            same(pull(chunk, itsAd), c, chunk.size() < 17 ? errc::too_short : errc::authentication_failed);
        };
        damaged(chunks[i], [&](const Bytes& bad) { refuse(bad, ad); });
        for (std::size_t n = 0; n < chunks[i].size(); ++n)
            refuse(head(chunks[i], n), ad);
        damaged(ad, [&](const Bytes& bad) { refuse(chunks[i], bad); });
        if (!ad.empty())
            refuse(chunks[i], {});
        assert(fails(dec.pull(tooLong(crypto_secretstream_xchacha20poly1305_MESSAGEBYTES_MAX + 18)),
                     std::errc::message_size)); // 8

        // After all of that the right chunk still fits.
        const auto r = dec.pull(chunks[i], ad);
        StreamTag tag{};
        const auto c = cPull(cDec, chunks[i], ad, &tag);
        ++compared;
        assert(r && c && r->data == *c && r->data == plain[i].data && r->tag == tag && tag == plain[i].tag);
    }
    assert(dec.finished());
    assert(cPull(cDec, afterFinal, {})); // 5: C reads on
    assert(fails(dec.pull(afterFinal), errc::stream_finished));
    assert(fails(dec.pull({}), errc::stream_finished) && dec.finished());

    const Bytes big = sodium::randomBytes((1 << 20) + 1);
    auto writer = orThrow(sodium::StreamEncryptor::create(key));
    const Bytes bigChunk = orThrow(writer.push(big, StreamTag::Final));
    CStream bigReader = cStart(writer.header(), key.bytes());
    assert(cPull(bigReader, bigChunk, {}) == big);
    assert(orThrow(orThrow(sodium::StreamDecryptor::create(writer.header(), key)).pull(bigChunk)).data == big);

    // The wrong key or header shows at the first chunk.
    const auto first = [&](const Bytes& h, const Bytes& k) {
        CStream s = cStart(h, k);
        assert(!cPull(s, chunks[0], {}));
        auto d = orThrow(sodium::StreamDecryptor::create(orThrow(sodium::StreamHeader::fromBytes(h)),
                                                         orThrow(sodium::StreamKey::fromBytes(k))));
        assert(fails(d.pull(chunks[0]), errc::authentication_failed) && !d.finished());
    };
    const Bytes h = bytes(header), k = bytes(key.bytes());
    damaged(h, [&](const Bytes& bad) { if (bad.size() == h.size()) first(bad, k); });
    damaged(k, [&](const Bytes& bad) { if (bad.size() == k.size()) first(h, bad); });

    // 4: moves
    auto e1 = orThrow(sodium::StreamEncryptor::create(key));
    const Bytes c1 = orThrow(e1.push("1"));
    auto e2 = std::move(e1);
    assert(fails(e1.push("2"), errc::stream_finished));
    const Bytes c2 = orThrow(e2.push("2", StreamTag::Final));
    auto d1 = orThrow(sodium::StreamDecryptor::create(e2.header(), key));
    assert(d1.pull(c1));
    auto d2 = std::move(d1);
    assert(fails(d1.pull(c2), errc::stream_finished) && !d1.finished());
    assert(orThrow(d2.pull(c2)).data == bytes("2") && d2.finished());

    using D = sodium::StreamDecryptor;
    alignas(D) static unsigned char memory[sizeof(D)];
    D* const p = new (memory) D(orThrow(D::create(header, key)));
    assert(!sodium_is_zero(memory, sizeof(CStream)));
    p->~D();
    assert(sodium_is_zero(memory, sizeof(CStream)));

    auto gone = sodium::StreamKey::generate();
    const auto taken = std::move(gone);
    assert(sodium::StreamEncryptor::create(taken));
    assert(fails(sodium::StreamEncryptor::create(gone), std::errc::invalid_argument));
    assert(fails(D::create(header, gone), std::errc::invalid_argument));
}

void testHex()
{
    const auto check = [](const std::string& text) {
        Bytes out(text.size() + 1);
        std::size_t size = 0;
        std::optional<Bytes> c;
        if (sodium_hex2bin(out.data(), out.size(), text.data(), text.size(), nullptr, &size, nullptr) == 0)
            c = head(out, size);
        same(sodium::fromHex(text), c, errc::bad_encoding);
    };
    for (int a = 0; a < 256; ++a)
        for (int b = 0; b < 256; ++b) {
            const std::string two{static_cast<char>(a), static_cast<char>(b)};
            check(two);
            check("00" + two + "ff");
        }
    for (const char* text : {"", "0", "000", "0g", "0x00", "00 ", " 00", "00:00", "00\n", "aAbB"})
        check(text);
    check(std::string("00\0" "00", 5));
    for (std::size_t n = 0; n < 200; ++n) {
        const Bytes data = sodium::randomBytes(n);
        std::string c(2 * n + 1, 'x');
        sodium_bin2hex(&c[0], c.size(), data.data(), n);
        c.pop_back();
        ++compared;
        assert(sodium::toHex(data) == c && orThrow(sodium::fromHex(c)) == data);
    }
    assert(sodium::toHex("\x01\xaf") == "01af" && unhex("01aF") == bytes("\x01\xaf"));
}

void testBase64()
{
    using sodium::Base64;
    constexpr Base64 variants[] = {Base64::Original, Base64::OriginalNoPadding, Base64::UrlSafe, Base64::UrlSafeNoPadding};
    const auto check = [&](const std::string& text) {
        for (const Base64 v : variants) {
            Bytes out(text.size() + 1);
            std::size_t size = 0;
            std::optional<Bytes> c;
            if (sodium_base642bin(out.data(), out.size(), text.data(), text.size(), nullptr, &size, nullptr,
                                  static_cast<int>(v)) == 0)
                c = head(out, size);
            same(sodium::fromBase64(text, v), c, errc::bad_encoding);
        }
    };
    // Every text of up to 5 of these: digits with and without stray bits, both alphabets, padding, rubbish.
    const std::string_view letters = "AQgw_-+/= \0"sv;
    std::vector<std::string> texts{""};
    for (std::size_t i = 0; i < texts.size(); ++i) {
        check(texts[i]);
        if (texts[i].size() < 4)
            for (const char ch : letters)
                texts.push_back(texts[i] + ch);
        else if (texts[i].size() == 4 && i % 7 == 0)
            for (const char ch : letters)
                check(texts[i] + ch);
    }
    for (std::size_t n = 0; n < 200; ++n) {
        const Bytes data = sodium::randomBytes(n);
        for (const Base64 v : variants) {
            std::string c(sodium_base64_encoded_len(n, static_cast<int>(v)), 'x');
            sodium_bin2base64(&c[0], c.size(), data.data(), n, static_cast<int>(v));
            c.pop_back();
            ++compared;
            assert(sodium::toBase64(data, v) == c && orThrow(sodium::fromBase64(c, v)) == data);
        }
    }
    // RFC 4648, 10
    const std::string_view rfc[][2] = {{"", ""},         {"f", "Zg=="},         {"fo", "Zm8="},        {"foo", "Zm9v"},
                                       {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
    for (const auto& v : rfc)
        assert(sodium::toBase64(v[0]) == v[1] && orThrow(sodium::fromBase64(v[1])) == bytes(v[0]));
    assert(sodium::toBase64("\xfb\xff") == "+/8=" && sodium::toBase64("\xfb\xff", Base64::UrlSafeNoPadding) == "-_8");

    for (int v = -20; v < 300; ++v) { // 10
        const auto cast = static_cast<Base64>(v);
        assert(orThrow(sodium::fromBase64(sodium::toBase64("\xfb\xff", cast), cast)) == bytes("\xfb\xff"));
    }
    for (int i = 0; i < 2; ++i) { // 8: a std::string cannot be that long
        bool thrown = false;
        try {
            (void)(i == 0 ? sodium::toHex(tooLong()) : sodium::toBase64(tooLong()));
        } catch (const std::length_error&) {
            thrown = true;
        }
        assert(thrown);
    }
}

void testErrors()
{
    std::set<std::string> texts;
    for (int c = 1; c <= static_cast<int>(errc::init_failed); ++c)
        assert(texts.insert(std::error_code(c, sodium::category()).message()).second);
    assert(texts.insert(sodium::category().message(99)).second && sodium::category().name() == "sodium"sv);

    const auto key = sodium::SecretKey::generate();
    try {
        orThrow(sodium::decrypt(Bytes(40), key));
        assert(false);
    } catch (const std::system_error& e) {
        assert(e.code() == errc::authentication_failed);
    }
    try {
        orThrow(sodium::SecretKey::fromBytes("short"));
        assert(false);
    } catch (const std::system_error& e) {
        assert(e.code() == std::errc::invalid_argument);
        assert(std::string(e.what()).find("wrong number of bytes") != std::string::npos);
    }
    assert(sodium::asText(bytes("abc")) == "abc" && sodium::asText({}).empty());
}

} // namespace

int main(int argc, char** argv)
{
#ifdef _MSC_VER // a failed assert prints and exits instead of opening a dialog
    _set_error_mode(_OUT_TO_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
#endif
    const struct {
        char text[3], after[2];
    } noNul = {{'a', 'b', 'c'}, {'d', '\0'}};
    assert(sodium::Input(noNul.text).size() == 3); // not read past its end
    assert(sodium::Input("a\0b").size() == 3 && sodium::Input("").empty()); // only the NUL at the end is not data
    static_assert(!std::is_constructible_v<sodium::Input, const char*> && !std::is_constructible_v<sodium::Input, char*>);
    if (argc > 1)
        return firstCall(std::atoi(argv[1]));
    testThreads();
    testRandom();
    testTypes();
    testEqual();
    testSecretKey();
    testBox();
    testSign();
    testHash();
    testPasswords();
    testNoMemory();
    testStream();
    testHex();
    testBase64();
    testErrors();
    std::printf("OK: %d comparisons with C, %d refusals checked\n", compared, refused);
}
