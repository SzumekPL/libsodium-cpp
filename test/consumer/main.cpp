#ifdef _WIN32
#include <windows.h> // without NOMINMAX on purpose: its min/max macros must not break sodium.hpp
#endif
#include <sodium.hpp>

int main()
{
    const auto key = sodium::SecretKey::generate();
    const auto boxed = sodium::encrypt("hello", key);
    if (!boxed)
        return 1;
    const auto text = sodium::decrypt(*boxed, key);
    return text && sodium::asText(*text) == "hello" ? 0 : 1;
}
