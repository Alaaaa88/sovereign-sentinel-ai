// Safe counterpart to vulnerable.cpp — the scanner should report nothing.
#include <cstdio>
#include <cstring>
#include <string>

int main() {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%s", "bounded write");
    std::string message = buffer;  // std::string manages its own size
    std::printf("%s\n", message.c_str());
    return 0;
}
