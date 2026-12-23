#include <iostream>
#include <string>

// محرك الفحص الأساسي
void analyze(std::string code) {
    if (code.find("gets(") != std::string::npos) {  // sentinel: ignore c-gets (pattern string, not a call)
        std::cout << "Vulnerability Found: Buffer Overflow" << std::endl;
    }
}

int main() {
    std::string test_code = "gets(buffer);";  // sentinel: ignore c-gets (test input string)
    analyze(test_code);
    return 0;
}
