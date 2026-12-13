#include "wirestack/http.hpp"
#include <iostream>

int main() {
    auto response = wirestack::serializeHttpResponse(
        wirestack::selectResponse({"GET", "/sack-test", "HTTP/1.0"}));
    for (auto byte : response) std::cout.put(static_cast<char>(byte));
    return std::cout ? 0 : 1;
}
