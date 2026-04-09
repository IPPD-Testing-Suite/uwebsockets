#define WIN32_EXPORT

#include "../src/BloomFilter.h"

#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uWS::BloomFilter bf;

    std::string_view key((const char *) data, size);

    bf.add(key);
    bf.mightHave(key);

    return 0;
}
