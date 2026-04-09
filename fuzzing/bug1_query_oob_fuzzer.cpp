#define WIN32_EXPORT

#include "../src/QueryParser.h"

#include <cstdlib>
#include <cstring>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!size) {
        return 0;
    }

    char *buf = (char *) malloc(size);
    memcpy(buf, data, size);

    std::string_view rawQuery(buf, size);

    uWS::getDecodedQueryValue("hello", rawQuery);
    uWS::getDecodedQueryValue("a", rawQuery);
    uWS::getDecodedQueryValue("x", rawQuery);

    free(buf);
    return 0;
}
