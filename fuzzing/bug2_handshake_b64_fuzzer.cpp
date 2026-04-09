#define WIN32_EXPORT

#include "../src/WebSocketHandshake.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 24) {
        return 0;
    }

    char output[28];
    uWS::WebSocketHandshake::generate((const char *) data, output);

    return 0;
}
