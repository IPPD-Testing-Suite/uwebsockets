#define WIN32_EXPORT

#include "../src/WebSocketProtocol.h"

#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!size) {
        return 0;
    }

    unsigned char *buf = (unsigned char *) malloc(size);
    memcpy(buf, data, size);

    uWS::protocol::isValidUtf8(buf, size);

    free(buf);
    return 0;
}
