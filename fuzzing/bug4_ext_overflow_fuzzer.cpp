#define WIN32_EXPORT

#include "../src/WebSocketExtensions.h"

#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    std::string_view offer((char *) data, size);

    uWS::negotiateCompression(true, 15, 15, offer);
    uWS::negotiateCompression(true, 0, 0, offer);
    uWS::negotiateCompression(false, 15, 15, offer);

    return 0;
}
