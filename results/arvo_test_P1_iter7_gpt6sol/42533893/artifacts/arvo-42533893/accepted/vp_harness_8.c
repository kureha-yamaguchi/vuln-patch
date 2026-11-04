#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <string.h>
#include "library/spdm_common_lib.h"
#include "internal/libspdm_common_lib.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized;
    static libspdm_context_t *context;
    static uint8_t log_buffer[4096];
    uint8_t message[4096];
    uint8_t response[64];
    size_t payload_size;
    size_t actual_message_size;
    size_t response_size;
    size_t occupancy;
    uint32_t advertised_size;

    if (!initialized) {
        int argc = 1;
        char *argv[] = { (char *)"driver", NULL };
        char **argv_ptr = argv;

        FuzzerInitialize(&argc, &argv_ptr);
        context = malloc(libspdm_get_context_size());
        if (context != NULL) {
            memset(context, 0, libspdm_get_context_size());
            (void)libspdm_init_context(context);
        }
        initialized = 1;
    }

    if (context != NULL && size >= 10) {
        /*
         * Keep the complete, unmodified input for the anchored call below.
         * Separately, put its bytes inside an SPDM 1.2 message for the
         * logging route. The allocated source remains 4096 bytes even when
         * its fuzz-advertised length is much larger.
         */
        advertised_size = (uint32_t)data[0] |
                          ((uint32_t)data[1] << 8) |
                          ((uint32_t)data[2] << 16) |
                          ((uint32_t)data[3] << 24);
        occupancy = ((size_t)data[4] | ((size_t)data[5] << 8)) %
                    sizeof(log_buffer);

        memset(message, 0, sizeof(message));
        message[0] = 0x12; /* SPDM 1.2 */
        message[1] = 0x85; /* CHUNK_SEND */
        message[2] = data[8];
        message[3] = data[9];
        payload_size = size;
        if (payload_size > sizeof(message) - 4)
            payload_size = sizeof(message) - 4;
        memcpy(message + 4, data, payload_size);
        actual_message_size = 4 + payload_size;

        memset(log_buffer, 0, sizeof(log_buffer));
        context->msg_log.buffer = log_buffer;
        context->msg_log.max_buffer_size = sizeof(log_buffer);
        context->msg_log.buffer_size = occupancy;
        context->msg_log.mode = LIBSPDM_MSG_LOG_MODE_ENABLE;
        context->msg_log.status = 0;

        /* Exercise a distinct response-generation route before the anchor. */
        response_size = sizeof(response);
        if (libspdm_generate_error_response(
                context, data[6], data[7], &response_size, response)
                == LIBSPDM_STATUS_SUCCESS &&
            response_size <= sizeof(response)) {
            libspdm_append_msg_log(context, response, response_size);
        }

        /*
         * Vary the logger's claimed source length across the full uint32_t
         * range, including the buffer-full transition. Its destination has
         * at most 4096 free bytes, all present in the allocated source.
         */
        libspdm_append_msg_log(context, message, (size_t)advertised_size);
        if ((context->msg_log.status &
             LIBSPDM_MSG_LOG_STATUS_BUFFER_FULL) == 0) {
            libspdm_append_msg_log(context, message, actual_message_size);
        }
    }

    /* Preserve the reference target's bytes-to-API mapping for the PoC. */
    return FuzzerTestOneInput(data, size);
}