#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "internal/libspdm_common_lib.h"
#include "internal/libspdm_responder_lib.h"
#include "library/spdm_common_lib.h"

/* Minimal device stubs required by libspdm_register_device_io_func. */
static libspdm_return_t fuzz_send_message(void *spdm_context, size_t message_size,
                                          const void *message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t fuzz_receive_message(void *spdm_context, size_t *message_size,
                                             void **message, uint64_t timeout)
{
    (void)spdm_context; (void)message_size; (void)message; (void)timeout;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t fuzz_transport_encode(
    void *spdm_context, const uint32_t *session_id, bool is_app_message,
    bool is_requester, size_t message_size, void *message,
    size_t *transport_message_size, void **transport_message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message;
    (void)is_requester; (void)message_size; (void)message;
    *transport_message_size = message_size;
    *transport_message = message;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t fuzz_transport_decode(
    void *spdm_context, uint32_t **session_id, bool *is_app_message,
    bool is_requester, size_t transport_message_size, void *transport_message,
    size_t *message_size, void **message)
{
    (void)spdm_context; (void)session_id; (void)is_app_message;
    (void)is_requester;
    *message_size = transport_message_size;
    *message = transport_message;
    return LIBSPDM_STATUS_SUCCESS;
}

static libspdm_return_t fuzz_acquire_sender(void *spdm_context, void **msg_buf_ptr)
{
    static uint8_t sbuf[0x2000];
    (void)spdm_context;
    *msg_buf_ptr = sbuf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void fuzz_release_sender(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}
static libspdm_return_t fuzz_acquire_receiver(void *spdm_context, void **msg_buf_ptr)
{
    static uint8_t rbuf[0x2000];
    (void)spdm_context;
    *msg_buf_ptr = rbuf;
    return LIBSPDM_STATUS_SUCCESS;
}
static void fuzz_release_receiver(void *spdm_context, const void *msg_buf_ptr)
{
    (void)spdm_context; (void)msg_buf_ptr;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Allocate and init a real SPDM context via the public API. */
    size_t context_size = libspdm_get_context_size();
    void *spdm_context = malloc(context_size);
    if (spdm_context == NULL) {
        return 0;
    }

    if (libspdm_init_context(spdm_context) != LIBSPDM_STATUS_SUCCESS) {
        free(spdm_context);
        return 0;
    }

    libspdm_register_device_io_func(spdm_context, fuzz_send_message,
                                    fuzz_receive_message);
    libspdm_register_transport_layer_func(spdm_context,
                                          LIBSPDM_MAX_SPDM_MSG_SIZE,
                                          0, 0,
                                          fuzz_transport_encode,
                                          fuzz_transport_decode);
    libspdm_register_device_buffer_func(spdm_context,
                                        0x2000, 0x2000,
                                        fuzz_acquire_sender, fuzz_release_sender,
                                        fuzz_acquire_receiver, fuzz_release_receiver);

    size_t scratch_size = libspdm_get_sizeof_required_scratch_buffer(spdm_context);
    void *scratch = malloc(scratch_size ? scratch_size : 1);
    if (scratch == NULL) {
        free(spdm_context);
        return 0;
    }
    libspdm_set_scratch_buffer(spdm_context, scratch, scratch_size);

    /*
     * ROUTE: drive the fuzzed bytes through libspdm_set_data / libspdm_get_data.
     * These public entry points call libspdm_copy_mem directly to move
     * caller-sized data into/out of internal buffers -- the SAME root cause
     * as the chunk-send crash: a size assumption on a copy into a buffer whose
     * capacity the caller controls. No accepted harness exercises get_data's
     * copy path with a fuzz-controlled data_size.
     */

    /* Carve a data type selector and a fuzzed capability value. */
    uint8_t selector = data[0];
    uint32_t cap_val = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                       ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);

    libspdm_data_parameter_t param;
    memset(&param, 0, sizeof(param));
    param.location = LIBSPDM_DATA_LOCATION_LOCAL;

    /* Seed some scalar context data from the fuzz input. */
    {
        uint32_t ct_val = cap_val;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
                         &param, &ct_val, sizeof(ct_val));
    }
    {
        uint32_t flags = cap_val;
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_FLAGS,
                         &param, &flags, sizeof(flags));
    }
    {
        uint32_t dts = (cap_val % 0x2000) + sizeof(spdm_chunk_send_request_t);
        libspdm_set_data(spdm_context, LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
                         &param, &dts, sizeof(dts));
    }

    /*
     * Choose a data type to read back. The fuzzer mutates `selector`,
     * steering libspdm_get_data across its many internal copy_mem branches.
     */
    static const libspdm_data_type_t kTypes[] = {
        LIBSPDM_DATA_CAPABILITY_CT_EXPONENT,
        LIBSPDM_DATA_CAPABILITY_FLAGS,
        LIBSPDM_DATA_CAPABILITY_DATA_TRANSFER_SIZE,
        LIBSPDM_DATA_CAPABILITY_MAX_SPDM_MSG_SIZE,
        LIBSPDM_DATA_CONNECTION_STATE,
        LIBSPDM_DATA_RESPONSE_STATE,
        LIBSPDM_DATA_SPDM_VERSION,
        LIBSPDM_DATA_MEASUREMENT_SPEC,
        LIBSPDM_DATA_BASE_ASYM_ALGO,
        LIBSPDM_DATA_BASE_HASH_ALGO,
    };
    libspdm_data_type_t dtype = kTypes[selector % (sizeof(kTypes) / sizeof(kTypes[0]))];

    /*
     * The caller-offered buffer capacity is itself fuzz-controlled (bytes 5..6),
     * which is precisely how a copy-into-caller-buffer size assumption gets
     * violated -- the same shape of bug as the chunk-send overflow.
     */
    size_t offered = (size_t)(data[5] | ((size_t)data[6] << 8));
    offered %= 0x400;
    if (offered == 0) {
        offered = 1;
    }

    uint8_t *out = malloc(offered);
    if (out != NULL) {
        memset(out, 0, offered);
        size_t out_size = offered;
        libspdm_return_t st =
            libspdm_get_data(spdm_context, dtype, &param, out, &out_size);

        /*
         * METAMORPHIC ORACLE: a correct get_data must never report having
         * written more bytes than the capacity we offered. If it does, a
         * copy_mem overflow already happened (or is about to on the next
         * read), which no sanitizer flag would catch if the write stayed
         * within an adjacent slack region.
         */
        if (st == LIBSPDM_STATUS_SUCCESS && out_size > offered) {
            fprintf(stderr,
                    "[oracle:get_data_overrun] returned size %zu > offered %zu\n",
                    out_size, offered);
            abort();
        }

        /*
         * Second read with the library-reported size: for any scalar data
         * type this must be idempotent and must not exceed the first result.
         */
        if (st == LIBSPDM_STATUS_SUCCESS && out_size <= offered) {
            size_t out_size2 = offered;
            uint8_t *out2 = malloc(offered);
            if (out2 != NULL) {
                memset(out2, 0, offered);
                libspdm_return_t st2 =
                    libspdm_get_data(spdm_context, dtype, &param, out2, &out_size2);
                if (st2 == LIBSPDM_STATUS_SUCCESS) {
                    if (out_size2 != out_size) {
                        fprintf(stderr,
                                "[oracle:get_data_nondeterministic] "
                                "size %zu != %zu for same type\n",
                                out_size2, out_size);
                        abort();
                    }
                    if (out_size <= offered &&
                        memcmp(out, out2, out_size) != 0) {
                        fprintf(stderr,
                                "[oracle:get_data_value_mismatch] "
                                "repeated read differs\n");
                        abort();
                    }
                }
                free(out2);
            }
        }

        free(out);
    }

    free(scratch);
    free(spdm_context);
    return 0;
}