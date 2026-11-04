#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>
#include "spdm_unit_test.h"

void libspdm_run_test_harness(void *test_buffer, size_t test_buffer_size);
void libspdm_test_responder_chunk_send_ack_rsp_case12(void **state);

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    return FuzzerInitialize(argc, argv);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    libspdm_test_context_t fixture;
    spdm_chunk_send_request_t *request;
    uint8_t *anchor;
    uint8_t *variant;
    uint32_t large_message_size;
    size_t header_size;
    size_t variant_size;
    void *state = NULL;

    if (size < 16 || size > 16384) {
        return 0;
    }

    /* Preserve the seed's exact bytes-to-request mapping for the anchor. */
    anchor = malloc(size);
    if (anchor == NULL) {
        return 0;
    }
    memcpy(anchor, data, size);
    libspdm_run_test_harness(anchor, size);
    free(anchor);

    header_size = sizeof(spdm_chunk_send_request_t) + sizeof(uint32_t);
    if (size > SIZE_MAX - header_size) {
        return 0;
    }
    variant_size = header_size + size;
    variant = malloc(variant_size);
    if (variant == NULL) {
        return 0;
    }

    /* Construct a CHUNK_SEND request while leaving its control fields fuzzed. */
    memset(variant, 0, header_size);
    memcpy(variant + header_size, data, size);
    request = (spdm_chunk_send_request_t *)variant;
    request->header.spdm_version = SPDM_MESSAGE_VERSION_12;
    request->header.request_response_code = SPDM_CHUNK_SEND;
    request->header.param1 = data[3];
    request->header.param2 = data[2];
    request->chunk_handle = data[4];
    request->chunk_seq_no = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
    request->chunk_size = (uint16_t)data[12] | ((uint16_t)data[13] << 8);

    large_message_size = (uint32_t)size;
    memcpy(variant + sizeof(*request), &large_message_size,
           sizeof(large_message_size));

    libspdm_setup_test_context(&fixture);
    fixture.test_buffer = variant;
    fixture.test_buffer_size = variant_size;

    if (libspdm_unit_test_group_setup(&state) == 0) {
        libspdm_test_responder_chunk_send_ack_rsp_case12(&state);
        libspdm_unit_test_group_teardown(&state);
    }

    free(variant);
    return 0;
}