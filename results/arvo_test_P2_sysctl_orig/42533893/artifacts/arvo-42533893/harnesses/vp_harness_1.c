#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

#include <stddef.h>
#include <string.h>

/*
 * libspdm fuzz-harness entry point (unit_test/fuzzing/.../chunk_send_ack.c).
 * It sets up a responder test context, walks the buffer as a sequence of
 * CHUNK_SEND requests and calls libspdm_get_response_chunk_send() for each,
 * which copies chunk payloads with libspdm_copy_mem().
 */
extern void libspdm_run_test_harness(void *test_buffer, size_t test_buffer_size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void run_once(const uint8_t *data, size_t size)
{
    uint8_t *buf;

    if (size == 0) {
        return;
    }
    /* Exact-size heap copy: the harness rewrites header fields in place,
     * and an exact allocation lets ASan flag any read past the real end
     * of the chunk stream. */
    buf = (uint8_t *)malloc(size);
    if (buf == NULL) {
        return;
    }
    memcpy(buf, data, size);
    libspdm_run_test_harness(buf, size);
    free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t trim;

    if (size == 0 || size > 0x20000) {
        return 0;
    }

    /* 1) Anchor: same bytes-to-API mapping as the original target. */
    run_once(data, size);

    /* 2) Explore the chunk-boundary checks the fix tightened: re-run the
     *    same chunk stream truncated by a few bytes so that the final
     *    chunk_size / LargeMessageSize fields straddle the buffer end. */
    trim = (size_t)(data[size - 1] & 0x0f) + 1;
    if (trim < size) {
        run_once(data, size - trim);
    }

    /* 3) Minimal-header boundary: just the chunk_send header plus the
     *    LargeMessageSize field (and one byte fewer). */
    if (size > 12) {
        run_once(data, 12);
        run_once(data, 11);
    }

    return 0;
}