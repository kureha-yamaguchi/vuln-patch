/*
 * Sibling-bug harness for the SPDM responder chunk_send_ack region.
 *
 * Keep the reference harness include block VERBATIM and FIRST so the
 * project's compat headers shadow the system ones correctly.
 */
#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
#include <openssl/opensslconf.h>
#include "fuzzer.h"

/*
 * The project's own libFuzzer shim (FuzzerInitialize / FuzzerTestOneInput)
 * is declared in fuzzer.h and implemented in the fuzzing support code.
 * FuzzerTestOneInput copies (data,size) into the test context's
 * test_buffer / test_buffer_size and invokes libspdm_run_test_harness,
 * which drives libspdm_test_responder_chunk_send_ack_case1 ->
 * libspdm_get_response_chunk_send -> libspdm_copy_mem.
 *
 * This preserves the exact bytes-to-API mapping the recorded PoC was
 * shaped for, so the PoC remains a valid seed; the fuzzer's mutations of
 * the chunk_send request stream then explore sibling paths through the
 * (now-patched) chunk-sequence parsing in case1 and the unchanged
 * length math inside libspdm_get_response_chunk_send / libspdm_copy_mem.
 */

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static int g_initialized;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    int rc = FuzzerInitialize(argc, argv);
    g_initialized = 1;
    return rc;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Ensure the test context is set up even if the driver did not call
     * LLVMFuzzerInitialize (some runners skip it). */
    if (!g_initialized) {
        int argc = 0;
        char **argv = NULL;
        FuzzerInitialize(&argc, &argv);
        g_initialized = 1;
    }

    /* The chunk_send parser dereferences spdm_chunk_send_request_t plus a
     * uint32_t large_message_size; a minimal useful buffer is larger than
     * that, but FuzzerTestOneInput itself bounds-checks, so we only need to
     * avoid passing a degenerate empty buffer that the loop rejects early. */
    if (size == 0) {
        return 0;
    }

    /* Drive the fuzz bytes verbatim into the project's real harness, which
     * forwards (test_buffer, test_buffer_size) into the chunk_send_ack
     * responder path. No re-encoding: the recorded PoC stays valid. */
    FuzzerTestOneInput(data, size);

    return 0;
}