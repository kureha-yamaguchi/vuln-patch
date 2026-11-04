#include <stdio.h>
#include <unistd.h>
#include <gpac/filters.h>
#include <gpac/constants.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Root-cause probe for the heap overflow read in gf_hevc_compute_ref_list,
 * reached via inspect (deep, bitstream analysis) -> gf_inspect_dump_nalu_internal
 * -> gf_hevc_parse_nalu_bs with full_slice_header_parse enabled.
 *
 * The first pass keeps the reference harness's bytes->API mapping exactly
 * (raw bytes written to a file, probed by the source loader, inspect with
 * deep:analyze=bs). That keeps the recorded PoC a valid seed.
 *
 * The second pass re-drives the same file through other inspect configurations
 * that also reach gf_hevc_parse_nalu_bs with full slice-header parsing:
 *   - bit-level analysis
 *   - XML / CRC output
 *   - per-packet framing mode
 *   - the non-bitstream "analyze=on" path (gf_hevc_parse_nalu)
 *
 * The variant is picked from a hash of the whole input, not from a consumed
 * prefix, so the main input bytes are never re-encoded.
 */

static void run_session(const char *filename, const char *insp_args)
{
    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (!src) {
        gf_fs_del(fs);
        return;
    }

    GF_Filter *insp = gf_fs_load_filter(fs, insp_args, &e);
    if (!insp) {
        gf_fs_del(fs);
        return;
    }

    gf_fs_run(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];

    if (!data || !size) return 0;

    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* Pass 1: the anchor route, identical mapping to the reference harness. */
    run_session(filename, "inspect:deep:analyze=bs");

    /* Pass 2: same parsed state, alternate inspect configuration. */
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size; i++) {
        h ^= data[i];
        h *= 16777619u;
    }

    static const char *variants[] = {
        "inspect:deep:analyze=full",
        "inspect:deep:analyze=bs:xml",
        "inspect:deep:analyze=bs:crc",
        "inspect:deep:analyze=on",
        "inspect:mode=frame:deep:analyze=bs",
        "inspect:mode=frame:deep:analyze=full:xml",
    };
    const char *v = variants[h % (sizeof(variants) / sizeof(variants[0]))];
    run_session(filename, v);

    unlink(filename);
    return 0;
}