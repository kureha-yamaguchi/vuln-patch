#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H5: reach gf_hevc_compute_ref_list through the CENC decrypt path
 * (cenc_get_clear_bytes -> gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list).
 *
 * Route differs from the inspect analyze=bs reference harness: instead of
 * "inspect:deep:analyze=bs" alone, we build a filter chain that loads the
 * CENC decrypt filter so sample scanning goes through cenc_get_clear_bytes.
 * The HEVC RPS / slice-header bytes are owned by the fuzzer: they land in the
 * sample (mdat) NALU payloads where the clear-byte scanner parses them.
 *
 * We feed the whole (data,size) to the source the SAME way the reference
 * harness does (raw bytes as a file), so the recorded PoC remains a valid
 * seed; we only diverge in which filters we load and the scan route.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }

    if (size < 2) return 0;

    /* Write the raw fuzz bytes out exactly as the reference harness does.
     * This keeps the PoC a valid seed: the source filter auto-detects the
     * container from the same bytes. The difference is the downstream chain. */
    sprintf(filename, "/tmp/libfuzzer_cenc.%d", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    /* Carve a mode selector from the first byte so the fuzzer can explore
     * several downstream routes into the region. Each still loads the decrypt
     * filter (new route: CENC clear-byte scanning) before inspection. */
    uint8_t mode = data[0] & 0x03;

    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) {
        unlink(filename);
        return 0;
    }

    GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
    if (src) {
        /* NEW ROUTE: load the CENC decrypt filter. For CENC-protected HEVC in
         * ISOBMFF this makes sample processing pass through
         * cenc_get_clear_bytes, which calls gf_hevc_parse_nalu_bs on each NAL
         * to decide clear/encrypted byte ranges -- the same unbounded
         * RPS/ref-list code as the PoC, but via a distinct caller the inspect
         * fix did not harden. */
        gf_fs_load_filter(fs, "cdcrypt", &e);

        /* Also load decrypt (alias used by some builds) to maximise the chance
         * the CENC scanner path is engaged regardless of track protection. */
        switch (mode) {
        case 0:
            gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
            break;
        case 1:
            /* full parse (non-bitstream) inspect route in addition to decrypt */
            gf_fs_load_filter(fs, "inspect:deep:analyze=on", &e);
            break;
        case 2:
            gf_fs_load_filter(fs, "inspect:deep", &e);
            break;
        default:
            gf_fs_load_filter(fs, "inspect:analyze=bs", &e);
            break;
        }

        gf_fs_run(fs);
    }

    gf_fs_del(fs);
    unlink(filename);
    return 0;
}