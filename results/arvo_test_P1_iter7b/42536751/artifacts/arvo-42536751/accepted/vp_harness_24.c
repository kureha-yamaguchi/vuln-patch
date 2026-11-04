#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H1 route: HEVC inspect analyze-bitstream path.
 *
 * We cannot see HEVCState / gf_hevc_parse_nalu_bs in the public headers
 * available here (<gpac/filters.h>, <gpac/constants.h>), so we drive the
 * same vulnerable helper gf_hevc_compute_ref_list purely through the public
 * filter-session API, exactly as the inspect analyze=bs path does internally
 * (demux -> gf_inspect_dump_nalu_internal -> gf_hevc_parse_nalu_bs ->
 *  gf_hevc_compute_ref_list).
 *
 * Divergence from the reference harness (to open a NEW route rather than
 * re-finding the recorded crash):
 *   - we build an HEVC Annex-B elementary-stream container IN THE HARNESS so
 *     the demux resolves to the HEVC reframer (naludmx) + inspect, the same
 *     branch where full_slice_header_parse is set;
 *   - we force the source type to ".hvc" so load_source picks the HEVC reframer
 *     deterministically instead of relying on probing of mutated bytes;
 *   - we drive the input through two distinct inspect option sets
 *     (analyze=bs and analyze=on + deep + allp) in two passes, so on the FIXED
 *     build the fuzzer explores both inspect modes from here.
 *
 * The fuzz bytes are spliced raw into the elementary stream payload after a
 * fixed Annex-B start code + HEVC NAL header, so the fuzzer owns the SPS RPS
 * counts and slice-header ref-idx fields that control the vulnerable loops.
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        inited = 1;
    }
}

static void run_pass(const char *filename, const char *insp_opts)
{
    GF_Err e;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) return;

    /* Force HEVC reframer by hinting the extension via :ext=hvc */
    GF_Filter *src = gf_fs_load_source(fs, filename, "ext=hvc", NULL, &e);
    GF_Filter *insp = gf_fs_load_filter(fs, insp_opts, &e);
    (void)src;
    (void)insp;

    gf_fs_run(fs);
    gf_fs_del(fs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 2) return 0;
    if (size > (1u << 20)) size = (1u << 20);

    /*
     * Build an HEVC Annex-B container in the harness.
     *
     * We prepend a minimal Annex-B framing: a start code 00 00 00 01 and then
     * splice the fuzz bytes directly as the NAL stream. The fuzz bytes carry
     * the NAL headers (so mutations control nal_unit_type: SEQ_PARAM vs slice)
     * and the RPS / slice-header fields that drive gf_hevc_compute_ref_list.
     *
     * We deliberately do NOT clamp any of the controlling fields; the whole
     * byte range is handed to the demux/parser so the fuzzer can violate the
     * num_negative_pics / num_ref_idx_l*_active assumptions.
     */
    size_t cap = size + 8;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) return 0;

    size_t off = 0;
    /* Annex-B start code so naludmx recognises the stream framing */
    buf[off++] = 0x00;
    buf[off++] = 0x00;
    buf[off++] = 0x00;
    buf[off++] = 0x01;
    memcpy(buf + off, data, size);
    off += size;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.hvc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        free(buf);
        return 0;
    }
    fwrite(buf, off, 1, fp);
    fclose(fp);
    free(buf);

    /* Pass 1: the anchored analyze-bitstream mode (H1 route into
       gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list). */
    run_pass(filename, "inspect:deep:analyze=bs:allp");

    /* Pass 2: a different inspect mode set (non-bitstream full analyze),
       driving the same bytes through gf_hevc_parse_nalu / full_parse branch,
       so on the fixed build the fuzzer explores a second entry into the
       region instead of only re-finding the recorded crash. */
    run_pass(filename, "inspect:analyze=on:deep:allp:fmt=%nalu");

    unlink(filename);
    return 0;
}