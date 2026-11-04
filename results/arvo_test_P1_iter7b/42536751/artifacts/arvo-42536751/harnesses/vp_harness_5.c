#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/*
 * H3 route: reach gf_hevc_compute_ref_list via the PUBLIC wrapper
 * gf_inspect_dump_nalu(), which internally calls
 * gf_inspect_dump_nalu_internal() -> gf_hevc_parse_nalu_bs()
 * -> gf_hevc_compute_ref_list(). No accepted harness calls
 * gf_inspect_dump_nalu, so this opens a new route into the region.
 *
 * We carve a sequence of HEVC NALUs from the fuzz bytes and feed them,
 * in order, to gf_inspect_dump_nalu with a shared HEVCState. The first
 * NALU(s) can be SPS (populating the RPS counts), subsequent ones
 * slices that drive the full_slice_header_parse ref-list computation.
 *
 * We deliberately do NOT clamp the RPS/ref-idx controlling fields:
 * the fuzzer owns the NALU payload bytes which include the SPS RPS
 * (num_negative_pics / num_positive_pics / used_by_curr_pic / delta_poc)
 * and the slice header (slice_type, num_ref_idx_l0/l1_active).
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        /* keep logging quiet / consistent with reference harness setup */
        gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
        inited = 1;
    }

    if (size < 4)
        return 0;

    /* We need a FILE* sink for the dumper. Use a throwaway temp file so the
     * library's inspect_printf has somewhere to write; we never read it back.
     * This stays out of the library's ownership (we fclose it ourselves). */
    FILE *dump = tmpfile();
    if (!dump)
        return 0;

    /* Shared state carried across NALUs, exactly like the inspect filter keeps
     * a per-PID HEVCState so an SPS parsed earlier feeds the slice's RPS. */
    HEVCState *hevc = (HEVCState *) calloc(1, sizeof(HEVCState));
    AVCState  *avc  = (AVCState  *) calloc(1, sizeof(AVCState));
    VVCState  *vvc  = (VVCState  *) calloc(1, sizeof(VVCState));
    if (!hevc || !avc || !vvc) {
        free(hevc); free(avc); free(vvc);
        fclose(dump);
        return 0;
    }

    /*
     * Carve NALUs. Layout chosen so the fuzzer starts "inside the dialect":
     *   byte 0        : number of NALUs (bounded, keep per-input work small)
     *   then repeated : [u16 len][len bytes of NALU payload]
     * The NALU payload bytes are raw HEVC NAL (first byte = NAL header with
     * type in bits), passed straight to gf_inspect_dump_nalu which parses
     * it via gf_hevc_parse_nalu_bs. The fuzzer mutates these payloads to
     * explore SPS RPS and slice-header fields freely.
     */
    size_t pos = 0;
    u32 nb_nalus = (u32) data[pos++];
    if (nb_nalus == 0) nb_nalus = 1;
    if (nb_nalus > 32) nb_nalus = 32; /* cap for speed */

    /* nalh_size: size of length prefix the inspector expects; here we pass
     * annex-B-less NAL payloads directly, so nalh_size is informational.
     * Use 4 to match typical ISOBMFF NAL length field size. */
    const u32 nalh_size = 4;

    u32 n;
    for (n = 0; n < nb_nalus; n++) {
        if (pos + 2 > size)
            break;
        u32 nlen = ((u32) data[pos] << 8) | (u32) data[pos + 1];
        pos += 2;

        if (nlen == 0)
            continue;
        if (pos + nlen > size)
            nlen = (u32) (size - pos);
        if (nlen == 0)
            break;

        /* Copy out the NALU so the library gets a tight buffer (any OOB read
         * in the parser is then caught by ASan at the true heap boundary). */
        u8 *nal = (u8 *) malloc(nlen);
        if (!nal)
            break;
        memcpy(nal, data + pos, nlen);
        pos += nlen;

        /* Public entry point into the vulnerable region:
         * gf_inspect_dump_nalu -> gf_inspect_dump_nalu_internal
         *   -> (hevc path) gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list
         *
         * is_encrypted=GF_FALSE drives the full-parse branch that sets
         * full_slice_header_parse and runs the ref-list computation. */
        gf_inspect_dump_nalu(dump, nal, nlen,
                             GF_FALSE,            /* is_svc */
                             hevc, avc, vvc,
                             nalh_size,
                             GF_FALSE,            /* dump_crc */
                             GF_FALSE);           /* is_encrypted */

        free(nal);
    }

    free(hevc);
    free(avc);
    free(vvc);
    fclose(dump);
    return 0;
}