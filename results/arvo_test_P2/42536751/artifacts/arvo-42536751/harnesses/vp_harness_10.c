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
 * Route under analysis: hevc_parse_short_term_ref_pic_set / gf_hevc_compute_ref_list,
 * reached via gf_hevc_parse_nalu_bs / gf_hevc_parse_nalu and the SEI parser
 * gf_hevc_vvc_parse_sei (through gf_hevc_parse_sei).
 *
 * The reference harness drives the file through the filter session + inspect:analyze
 * route. Here we open a NEW, DIRECT route into the touched region by calling the
 * public HEVC NAL parsers (gf_hevc_parse_nalu_bs / gf_hevc_parse_nalu) and the
 * public SEI entry point gf_hevc_parse_sei directly on carved NAL buffers, with
 * full_slice_header_parse enabled so that gf_hevc_compute_ref_list runs.
 *
 * We keep the file->session anchor path too so the recorded PoC remains a valid
 * seed, and we feed the same bytes into the direct parser route first.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- NEW ROUTE: direct public HEVC NAL / SEI parsing ---- */
    if (size >= 3) {
        HEVCState *hevc = (HEVCState *) gf_calloc(1, sizeof(HEVCState));
        if (hevc) {
            u8 nut = 0, tid = 0, lid = 0;

            /* Enable full slice header parse so gf_hevc_compute_ref_list runs. */
            hevc->full_slice_header_parse = GF_TRUE;

            /* Route A: parse via a bitstream (gf_hevc_parse_nalu_bs path). */
            {
                GF_BitStream *bs = gf_bs_new((const u8 *)data, (u64)size, GF_BITSTREAM_READ);
                if (bs) {
                    gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
                    gf_bs_del(bs);
                }
            }

            /* Route B: parse via the raw-buffer entry point. */
            gf_hevc_parse_nalu((u8 *)data, (u32)size, hevc, &nut, &tid, &lid);

            /* Route C: drive the same bytes through the touched SEI parser
               (gf_hevc_parse_sei -> gf_hevc_vvc_parse_sei). It needs a writable buffer. */
            {
                u32 nal_len = (u32)size;
                char *sei_buf = (char *) gf_malloc(nal_len + 1);
                if (sei_buf) {
                    memcpy(sei_buf, data, nal_len);
                    sei_buf[nal_len] = 0;
                    gf_hevc_parse_sei(sei_buf, nal_len, hevc);
                    gf_free(sei_buf);
                }
            }

            gf_free(hevc);
        }
    }

    /* ---- ANCHOR ROUTE: original file->session->inspect:analyze path ---- */
    {
        char filename[256];
        GF_Err e;
        FILE *fp;

        sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());
        fp = fopen(filename, "wb");
        if (fp) {
            if (size) fwrite(data, size, 1, fp);
            fclose(fp);

            gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);
            GF_FilterSession *fs = gf_fs_new_defaults(0);
            if (fs) {
                (void) gf_fs_load_source(fs, filename, NULL, NULL, &e);
                (void) gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            unlink(filename);
        }
    }

    return 0;
}