#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

static int g_init = 0;

/*
 * H7 route: feed an HEVC Annex-B elementary stream into a filter session that
 * loads the vtbdec (VideoToolbox) decoder; on non-VT builds the same crafted
 * HEVC stream is also driven directly into gf_hevc_parse_nalu_bs with
 * full_slice_header_parse enabled, re-entering gf_hevc_compute_ref_list with
 * attacker-controlled RPS / ref-idx counts.
 *
 * (data,size) is spliced into the HEVC NALU payloads; we emit the Annex-B
 * start-code framing so the library starts inside the HEVC dialect.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }

    if (size < 8) return 0;

    /* ---- Direct route: drive the crafted NALU through gf_hevc_parse_nalu_bs ----
     * This reaches gf_hevc_compute_ref_list without going through inspect,
     * exercising the same unbounded RPS indexing on a different caller path.
     */
    {
        HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
        if (hevc) {
            memset(hevc, 0, sizeof(HEVCState));
            hevc->full_slice_header_parse = GF_TRUE;

            /* Walk the fuzz buffer as a sequence of Annex-B NAL units: scan for
             * 00 00 01 start codes and feed each NAL payload to the parser.
             * If none found, feed the whole buffer as a single NAL. */
            size_t i = 0;
            int found_any = 0;
            while (i + 3 < size) {
                if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) {
                    size_t start = i + 3;
                    size_t j = start;
                    while (j + 3 < size &&
                           !(data[j] == 0 && data[j+1] == 0 && data[j+2] == 1))
                        j++;
                    size_t nal_end = (j + 3 < size) ? j : size;
                    if (nal_end > start) {
                        u32 nal_size = (u32)(nal_end - start);
                        GF_BitStream *bs = gf_bs_new((const u8 *)(data + start),
                                                     nal_size, GF_BITSTREAM_READ);
                        if (bs) {
                            u8 ntype = 0, tid = 0, lid = 0;
                            gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
                            gf_bs_del(bs);
                        }
                        found_any = 1;
                    }
                    i = nal_end;
                } else {
                    i++;
                }
            }
            if (!found_any) {
                GF_BitStream *bs = gf_bs_new((const u8 *)data, (u32)size,
                                             GF_BITSTREAM_READ);
                if (bs) {
                    u8 ntype = 0, tid = 0, lid = 0;
                    gf_hevc_parse_nalu_bs(bs, hevc, &ntype, &tid, &lid);
                    gf_bs_del(bs);
                }
            }
            gf_free(hevc);
        }
    }

    /* ---- H7 route: filter session selecting the vtbdec decoder backend ----
     * Build an HEVC Annex-B container in a temp file, declare the stream as
     * HEVC, and request the vtbdec decoder. On a VT build this drives
     * vtbdec_parse_nal_units -> gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list.
     * On non-VT builds the session simply won't resolve vtbdec, which is fine.
     */
    {
        char filename[256];
        GF_Err e;
        sprintf(filename, "/tmp/libfuzzer_vtb.%d.hvc", (int)getpid());

        FILE *fp = fopen(filename, "wb");
        if (fp) {
            /* Emit an Annex-B start code then the fuzz payload verbatim, so a
             * crafted SPS/slice sits inside the fields the parser reads. */
            static const unsigned char sc[4] = {0x00, 0x00, 0x00, 0x01};
            fwrite(sc, 1, 4, fp);
            fwrite(data, 1, size, fp);
            fclose(fp);

            GF_FilterSession *fs = gf_fs_new_defaults(0);
            if (fs) {
                /* Force the input to be treated as HEVC Annex-B and route it
                 * through the VideoToolbox decoder. */
                e = GF_OK;
                GF_Filter *src = gf_fs_load_source(fs,
                    filename, "ext=hvc", NULL, &e);
                /* Load the vtbdec decoder explicitly to select that backend. */
                gf_fs_load_filter(fs, "vtbdec", &e);
                /* A sink to pull data through the graph. */
                gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
                (void)src;
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            unlink(filename);
        }
    }

    return 0;
}