#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

/* One-time library init */
static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        g_inited = 1;
    }

    if (size < 8) return 0;

    /*
     * ROUTE 1 (new, direct): drive the carved HEVC Annex-B bytes straight into
     * gf_hevc_parse_nalu(), the non-bitstream full-parse sibling entry point
     * that gf_inspect_dump_nalu_internal takes when full_bs_dump < ANALYZE_BS
     * and !gf_sys_is_test_mode(). This public API internally runs the same
     * gf_hevc_compute_ref_list() logic that trusts RPS counts unbounded.
     *
     * We walk the raw fuzz bytes as a sequence of Annex-B NAL units (00 00 01
     * start codes). The fuzzer owns every byte, including the SPS RPS fields
     * (num_negative_pics / num_positive_pics / used_by_curr_pic / delta_poc)
     * and the slice-header num_ref_idx_l0/l1_active, so a malformed SPS+slice
     * pair reaches the unbounded indexing.
     */
    {
        HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
        if (hevc) {
            memset(hevc, 0, sizeof(HEVCState));

            /* scan for Annex-B NAL units and parse each one in sequence,
               so an SPS parsed earlier populates the shared HEVCState RPS
               that a later slice NALU then indexes */
            size_t i = 0;
            while (i + 3 < size) {
                /* find next start code 00 00 01 (3-byte) */
                size_t sc = (size_t)-1;
                size_t j;
                for (j = i; j + 2 < size; j++) {
                    if (data[j] == 0x00 && data[j+1] == 0x00 && data[j+2] == 0x01) {
                        sc = j + 3;
                        break;
                    }
                }
                if (sc == (size_t)-1) break;

                /* find end of this NAL (next start code) */
                size_t end = size;
                for (j = sc; j + 2 < size; j++) {
                    if (data[j] == 0x00 && data[j+1] == 0x00 && data[j+2] == 0x01) {
                        end = j;
                        break;
                    }
                }

                if (end > sc) {
                    u32 nal_size = (u32)(end - sc);
                    if (nal_size >= 2) {
                        u8 ntype = 0, tid = 0, lid = 0;
                        /* enable the ref-list computation path */
                        hevc->full_slice_header_parse = GF_TRUE;
                        gf_hevc_parse_nalu((u8 *) (data + sc), nal_size,
                                           hevc, &ntype, &tid, &lid);
                    }
                }

                i = end;
            }

            gf_free(hevc);
        }
    }

    /*
     * ROUTE 2 (filter session, non-analyze full-parse): feed the same raw
     * bytes through the inspect filter WITHOUT analyze=bs. The reference
     * harness used "inspect:deep:analyze=bs"; we use "inspect:deep" so
     * gf_inspect_dump_nalu_internal takes the full_parse=GF_TRUE branch
     * (full_bs_dump < INSPECT_ANALYZE_BS and not test mode) and dispatches
     * to gf_hevc_parse_nalu rather than gf_hevc_parse_nalu_bs. Same bytes,
     * different route into the vulnerable compute-ref-list code.
     */
    {
        char filename[256];
        GF_Err e;
        FILE *fp;

        sprintf(filename, "/tmp/libfuzzer_h2.%d", (int)getpid());
        fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, 1, size, fp);
            fclose(fp);

            GF_FilterSession *fs = gf_fs_new_defaults(0);
            if (fs) {
                GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
                /* NOTE: no analyze=bs -> forces the gf_hevc_parse_nalu path */
                GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep", &e);
                (void) src;
                (void) insp;
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            unlink(filename);
        }
    }

    return 0;
}