#include <stdio.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    GF_Err e;

    if (size < 4) return 0;

    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    gf_log_set_tool_level(GF_LOG_RTI, GF_LOG_DEBUG);

    /* H2 ROUTE: inspect filter in full-dump (deep) mode WITHOUT analyze=bs.
       This takes the full_parse branch in gf_inspect_dump_nalu_internal,
       which sets hevc->full_slice_header_parse = GF_TRUE and calls
       gf_hevc_parse_nalu(), reaching gf_hevc_compute_ref_list along a
       distinct parse entry point from the recorded PoC path. */
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (fs) {
        GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
        (void) src;
        /* deep enables full packet dump; no analyze=bs => full_bs_dump<INSPECT_ANALYZE_BS
           and (when not test mode) full_parse path is taken */
        GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:fmt=%data%", &e);
        (void) insp;
        gf_fs_run(fs);
        gf_fs_del(fs);
    }

    unlink(filename);

    /* EXPLORE: additionally drive the same raw bytes directly through the
       public gf_hevc_parse_nalu() entry point (the H2 internal parse used by
       the full_parse branch), scanning Annex-B start codes and parsing each
       NAL with full_slice_header_parse enabled, so the attacker-controlled
       RPS / ref-idx fields feed gf_hevc_compute_ref_list directly. */
    {
        HEVCState *hs = (HEVCState *) gf_malloc(sizeof(HEVCState));
        if (hs) {
            memset(hs, 0, sizeof(HEVCState));
            hs->full_slice_header_parse = GF_TRUE;

            size_t i = 0;
            while (i + 3 < size) {
                /* find a start code 00 00 01 or 00 00 00 01 */
                size_t sc = 0;
                int found = 0;
                for (; i + 2 < size; i++) {
                    if (data[i] == 0 && data[i+1] == 0 && data[i+2] == 1) {
                        sc = i + 3;
                        found = 1;
                        break;
                    }
                }
                if (!found) break;

                /* find next start code to bound this NAL */
                size_t j = sc;
                size_t nal_end = size;
                for (; j + 2 < size; j++) {
                    if (data[j] == 0 && data[j+1] == 0 && data[j+2] == 1) {
                        nal_end = j;
                        break;
                    }
                }
                if (nal_end > sc) {
                    u32 nal_size = (u32)(nal_end - sc);
                    if (nal_size > 1) {
                        u8 ntype = 0, tid = 0, lid = 0;
                        hs->full_slice_header_parse = GF_TRUE;
                        gf_hevc_parse_nalu((u8 *)(data + sc), nal_size,
                                           hs, &ntype, &tid, &lid);
                    }
                }
                i = nal_end;
            }

            gf_free(hs);
        }
    }

    return 0;
}