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
 * H3 route: reach gf_inspect_dump_nalu_internal / gf_hevc_compute_ref_list.
 *
 * New route not taken by any accepted harness:
 *   - drive the fuzz bytes through the public wrapper gf_inspect_dump_nalu(),
 *     which forwards to gf_inspect_dump_nalu_internal() and thence to
 *     gf_hevc_parse_nalu_bs() -> gf_hevc_compute_ref_list().
 *   - first prime the shared HEVCState with the raw SPS/PPS/slice NALUs
 *     carved out of the fuzz input, using the public parser
 *     gf_hevc_parse_nalu() so a prior SPS is in state before the slice NALU
 *     reaches the vulnerable ref-list computation.
 *
 * The filter-session anchor path (same bytes-to-file mapping as the reference
 * harness) is kept so the recorded PoC still seeds this harness, and so the
 * original crash site remains reachable; the direct NALU calls above are the
 * new route that runs on the fixed build.
 */

static int g_init = 0;

/* scan Annex-B start codes (00 00 01 / 00 00 00 01) and dump each NALU */
static void scan_annexb_nalus(const uint8_t *buf, size_t len,
                              HEVCState *hevc, AVCState *avc, VVCState *vvc,
                              FILE *dump)
{
    size_t i = 0;
    size_t nal_start = (size_t)-1;

    while (i + 3 <= len) {
        int sc = 0, sclen = 0;
        if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 1) {
            sc = 1; sclen = 3;
        } else if (i + 4 <= len && buf[i] == 0 && buf[i+1] == 0 &&
                   buf[i+2] == 0 && buf[i+3] == 1) {
            sc = 1; sclen = 4;
        }

        if (sc) {
            if (nal_start != (size_t)-1 && i > nal_start) {
                u32 nlen = (u32)(i - nal_start);
                u8 *nal = (u8 *) buf + nal_start;
                u8 type = 0, tid = 0, lid = 0;

                /* prime the shared HEVC parser state (public API) */
                gf_hevc_parse_nalu(nal, nlen, hevc, &type, &tid, &lid);

                /* enable full slice header parse so ref-list runs */
                hevc->full_slice_header_parse = GF_TRUE;

                /* new route: public dump wrapper -> internal -> compute_ref_list */
                gf_inspect_dump_nalu(dump, nal, nlen, GF_FALSE,
                                     hevc, avc, vvc,
                                     0 /*nalh_size*/, GF_FALSE /*dump_crc*/,
                                     GF_FALSE /*is_encrypted*/);
            }
            i += sclen;
            nal_start = i;
            continue;
        }
        i++;
    }

    /* trailing NALU */
    if (nal_start != (size_t)-1 && nal_start < len) {
        u32 nlen = (u32)(len - nal_start);
        u8 *nal = (u8 *) buf + nal_start;
        u8 type = 0, tid = 0, lid = 0;

        gf_hevc_parse_nalu(nal, nlen, hevc, &type, &tid, &lid);
        hevc->full_slice_header_parse = GF_TRUE;
        gf_inspect_dump_nalu(dump, nal, nlen, GF_FALSE,
                             hevc, avc, vvc,
                             0, GF_FALSE, GF_FALSE);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }

    if (size < 4) return 0;

    /* -------- New route: direct NALU dump through the public wrapper -------- */
    {
        HEVCState *hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
        AVCState  *avc  = (AVCState *)  gf_malloc(sizeof(AVCState));
        VVCState  *vvc  = (VVCState *)  gf_malloc(sizeof(VVCState));
        if (hevc && avc && vvc) {
            memset(hevc, 0, sizeof(HEVCState));
            memset(avc,  0, sizeof(AVCState));
            memset(vvc,  0, sizeof(VVCState));

            FILE *dump = fopen("/dev/null", "wb");
            if (dump) {
                scan_annexb_nalus(data, size, hevc, avc, vvc, dump);
                fclose(dump);
            }
        }
        if (hevc) gf_free(hevc);
        if (avc)  gf_free(avc);
        if (vvc)  gf_free(vvc);
    }

    /* -------- Anchor: the reference harness' filter-session route -------- */
    {
        char filename[256];
        GF_Err e;
        sprintf(filename, "/tmp/libfuzzer.%d", (int)getpid());

        FILE *fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, 1, size, fp);
            fclose(fp);

            GF_FilterSession *fs = gf_fs_new_defaults(0);
            if (fs) {
                gf_fs_load_source(fs, filename, NULL, NULL, &e);
                gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            unlink(filename);
        }
    }

    return 0;
}