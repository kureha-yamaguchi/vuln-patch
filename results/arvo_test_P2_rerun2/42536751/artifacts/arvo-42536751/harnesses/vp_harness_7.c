#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>
#include <gpac/avparse.h>
#include <gpac/bitstream.h>

/*
 * Route-in harness: drive the fuzzed bytes directly into the HEVC NAL parser
 * (gf_hevc_parse_nalu / gf_hevc_parse_nalu_bs), which is the path the inspect
 * filter uses to reach gf_hevc_compute_ref_list and hevc_parse_short_term_ref_pic_set.
 *
 * This differs from the reference harness (which goes through the filter
 * session + inspect filter): here we call the HEVC bitstream parser public API
 * directly, splitting the input into Annex-B NAL units, exercising both the
 * full_slice_header_parse path (which triggers gf_hevc_compute_ref_list) and the
 * non-full path.  After the direct parse we ALSO run the original filter-session
 * route so the recorded PoC remains a valid seed.
 */

static size_t find_start_code(const uint8_t *d, size_t s, size_t from, u32 *sc_len)
{
    size_t i;
    for (i = from; i + 3 <= s; i++) {
        if (d[i] == 0 && d[i+1] == 0 && d[i+2] == 1) {
            *sc_len = 3;
            return i;
        }
        if (i + 4 <= s && d[i] == 0 && d[i+1] == 0 && d[i+2] == 0 && d[i+3] == 1) {
            *sc_len = 4;
            return i;
        }
    }
    return (size_t)-1;
}

static void run_direct_hevc(const uint8_t *data, size_t size)
{
    HEVCState *hevc;
    u8 nut = 0, tid = 0, lid = 0;

    if (size < 4) return;

    hevc = (HEVCState *) gf_malloc(sizeof(HEVCState));
    if (!hevc) return;
    memset(hevc, 0, sizeof(HEVCState));

    /* Try to split the input into Annex-B NAL units and feed each one. */
    u32 sc_len = 0;
    size_t pos = find_start_code(data, size, 0, &sc_len);

    if (pos == (size_t)-1) {
        /* No start code: treat whole buffer as a single NAL unit. */
        hevc->full_slice_header_parse = GF_TRUE;
        gf_hevc_parse_nalu((u8 *)data, (u32)size, hevc, &nut, &tid, &lid);
        gf_free(hevc);
        return;
    }

    while (pos != (size_t)-1) {
        size_t nal_start = pos + sc_len;
        u32 next_sc_len = 0;
        size_t next = find_start_code(data, size, nal_start, &next_sc_len);
        size_t nal_size = (next == (size_t)-1) ? (size - nal_start) : (next - nal_start);

        if (nal_size >= 2 && nal_start + nal_size <= size) {
            /* Path 1: full slice header parse via the bitstream entry point,
               this is what inspect uses with analyze=bs and what reaches
               gf_hevc_compute_ref_list. */
            GF_BitStream *bs = gf_bs_new((const u8 *)(data + nal_start),
                                         (u64)nal_size, GF_BITSTREAM_READ);
            if (bs) {
                hevc->full_slice_header_parse = GF_TRUE;
                gf_hevc_parse_nalu_bs(bs, hevc, &nut, &tid, &lid);
                gf_bs_del(bs);
            }

            /* Path 2: the non-bitstream entry point (full_parse branch). */
            gf_hevc_parse_nalu((u8 *)(data + nal_start), (u32)nal_size,
                               hevc, &nut, &tid, &lid);
        }

        if (next == (size_t)-1) break;
        pos = next;
        sc_len = next_sc_len;
    }

    gf_free(hevc);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* 1) New route: drive bytes straight into the HEVC parser region. */
    run_direct_hevc(data, size);

    /* 2) Anchor: keep the reference harness's bytes-to-API mapping so the
          recorded PoC remains a valid seed through the filter-session path. */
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
                GF_Filter *src = gf_fs_load_source(fs, filename, NULL, NULL, &e);
                (void) src;
                GF_Filter *insp = gf_fs_load_filter(fs, "inspect:deep:analyze=bs", &e);
                (void) insp;
                gf_fs_run(fs);
                gf_fs_del(fs);
            }
            unlink(filename);
        }
    }

    return 0;
}