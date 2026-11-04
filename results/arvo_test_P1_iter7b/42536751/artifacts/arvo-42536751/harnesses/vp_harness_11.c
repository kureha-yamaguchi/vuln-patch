#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H5 route: drive fuzz-controlled HEVC NALU bytes (SPS + slice with attacker RPS
 * counts) through the CENC decrypt path so that cenc_get_clear_bytes()
 * (src/filters/encrypt_cenc_isma.c) becomes the caller that runs
 * gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list. This is a different public
 * entry point / option set into the same unbounded-RPS region than the
 * inspect:analyze path the earlier harnesses used.
 *
 * We feed a raw .hvc / Annex-B style HEVC elementary stream to a filter session
 * that reframes (nalu reframer), imports to ISOBMFF, CENC-encrypts, and then
 * decrypts, exercising the crypto/decrypt-side NAL scanning. The reframe_nalu
 * and cenc filters both run gf_hevc_parse_nalu_bs with the shared HEVCState.
 *
 * The whole range of RPS/ref-idx fields is left under fuzzer control: we never
 * clamp num_negative_pics / num_positive_pics / num_ref_idx_* -- those come
 * straight from the fuzzed bytes spliced into the elementary stream.
 */

static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        gf_log_set_tool_level(GF_LOG_ALL, GF_LOG_QUIET);
        g_init = 1;
    }
}

/* Minimal CENC config DRM file content that the cecrypt filter understands:
   a GPACCEN XML file describing full-sample / subsample AES-CTR encryption.
   This makes the session take the CENC encrypt branch, which then feeds the
   decrypt branch; cenc_get_clear_bytes runs during subsample scanning. */
static const char *CENC_DRM_XML =
"<GPACDRM type=\"CENC AES-CTR\">\n"
" <CrypTrack trackID=\"1\" IsEncrypted=\"1\" IV_size=\"16\" first_IV=\"0x00000000000000000000000000000000\"\n"
"  saiSavedBox=\"senc\" keyRoll=\"0\">\n"
"  <key KID=\"0x00000000000000000000000000000001\" value=\"0x000102030405060708090a0b0c0d0e0f\"/>\n"
" </CrypTrack>\n"
"</GPACDRM>\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    GF_Err e;
    char es_name[256];
    char drm_name[256];
    char mp4_name[256];
    char enc_name[256];
    char dec_name[256];

    if (size < 8) return 0;

    ensure_init();

    int pid = (int) getpid();
    sprintf(es_name,  "/tmp/lf_es_%d.hvc", pid);
    sprintf(drm_name, "/tmp/lf_drm_%d.xml", pid);
    sprintf(mp4_name, "/tmp/lf_in_%d.mp4", pid);
    sprintf(enc_name, "/tmp/lf_enc_%d.mp4", pid);
    sprintf(dec_name, "/tmp/lf_dec_%d.mp4", pid);

    /*
     * Build an Annex-B HEVC elementary stream. We emit start codes and let the
     * fuzzer own the NALU payloads, so the SPS RPS counts and the slice header
     * ref-idx counts are fully fuzzer-controlled. We prepend a canonical
     * start code so the reframer recognizes it as HEVC Annex-B, then splice the
     * raw fuzz bytes which themselves may contain further 00 00 01 start codes
     * (the recorded PoC and its mutations carry these).
     *
     * We do NOT re-encode: the fuzz bytes go into the stream verbatim after the
     * leading start code, preserving the PoC's bytes-to-NALU mapping so the seed
     * remains meaningful.
     */
    {
        FILE *fp = fopen(es_name, "wb");
        if (!fp) return 0;
        /* leading HEVC Annex-B start code */
        static const uint8_t sc[4] = {0x00,0x00,0x00,0x01};
        fwrite(sc, 1, 4, fp);
        fwrite(data, 1, size, fp);
        fclose(fp);
    }

    /* write DRM config */
    {
        FILE *fp = fopen(drm_name, "wb");
        if (!fp) { unlink(es_name); return 0; }
        fwrite(CENC_DRM_XML, 1, strlen(CENC_DRM_XML), fp);
        fclose(fp);
    }

    /*
     * Session 1: import the HEVC ES into ISOBMFF.
     * src (nalu reframer) -> mp4 muxer -> file
     * This already drives naludmx_parse_nal_hevc -> gf_hevc_parse_nalu_bs with
     * the fuzzed RPS, but under the mux/import route (distinct from inspect).
     */
    {
        char srcarg[512];
        char dstarg[512];
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (!fs) goto cleanup;

        sprintf(srcarg, "%s", es_name);
        sprintf(dstarg, "%s", mp4_name);

        GF_Filter *src = gf_fs_load_source(fs, srcarg, NULL, NULL, &e);
        GF_Filter *dst = NULL;
        if (src)
            dst = gf_fs_load_destination(fs, dstarg, NULL, NULL, &e);
        if (src && dst)
            gf_fs_run(fs);
        gf_fs_del(fs);
        if (!src || !dst) goto cleanup;
    }

    /*
     * Session 2: CENC-encrypt the ISOBMFF, producing senc/saiz boxes.
     * src (mp4) -> cecrypt:cfile=<drm> -> mp4 dst
     * The encrypt filter scans NAL units via gf_hevc_parse_nalu_bs when it
     * computes clear-byte ranges for subsample encryption.
     */
    {
        char cryptarg[600];
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (!fs) goto cleanup;

        GF_Filter *src = gf_fs_load_source(fs, mp4_name, NULL, NULL, &e);
        GF_Filter *crypt = NULL;
        GF_Filter *dst = NULL;

        sprintf(cryptarg, "cecrypt:cfile=%s", drm_name);
        if (src)
            crypt = gf_fs_load_filter(fs, cryptarg, &e);
        if (src && crypt)
            dst = gf_fs_load_destination(fs, enc_name, NULL, NULL, &e);
        if (src && crypt && dst)
            gf_fs_run(fs);
        gf_fs_del(fs);
    }

    /*
     * Session 3: DECRYPT the CENC file.
     * src (mp4, with cenc boxes) -> cdcrypt:cfile=<drm> -> mp4 dst
     * The decrypt filter's cenc_get_clear_bytes() scans each NAL via
     * gf_hevc_parse_nalu_bs -> gf_hevc_compute_ref_list with the shared
     * HEVCState, re-entering the unbounded RPS/ref-list computation along a
     * route no accepted harness has walked.
     */
    {
        char cryptarg[600];
        GF_FilterSession *fs = gf_fs_new_defaults(0);
        if (!fs) goto cleanup;

        GF_Filter *src = gf_fs_load_source(fs, enc_name, NULL, NULL, &e);
        GF_Filter *decr = NULL;
        GF_Filter *dst = NULL;

        sprintf(cryptarg, "cdcrypt:cfile=%s", drm_name);
        if (src)
            decr = gf_fs_load_filter(fs, cryptarg, &e);
        if (src && decr)
            dst = gf_fs_load_destination(fs, dec_name, NULL, NULL, &e);
        if (src && decr && dst)
            gf_fs_run(fs);
        gf_fs_del(fs);
    }

cleanup:
    unlink(es_name);
    unlink(drm_name);
    unlink(mp4_name);
    unlink(enc_name);
    unlink(dec_name);
    return 0;
}