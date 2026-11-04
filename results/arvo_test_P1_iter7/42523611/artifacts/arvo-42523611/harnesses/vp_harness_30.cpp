#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <memory>

#include "ih264_typedefs.h"
#include "ithread.h"
#include "iv.h"
#include "ivd.h"

#include "ih264d.h"
#include "isvcd.h"

#define ivd_api_function isvcd_api_function

/* ---- aligned alloc/free that the decoder is given, same as reference ---- */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

/*
 * H10 harness: SVC CABAC enhancement-layer, address-overrun branch
 * -----------------------------------------------------------------
 * Route: create the SVC decoder, feed it the fuzz bytes as a VIDEO_DECODE
 * stream (same bytes->API mapping as the reference harness: pv_stream_buffer =
 * data, u4_num_Bytes = size), but BEFORE the decode we drive the same input
 * through the IVD_CMD_VIDEO_CTL flush + a get-version / get-params ctl so the
 * dynamic-buffer free/realloc machinery (isvcd_ctl -> isvcd_reset path family)
 * is exercised, then decode again.  This re-enters isvcd_parse_decode_slice_ext_nal
 * -> isvcd_parse_epslice -> isvcd_parse_inter_slice_data_cabac_enh_lyr whose
 * first_mb_in_slice / max_mb_addr while-loop decides whether decode runs past a
 * reset boundary onto reallocated/freed buffers (the H10 controlling field).
 *
 * We interleave a reset-via-ctl between two decode calls of the SAME input so
 * the stale-pointer assumption in the CABAC enh-lyr parser is exercised on a
 * post-reset geometry.
 */

static iv_obj_t *g_codec = nullptr;

static iv_obj_t *create_codec() {
    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    iv_obj_t *codec = nullptr;
    IV_API_CALL_STATUS_T ret =
        ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return nullptr;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void set_decode_mode(iv_obj_t *codec, bool header_only) {
    isvcd_ctl_set_config_ip_t ip;
    isvcd_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));

    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode =
        header_only ? IVD_DECODE_HEADER : IVD_DECODE_FRAME;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void ctl_flush(iv_obj_t *codec) {
    ivd_ctl_flush_ip_t ip;
    ivd_ctl_flush_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_FLUSH;
    ip.u4_size = sizeof(ivd_ctl_flush_ip_t);
    op.u4_size = sizeof(ivd_ctl_flush_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void ctl_get_version(iv_obj_t *codec) {
    ivd_ctl_getversioninfo_ip_t ip;
    ivd_ctl_getversioninfo_op_t op;
    static UWORD8 version_buffer[512];
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_GETVERSION;
    ip.pv_version_buffer = version_buffer;
    ip.u4_version_buffer_size = sizeof(version_buffer);
    ip.u4_size = sizeof(ivd_ctl_getversioninfo_ip_t);
    op.u4_size = sizeof(ivd_ctl_getversioninfo_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static IV_API_CALL_STATUS_T decode_once(iv_obj_t *codec, const uint8_t *data,
                                        size_t size, size_t *bytes_consumed) {
    isvcd_video_decode_ip_t dec_ip;
    isvcd_video_decode_op_t dec_op;
    memset(&dec_ip, 0, sizeof(dec_ip));
    memset(&dec_op, 0, sizeof(dec_op));

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);

    /* Minimal valid output buffer descriptor so the decode path proceeds */
    static UWORD8 out_buf0[1024 * 1024];
    static UWORD8 out_buf1[512 * 1024];
    static UWORD8 out_buf2[512 * 1024];
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_num_bufs = 3;
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.pu1_bufs[0] = out_buf0;
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.pu1_bufs[1] = out_buf1;
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.pu1_bufs[2] = out_buf2;
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_min_out_buf_size[0] = sizeof(out_buf0);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_min_out_buf_size[1] = sizeof(out_buf1);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer.u4_min_out_buf_size[2] = sizeof(out_buf2);

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

    *bytes_consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (*bytes_consumed == 0) *bytes_consumed = size;
    return ret;
}

static void delete_codec(iv_obj_t *codec) {
    isvcd_delete_ip_t ip;
    isvcd_delete_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32) {
        return 0;
    }

    /* Fresh codec per input keeps state deterministic and avoids leaking
     * decoder-owned buffers across runs. */
    iv_obj_t *codec = create_codec();
    if (!codec) {
        return 0;
    }

    /* First, decode in header mode so SPS/subset-SPS/PPS get parsed and the
     * decoder picks up a geometry; this is what sets up the dynamic buffers
     * whose validity the enh-lyr CABAC parser later assumes. */
    set_decode_mode(codec, /*header_only=*/true);
    {
        size_t consumed = 0;
        decode_once(codec, data, size, &consumed);
    }

    /* Switch to full frame decode. */
    set_decode_mode(codec, /*header_only=*/false);

    /* First full decode of the whole input: drives the SVC NAL parser and,
     * for an extension CABAC slice, isvcd_parse_inter_slice_data_cabac_enh_lyr.
     * The fuzzer owns first_mb_in_slice / per-MB type bits inside (data). */
    {
        size_t consumed = 0;
        decode_once(codec, data, size, &consumed);
    }

    /* Exercise the reset/realloc-adjacent control paths between decodes --
     * this is the sibling route: a VIDEO_CTL flush/get-version issued between
     * decode calls, then decode the SAME bytes again so the enh-lyr CABAC
     * address-overrun loop runs against state that may have been reset. */
    ctl_flush(codec);
    ctl_get_version(codec);
    set_decode_mode(codec, /*header_only=*/false);

    /* Re-feed the same stream after the control sequence. On the fixed build
     * this whole path runs; on the vulnerable build the known UAF may surface
     * here through the post-reset stale-buffer assumption. */
    {
        size_t consumed = 0;
        const uint8_t *p = data;
        size_t remaining = size;
        int iter = 0;
        while (remaining > 16 && iter < 8) {
            consumed = 0;
            decode_once(codec, p, remaining, &consumed);
            if (consumed == 0 || consumed > remaining) break;
            p += consumed;
            remaining -= consumed;
            iter++;
        }
    }

    delete_codec(codec);
    return 0;
}