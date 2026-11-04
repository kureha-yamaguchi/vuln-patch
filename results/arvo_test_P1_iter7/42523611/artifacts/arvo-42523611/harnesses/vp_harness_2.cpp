/******************************************************************************
 * Sibling-bug harness (H3): isvcd_parse_inter_slice_data_cavlc_enh_lyr
 *
 * Root cause under probe: the SVC decode path assumes the decoder's dynamic
 * buffers (reference-picture / prediction buffers) stay live across a slice
 * decode, but an IVD_CMD_VIDEO_CTL reset frees them while downstream motion
 * compensation still dereferences the stale pointers (use-after-free in
 * ih264_inter_pred_luma_vert_ssse3 reached through ih264d_motion_compensate_mp).
 *
 * This harness drives the SAME public API as svc_dec_fuzzer.cpp (so the recorded
 * PoC remains a valid seed), but interleaves IVD_CMD_VIDEO_CTL reset commands
 * with repeated IVD_CMD_VIDEO_DECODE calls on the same stream so that a
 * reset-during/between-decode frees the dynamic buffers while state still points
 * into them. The CAVLC enhancement-layer path (H3) is a sibling caller of
 * isvcd_decode_recon_tfr_nmb_non_base_lyr -> p_motion_compensate reaching the
 * same filter; it is selected by the PPS entropy_coding_mode_flag in the stream,
 * which the fuzzer owns via the raw bytes.
 *****************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <memory>

#include "ih264_typedefs.h"
#include "ithread.h"
#include "iv.h"
#include "ivd.h"

#include "ih264d.h"
#include "isvcd.h"

#define ivd_api_function isvcd_api_function

/* ---- aligned alloc/free, same as reference harness ---- */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}
static void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

static const IV_COLOR_FORMAT_T kColorFormat = IV_YUV_420P;

/* ---------------------------------------------------------------------- */
static iv_obj_t *createCodec() {
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = kColorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) return NULL;

    codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *)&ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    ivd_delete_ip_t del_ip;
    ivd_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(ivd_delete_ip_t);
    del_op.u4_size = sizeof(ivd_delete_op_t);
    ivd_api_function(codec, (void *)&del_ip, (void *)&del_op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t ctl_ip;
    isvcd_ctl_set_config_op_t ctl_op;
    memset(&ctl_ip, 0, sizeof(ctl_ip));
    memset(&ctl_op, 0, sizeof(ctl_op));

    ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

    ivd_api_function(codec, (void *)&ctl_ip, (void *)&ctl_op);
}

/* Issue the RESET control command -- this is the operation that drives
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> isvcd_free_dynamic_bufs,
 * freeing the dynamic buffers under probe. */
static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t reset_ip;
    ivd_ctl_reset_op_t reset_op;
    memset(&reset_ip, 0, sizeof(reset_ip));
    memset(&reset_op, 0, sizeof(reset_op));
    reset_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    reset_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    reset_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    reset_op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *)&reset_ip, (void *)&reset_op);
}

static void setCores(iv_obj_t *codec, UWORD32 numCores) {
    isvcd_ctl_set_num_cores_ip_t ip;
    isvcd_ctl_set_num_cores_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setTgtLayer(iv_obj_t *codec, UWORD32 tgtLayer) {
    isvcd_set_target_layer_ip_t ip;
    isvcd_set_target_layer_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u4_tgt_lyr_id = tgtLayer;
    ip.u4_tgt_quality_id = 0;
    ip.u4_tgt_dependency_id = tgtLayer;
    ip.u4_tgt_temp_id = 0;
    ip.u4_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* Output frame allocation state */
struct FrameBufs {
    ivd_out_bufdesc_t out;
    uint32_t w;
    uint32_t h;
};

static void freeFrame(FrameBufs *fb) {
    for (uint32_t i = 0; i < fb->out.u4_num_bufs; i++) {
        if (fb->out.pu1_bufs[i]) {
            free(fb->out.pu1_bufs[i]);
            fb->out.pu1_bufs[i] = NULL;
        }
    }
}

static void allocFrame(iv_obj_t *codec, FrameBufs *fb) {
    freeFrame(fb);
    memset(&fb->out, 0, sizeof(fb->out));

    isvcd_ctl_getbufinfo_ip_t ip;
    isvcd_ctl_getbufinfo_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(isvcd_ctl_getbufinfo_ip_t);
    op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(isvcd_ctl_getbufinfo_op_t);

    if (IV_SUCCESS !=
        ivd_api_function(codec, (void *)&ip, (void *)&op)) {
        return;
    }

    fb->out.u4_num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
    if (fb->out.u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
        fb->out.u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
    for (uint32_t i = 0; i < fb->out.u4_num_bufs; i++) {
        uint32_t sz = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        if (sz == 0) sz = 1;
        fb->out.u4_min_out_buf_size[i] = sz;
        fb->out.pu1_bufs[i] = (UWORD8 *)malloc(sz);
        if (!fb->out.pu1_bufs[i]) {
            fb->out.pu1_bufs[i] = (UWORD8 *)malloc(1);
            fb->out.u4_min_out_buf_size[i] = 1;
        }
    }
}

/* ---------------------------------------------------------------------- */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* Carve a few control bytes off the front without disturbing the main
     * payload that the PoC seed expects to be fed verbatim. We hand the FULL
     * (data, size) buffer to the decode API (same mapping as the reference
     * harness), and only *read* the leading bytes to pick the reset schedule
     * and cfg -- exactly where fuzzer mutations should steer the UAF. */
    const uint8_t ctl0 = data[0];
    const uint8_t ctl1 = data[1];
    const uint8_t ctl2 = data[2];
    const uint8_t ctl3 = data[3];

    /* Whole input, exactly as the reference harness feeds the decoder. */
    const uint8_t *stream = data;
    size_t stream_size = size;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    /* FRAME mode so we actually run motion compensation (reach the filter). */
    setParams(codec, IVD_DECODE_FRAME);
    setCores(codec, (ctl1 & 0x3) + 1);
    setTgtLayer(codec, ctl2 & 0x1);

    FrameBufs fb;
    memset(&fb, 0, sizeof(fb));
    fb.w = 0;
    fb.h = 0;

    /* Decide a reset schedule from the fuzz bytes. We want resets interleaved
     * with decodes so dynamic buffers are freed while decode state is live:
     * - reset_before: free+realloc before the first decode call
     * - reset_mid_mask: which of the repeated decode iterations to precede
     *   with a reset (frees buffers that the prior decode populated/pointed
     *   into, so the next decode of the same stream drives MC through stale
     *   references). */
    const int reset_before = (ctl0 & 0x1);
    const uint8_t reset_mid_mask = ctl3;
    const int kDecodeIters = 6;

    if (reset_before) {
        resetCodec(codec);
        /* After reset the decoder resizes to default; reconfigure mode. */
        setParams(codec, IVD_DECODE_FRAME);
    }

    size_t offset = 0;
    for (int iter = 0; iter < kDecodeIters; iter++) {
        /* Interleave a reset mid-stream, keyed by the fuzzer's bytes.
         * This is the controlled event that frees the dynamic buffers. */
        if (iter > 0 && (reset_mid_mask & (1u << (iter - 1)))) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
        }

        if (offset >= stream_size) offset = 0;

        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = iter;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *)(stream + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes =
            (UWORD32)(stream_size - offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        if (fb.out.u4_num_bufs > 0) {
            dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = fb.out;
        }

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *)&dec_ip, (void *)&dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        /* Resolution change: reset+reconfigure then retry, matching the
         * reference harness's behaviour -- this is the realloc-vs-stale-
         * pointer window the root cause lives in. */
        if (IVD_RES_CHANGED == (err & 0xFF)) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            allocFrame(codec, &fb);
            continue;
        }

        /* When pic dimensions become known, (re)allocate output buffers so
         * decode can proceed to the recon/MC stage on later iterations. */
        UWORD32 pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        UWORD32 ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (fb.w != pw || fb.h != ph)) {
            fb.w = std::min(pw, (UWORD32)4096);
            fb.h = std::min(ph, (UWORD32)4096);
            allocFrame(codec, &fb);
        }

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        offset += consumed;

        (void)ret;
    }

    freeFrame(&fb);
    deleteCodec(codec);
    return 0;
}