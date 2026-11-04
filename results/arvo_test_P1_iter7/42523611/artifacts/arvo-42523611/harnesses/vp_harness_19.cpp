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

/* Minimal supported-format table to vary options from fuzz bytes */
static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static iv_obj_t *createCodec(IV_COLOR_FORMAT_T colorFormat, size_t numCores) {
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip;
    isvcd_create_op_t create_op;
    memset(&create_ip, 0, sizeof(create_ip));
    memset(&create_op, 0, sizeof(create_op));

    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return NULL;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *) &ivd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    ivd_video_ctl_delete_ip_t del_ip;
    ivd_video_ctl_delete_op_t del_op;
    memset(&del_ip, 0, sizeof(del_ip));
    memset(&del_op, 0, sizeof(del_op));
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(del_ip);
    del_op.u4_size = sizeof(del_op);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

static void setCores(iv_obj_t *codec, size_t numCores) {
    isvcd_ctl_set_num_cores_ip_t ip;
    isvcd_ctl_set_num_cores_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = (UWORD32) numCores;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* ROUTE-OPENING CALL: issue a reset (IVD_CMD_VIDEO_CTL / IVD_CMD_CTL_RESET).
 * This drives isvcd_ctl -> isvcd_reset -> isvcd_init_decoder ->
 * isvcd_free_dynamic_bufs, which is exactly the free side of the root-cause
 * use-after-free. No accepted harness calls this reset path. */
static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip;
    ivd_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ivd_ctl_set_config_ip_t ip;
    ivd_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = mode;
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.u4_size = sizeof(ip);
    op.u4_size = sizeof(op);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] %
                      (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
    size_t numCores = (data[OFFSET_NUM_CORES] & 0x3) + 1;

    /* fuzzer-controlled reset period: how often we inject a reset between
     * decode calls, exercising the free/realloc vs stale-pointer race */
    uint8_t reset_period = data[OFFSET_TGT_LAYER];

    iv_obj_t *codec = createCodec(colorFormat, numCores);
    if (!codec) {
        return 0;
    }

    setCores(codec, numCores);
    setParams(codec, IVD_DECODE_FRAME);

    /* Allocate output buffers matching an initial geometry guess. The library
     * owns reallocation on resolution change; we only provide display buffers. */
    static const UWORD32 kMaxW = 1920, kMaxH = 1088;
    ivd_out_bufdesc_t out_buf;
    memset(&out_buf, 0, sizeof(out_buf));
    out_buf.u4_num_bufs = 3;
    for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
        size_t sz = (i == 0) ? (kMaxW * kMaxH) : (kMaxW * kMaxH) / 4;
        out_buf.u4_min_out_buf_size[i] = (UWORD32) sz;
        out_buf.pu1_bufs[i] = (UWORD8 *) malloc(sz);
        if (!out_buf.pu1_bufs[i]) {
            for (UWORD32 j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
            deleteCodec(codec);
            return 0;
        }
    }

    const uint8_t *buf = data;
    size_t remaining = size;
    const int kMaxDecodeCalls = 100;
    int call = 0;

    while (remaining > 0 && call < kMaxDecodeCalls) {
        /* EXPLORE: inject a reset between decode calls. This frees the dynamic
         * buffers (isvcd_free_dynamic_bufs) while downstream state may still
         * point into them -> drives the root-cause use-after-free path from a
         * route no accepted harness takes. Fuzzer controls when via bytes. */
        if (reset_period && (call % ((reset_period & 0x7) + 1)) == 0 && call > 0) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
        }

        /* ANCHOR: feed the (sub)stream to the decode API exactly as the
         * reference harness does: whole remaining bytes, no length prefix,
         * no re-encoding. */
        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = call;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) buf;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out_buf;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        UWORD32 err = dec_op.s_ivd_video_decode_op_t.u4_error_code;

        /* On resolution change: reset then re-feed the same data (mirrors the
         * reference harness's reset-and-retry, which is the realloc trigger for
         * the root cause). */
        if (IVD_RES_CHANGED == (err & 0xFF)) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            dec_op.s_ivd_video_decode_op_t.u4_size =
                sizeof(isvcd_video_decode_op_t);
            ret = ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = (UWORD32) remaining;

        buf += consumed;
        remaining -= consumed;
        call++;
        (void) ret;
    }

    for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
        free(out_buf.pu1_bufs[i]);
    }

    deleteCodec(codec);
    return 0;
}