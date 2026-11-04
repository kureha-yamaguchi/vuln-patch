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
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

static iv_obj_t *createCodec() {
    IV_API_CALL_STATUS_T ret;
    ih264d_create_ip_t create_ip{};
    ih264d_create_op_t create_op{};
    void *fxns = (void *) &ivd_api_function;
    iv_obj_t *codec = nullptr;

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    ret = ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return nullptr;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    codec->pv_fxns = fxns;
    codec->u4_size = sizeof(iv_obj_t);
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    ivd_delete_ip_t del_ip{};
    ivd_delete_op_t del_op{};
    del_ip.e_cmd = IVD_CMD_DELETE;
    del_ip.u4_size = sizeof(ivd_delete_ip_t);
    del_op.u4_size = sizeof(ivd_delete_op_t);
    ivd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

static void setCores(iv_obj_t *codec, UWORD32 numCores) {
    ivd_ctl_set_config_ip_t ctl_ip{};
    ivd_ctl_set_config_op_t ctl_op{};
    /* Use the generic SET_PARAMS control to switch to full decode mode */
    ctl_ip.u4_disp_wd = 0;
    ctl_ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ctl_ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ctl_ip.e_vid_dec_mode = IVD_DECODE_FRAME;
    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ctl_ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ctl_ip, (void *) &ctl_op);
    (void) numCores;
}

static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ctl_ip{};
    ivd_ctl_reset_op_t ctl_op{};
    ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);
    /* Drive the free-dynamic-bufs path: isvcd_ctl -> isvcd_reset ->
     * isvcd_init_decoder -> isvcd_free_dynamic_bufs. This is the root-cause
     * free site. Exercising it between decode calls stresses the stale
     * reference/pred buffer assumption. */
    ivd_api_function(codec, (void *) &ctl_ip, (void *) &ctl_op);
}

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const int kMaxNumDecodeCalls = 100;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    iv_obj_t *codec = createCodec();
    if (!codec) {
        return 0;
    }

    setCores(codec, 1);

    /* Allocate output buffers large enough for typical frames. */
    ivd_out_bufdesc_t out_buf{};
    const UWORD32 kBufSize = 1920 * 1088;
    out_buf.u4_num_bufs = 3;
    for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
        out_buf.u4_min_out_buf_size[i] = kBufSize;
        out_buf.pu1_bufs[i] = (UWORD8 *) malloc(kBufSize);
        if (!out_buf.pu1_bufs[i]) {
            for (UWORD32 j = 0; j < i; j++) free(out_buf.pu1_bufs[j]);
            deleteCodec(codec);
            return 0;
        }
    }

    /* reset_period controls how often we inject a reset between decode calls,
     * exercising the free-dynamic-bufs path (root-cause free site). Carved
     * from the fuzz input; give the whole range. */
    uint8_t reset_period = data[OFFSET_TGT_LAYER];

    /* Keep the reference harness byte-to-API mapping: feed (data, size)
     * wholesale as the stream buffer, no prefix consumed, no re-encoding. */
    const uint8_t *stream = data;
    size_t remaining = size;
    int call = 0;

    while (remaining > 0 && call < kMaxNumDecodeCalls) {
        ivd_video_decode_ip_t dec_ip{};
        ivd_video_decode_op_t dec_op{};

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = call;
        dec_ip.pv_stream_buffer = (void *) stream;
        dec_ip.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = out_buf;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        /* On a resolution change, reset and feed the same bytes again -
         * this is the realloc+free path that strands stale pred pointers. */
        if (IVD_RES_CHANGED == (dec_op.u4_error_code & 0xFF)) {
            resetCodec(codec);
            setCores(codec, 1);
            dec_op.u4_size = sizeof(ivd_video_decode_op_t);
            ret = ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        UWORD32 consumed = dec_op.u4_num_bytes_consumed;
        if (consumed == 0) {
            consumed = 4;
        }
        if (consumed > remaining) {
            consumed = (UWORD32) remaining;
        }

        stream += consumed;
        remaining -= consumed;
        call++;

        /* Inject a reset mid-stream on a schedule derived from the input.
         * This frees the dynamic buffers while the decoder still holds
         * references into them from the prior decode, then we continue
         * decoding the next chunk -> the root-cause condition. */
        if (reset_period != 0 && (call % (int) (reset_period % 8 + 1)) == 0) {
            resetCodec(codec);
            setCores(codec, 1);
        }

        (void) ret;
    }

    for (UWORD32 i = 0; i < out_buf.u4_num_bufs; i++) {
        free(out_buf.pu1_bufs[i]);
    }
    deleteCodec(codec);
    return 0;
}