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

static iv_obj_t *createDecoder() {
    iv_obj_t *codec = NULL;

    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return NULL;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if (codec) {
        codec->pv_fxns = (void *) &isvcd_api_function;
        codec->u4_size = sizeof(iv_obj_t);
    }
    return codec;
}

static void deleteDecoder(iv_obj_t *codec) {
    isvcd_delete_ip_t del_ip{};
    isvcd_delete_op_t del_op{};
    del_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    del_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    del_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(codec, (void *) &del_ip, (void *) &del_op);
}

static void setNumCores(iv_obj_t *codec, UWORD32 numCores) {
    isvcd_num_cores_ip_t ip{};
    isvcd_num_cores_op_t op{};
    ip.s_ivd_ctl_set_num_cores_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_num_cores_ip_t.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.s_ivd_ctl_set_num_cores_ip_t.u4_num_cores = numCores;
    ip.s_ivd_ctl_set_num_cores_ip_t.u4_size = sizeof(isvcd_num_cores_ip_t);
    op.s_ivd_ctl_set_num_cores_op_t.u4_size = sizeof(isvcd_num_cores_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t ip{};
    isvcd_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

/* This exercises the reset path: isvcd_ctl -> isvcd_reset ->
 * isvcd_init_decoder -> isvcd_free_dynamic_bufs. This is the NEW route not
 * exercised by the accepted harness. */
static void resetDecoder(iv_obj_t *codec) {
    isvcd_ctl_reset_ip_t ip{};
    isvcd_ctl_reset_op_t op{};
    ip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
    op.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setTargetLayer(iv_obj_t *codec, UWORD32 tgt_lyr_id,
                           UWORD32 tgt_qlt_id, UWORD32 tgt_tmp_id,
                           UWORD32 tgt_prt_id) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u4_tgt_lyr_id = tgt_lyr_id;
    ip.u4_tgt_qlt_id = tgt_qlt_id;
    ip.u4_tgt_temp_id = tgt_tmp_id;
    ip.u4_tgt_priority_id = tgt_prt_id;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const int kMaxNumDecodeCalls = 100;
static const int kMaxCores = 4;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    size_t numCores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;
    uint8_t reset_period = data[OFFSET_TGT_LAYER];
    uint32_t tgt_layer = data[OFFSET_ARCH] % 3;

    iv_obj_t *codec = createDecoder();
    if (!codec) {
        return 0;
    }

    setNumCores(codec, (UWORD32) numCores);
    setParams(codec, IVD_DECODE_FRAME);
    setTargetLayer(codec, tgt_layer, 0, 0, 0);

    /* allocate an output buffer set */
    ivd_out_bufdesc_t outBufs;
    memset(&outBufs, 0, sizeof(outBufs));
    {
        /* Query buffer requirements */
        isvcd_ctl_getbufinfo_ip_t ip{};
        isvcd_ctl_getbufinfo_op_t op{};
        ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
        ip.s_ivd_ctl_getbufinfo_ip_t.u4_size =
            sizeof(isvcd_ctl_getbufinfo_ip_t);
        op.s_ivd_ctl_getbufinfo_op_t.u4_size =
            sizeof(isvcd_ctl_getbufinfo_op_t);
        isvcd_api_function(codec, (void *) &ip, (void *) &op);

        UWORD32 num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
        if (num_bufs == 0 || num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS) {
            num_bufs = 3;
        }
        outBufs.u4_num_bufs = num_bufs;
        for (UWORD32 c = 0; c < IVD_VIDDEC_MAX_IO_BUFFERS; c++) {
            UWORD32 minsz =
                op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[c];
            if (minsz == 0) minsz = 1 << 20;
            outBufs.u4_min_out_buf_size[c] = minsz;
            outBufs.pu1_bufs[c] = (UWORD8 *) malloc(minsz);
            if (!outBufs.pu1_bufs[c]) {
                outBufs.pu1_bufs[c] = (UWORD8 *) malloc(1);
                outBufs.u4_min_out_buf_size[c] = 1;
            }
        }
    }

    const uint8_t *stream = data;
    size_t stream_size = size;

    size_t offset = 0;
    int call = 0;
    while (offset < stream_size && call < kMaxNumDecodeCalls) {
        /* The reset path (NEW route) is driven between decode calls; it frees
         * and reallocates dynamic buffers while downstream state may still
         * reference them -- the root-cause machinery under test. */
        if (reset_period != 0 && call != 0 &&
            (call % (int) ((reset_period & 0x7) + 1)) == 0) {
            resetDecoder(codec);
            setParams(codec, IVD_DECODE_FRAME);
        }

        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = call;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *) (stream + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = stream_size - offset;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufs;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        /* On resolution change, reset and feed the same data again -- the
         * reset-realloc then reuse sequence that the root cause describes. */
        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            resetDecoder(codec);
            setParams(codec, IVD_DECODE_FRAME);
            ret = isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        size_t consumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        offset += consumed;
        call++;
        (void) ret;
    }

    for (UWORD32 c = 0; c < IVD_VIDDEC_MAX_IO_BUFFERS; c++) {
        if (outBufs.pu1_bufs[c]) free(outBufs.pu1_bufs[c]);
    }

    deleteDecoder(codec);
    return 0;
}