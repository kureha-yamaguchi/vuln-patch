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
    (void)ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) return NULL;
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

static iv_obj_t *createCodec(IV_COLOR_FORMAT_T colorFormat) {
    iv_obj_t *codec = NULL;
    ih264d_create_ip_t create_ip{};
    ih264d_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = colorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) return NULL;

    codec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    codec->pv_fxns = (void *)&ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    ih264d_delete_ip_t delete_ip{};
    ih264d_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
    ivd_api_function(codec, (void *)&delete_ip, (void *)&delete_op);
}

static void setNumCores(iv_obj_t *codec, UWORD32 numCores) {
    ih264d_ctl_set_num_cores_ip_t ip{};
    ih264d_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(ih264d_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(ih264d_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    ih264d_ctl_set_config_ip_t ip{};
    ih264d_ctl_set_config_op_t op{};
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

/* New route: issue a RESET control before/after decoding. This drives
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder, exercising the
 * dynamic-buffer free/re-init path that is the root cause of the UAF. */
static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setTgtLayer(iv_obj_t *codec, UWORD8 tgtLayer) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = tgtLayer;
    ip.u1_tgt_quality_id = 0;
    ip.u1_tgt_temp_id = tgtLayer;
    ip.u1_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

static void setArchitecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    ih264d_ctl_set_processor_ip_t ip{};
    ih264d_ctl_set_processor_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
    op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *)&ip, (void *)&op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    IV_COLOR_FORMAT_T colorFormat =
        kColorFormats[data[OFFSET_COLOR_FORMAT] % 3];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    UWORD8 tgtLayer = data[OFFSET_TGT_LAYER] % 3;

    iv_obj_t *codec = createCodec(colorFormat);
    if (!codec) return 0;

    setNumCores(codec, (UWORD32)numCores);
    setArchitecture(codec, ARCH_X86_SSSE3);
    setParams(codec, IVD_DECODE_FRAME);

    /* New route: SVC target-layer control + reset path before decoding,
     * exercising isvcd_ctl / isvcd_reset / isvcd_init_decoder dynamic buf
     * free+realloc that underlies the UAF. */
    setTgtLayer(codec, tgtLayer);
    resetCodec(codec);
    setParams(codec, IVD_DECODE_FRAME);

    /* Output buffer handling (matches reference harness mapping) */
    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    uint32_t width = 1920, height = 1088;
    const uint32_t kMaxDim = 10240;

    auto allocFrame = [&](uint32_t w, uint32_t h) {
        for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
            if (outBufHandle.pu1_bufs[i]) free(outBufHandle.pu1_bufs[i]);
            outBufHandle.pu1_bufs[i] = NULL;
        }
        size_t sizeY = (size_t)w * h;
        size_t sizeUV = sizeY >> 2;
        switch (colorFormat) {
            case IV_YUV_420SP_UV:
            case IV_YUV_420SP_VU:
                outBufHandle.u4_num_bufs = 2;
                outBufHandle.u4_min_out_buf_size[0] = sizeY;
                outBufHandle.u4_min_out_buf_size[1] = sizeUV << 1;
                outBufHandle.pu1_bufs[0] = (UWORD8 *)malloc(sizeY);
                outBufHandle.pu1_bufs[1] = (UWORD8 *)malloc(sizeUV << 1);
                break;
            default:
                outBufHandle.u4_num_bufs = 3;
                outBufHandle.u4_min_out_buf_size[0] = sizeY;
                outBufHandle.u4_min_out_buf_size[1] = sizeUV;
                outBufHandle.u4_min_out_buf_size[2] = sizeUV;
                outBufHandle.pu1_bufs[0] = (UWORD8 *)malloc(sizeY);
                outBufHandle.pu1_bufs[1] = (UWORD8 *)malloc(sizeUV);
                outBufHandle.pu1_bufs[2] = (UWORD8 *)malloc(sizeUV);
                break;
        }
    };

    allocFrame(width, height);

    const uint8_t *buf = data;
    size_t remaining = size;
    int numDecodeCalls = 0;
    const int kMaxDecodeCalls = 100;

    while (remaining > 0 && numDecodeCalls < kMaxDecodeCalls) {
        numDecodeCalls++;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ivd_video_decode_ip_t *dec_ip = &ip.s_ivd_video_decode_ip_t;
        ivd_video_decode_op_t *dec_op = &op.s_ivd_video_decode_op_t;

        dec_ip->e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip->u4_ts = 0;
        dec_ip->pv_stream_buffer = (void *)buf;
        dec_ip->u4_num_Bytes = remaining;
        dec_ip->u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip->s_out_buffer = outBufHandle;
        dec_op->u4_size = sizeof(ivd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *)&ip, (void *)&op);

        if (IVD_RES_CHANGED == (dec_op->u4_error_code & 0xFF)) {
            resetCodec(codec);
            ret = ivd_api_function(codec, (void *)&ip, (void *)&op);
        }
        (void)ret;

        size_t bytesConsumed = dec_op->u4_num_bytes_consumed;
        if (bytesConsumed == 0) bytesConsumed = 4;
        if (bytesConsumed > remaining) bytesConsumed = remaining;

        if (dec_op->u4_pic_wd && dec_op->u4_pic_ht &&
            (width != dec_op->u4_pic_wd || height != dec_op->u4_pic_ht)) {
            width = std::min(dec_op->u4_pic_wd, kMaxDim);
            height = std::min(dec_op->u4_pic_ht, kMaxDim);
            allocFrame(width, height);
        }

        buf += bytesConsumed;
        remaining -= bytesConsumed;
    }

    for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
        if (outBufHandle.pu1_bufs[i]) free(outBufHandle.pu1_bufs[i]);
    }

    deleteCodec(codec);
    return 0;
}