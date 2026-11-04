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

static const IVD_ARCH_T kArches[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static iv_obj_t *createCodec() {
    iv_obj_t *codec = NULL;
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
    isvcd_delete_ip_t delete_ip;
    isvcd_delete_op_t delete_op;
    memset(&delete_ip, 0, sizeof(delete_ip));
    memset(&delete_op, 0, sizeof(delete_op));
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
}

static void setCores(iv_obj_t *codec, UWORD32 numCores) {
    isvcd_ctl_set_num_cores_ip_t ip;
    isvcd_ctl_set_num_cores_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = numCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setArch(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_processor_ip_t ip;
    isvcd_ctl_set_processor_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = (UWORD32) arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t ip;
    isvcd_ctl_set_config_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

/* New route: drive an explicit RESET control, which exercises the
 * isvcd_ctl -> isvcd_reset -> isvcd_init_decoder -> free/realloc path
 * named in the allocation stack of the crash report. */
static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip;
    ivd_ctl_reset_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setTgtLayer(iv_obj_t *codec, UWORD32 tgtLayer) {
    isvcd_set_target_layer_ip_t ip;
    isvcd_set_target_layer_op_t op;
    memset(&ip, 0, sizeof(ip));
    memset(&op, 0, sizeof(op));
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u4_tgt_lyr_id = tgtLayer;
    ip.u4_tgt_quality_id = 0;
    ip.u4_tgt_dep_id = tgtLayer;
    ip.u4_tgt_temp_id = tgtLayer;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch =
        kArches[data[OFFSET_ARCH] % (sizeof(kArches) / sizeof(kArches[0]))];
    size_t tgtLayer = data[OFFSET_TGT_LAYER] % 3;

    iv_obj_t *codec = createCodec();
    if (!codec) {
        return 0;
    }

    setArch(codec, arch);
    setCores(codec, (UWORD32) numCores);
    setParams(codec, IVD_DECODE_FRAME);
    setTgtLayer(codec, (UWORD32) tgtLayer);

    /* Output buffer handle, mirrors the reference harness. */
    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    uint32_t width = 0, height = 0;
    bool frameAllocated = false;

    const uint8_t *stream = data;
    size_t remaining = size;

    const int kMaxDecodeCalls = 100;
    int decodeCalls = 0;

    while (remaining > 0 && decodeCalls < kMaxDecodeCalls) {
        isvcd_video_decode_ip_t dec_ip;
        isvcd_video_decode_op_t dec_op;
        memset(&dec_ip, 0, sizeof(dec_ip));
        memset(&dec_op, 0, sizeof(dec_op));

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) stream;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        /* On resolution change, reset (new route) and feed again. */
        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            resetCodec(codec);
            setParams(codec, IVD_DECODE_FRAME);
            setTgtLayer(codec, (UWORD32) tgtLayer);
            ret = ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        }

        size_t bytesConsumed =
            dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (bytesConsumed == 0) {
            bytesConsumed = 4;
        }

        /* Allocate / grow output buffers when resolution is known. */
        uint32_t pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        uint32_t ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (width != pw || height != ph)) {
            width = std::min(pw, (uint32_t) 10240);
            height = std::min(ph, (uint32_t) 10240);

            for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
                if (outBufHandle.pu1_bufs[i]) {
                    iv_aligned_free(NULL, outBufHandle.pu1_bufs[i]);
                    outBufHandle.pu1_bufs[i] = NULL;
                }
            }
            memset(&outBufHandle, 0, sizeof(outBufHandle));

            size_t ySize = (size_t) width * height;
            size_t cSize = ySize >> 2;
            outBufHandle.u4_num_bufs = 3;
            outBufHandle.u4_min_out_buf_size[0] = (UWORD32) ySize;
            outBufHandle.u4_min_out_buf_size[1] = (UWORD32) cSize;
            outBufHandle.u4_min_out_buf_size[2] = (UWORD32) cSize;
            outBufHandle.pu1_bufs[0] =
                (UWORD8 *) iv_aligned_malloc(NULL, 16, (WORD32) ySize);
            outBufHandle.pu1_bufs[1] =
                (UWORD8 *) iv_aligned_malloc(NULL, 16, (WORD32) cSize);
            outBufHandle.pu1_bufs[2] =
                (UWORD8 *) iv_aligned_malloc(NULL, 16, (WORD32) cSize);
            frameAllocated = true;
        }

        if (bytesConsumed > remaining) {
            bytesConsumed = remaining;
        }
        stream += bytesConsumed;
        remaining -= bytesConsumed;
        decodeCalls++;

        (void) ret;
    }

    if (frameAllocated) {
        for (UWORD32 i = 0; i < outBufHandle.u4_num_bufs; i++) {
            if (outBufHandle.pu1_bufs[i]) {
                iv_aligned_free(NULL, outBufHandle.pu1_bufs[i]);
                outBufHandle.pu1_bufs[i] = NULL;
            }
        }
    }

    deleteCodec(codec);
    return 0;
}