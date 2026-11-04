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

static iv_obj_t *createCodec() {
    iv_obj_t *codec = NULL;
    ih264d_create_ip_t create_ip{};
    ih264d_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = NULL;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(NULL, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return NULL;
    }
    codec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    codec->pv_fxns = (void *) &ivd_api_function;
    codec->u4_size = sizeof(iv_obj_t);
    return codec;
}

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    ih264d_delete_ip_t delete_ip{};
    ih264d_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
    ivd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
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

    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static IV_API_CALL_STATUS_T decodeHeader(iv_obj_t *codec, const uint8_t *data,
                                         size_t size, uint32_t *width,
                                         uint32_t *height) {
    setParams(codec, IVD_DECODE_HEADER);

    ivd_video_decode_ip_t dec_ip{};
    ivd_video_decode_op_t dec_op{};

    dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.u4_ts = 0;
    dec_ip.pv_stream_buffer = (void *) data;
    dec_ip.u4_num_Bytes = size;
    dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
    dec_op.u4_size = sizeof(ivd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

    if (dec_op.u4_pic_wd && dec_op.u4_pic_ht) {
        *width = std::min(dec_op.u4_pic_wd, (UWORD32) 10240);
        *height = std::min(dec_op.u4_pic_ht, (UWORD32) 10240);
    }
    return ret;
}

struct OutBuf {
    ivd_out_bufdesc_t handle;
    OutBuf() { memset(&handle, 0, sizeof(handle)); }
    ~OutBuf() { freeFrame(); }
    void freeFrame() {
        for (uint32_t i = 0; i < handle.u4_num_bufs; i++) {
            if (handle.pu1_bufs[i]) {
                iv_aligned_free(NULL, handle.pu1_bufs[i]);
                handle.pu1_bufs[i] = NULL;
            }
        }
        handle.u4_num_bufs = 0;
    }
    void allocFrame(uint32_t width, uint32_t height) {
        freeFrame();
        uint32_t sizes[4] = {0};
        uint32_t num_bufs = 3;
        sizes[0] = width * height;
        sizes[1] = width * height >> 2;
        sizes[2] = width * height >> 2;
        handle.u4_num_bufs = num_bufs;
        for (uint32_t i = 0; i < num_bufs; i++) {
            handle.u4_min_out_buf_size[i] = sizes[i] ? sizes[i] : 1;
            handle.pu1_bufs[i] =
                (UWORD8 *) iv_aligned_malloc(NULL, 128, handle.u4_min_out_buf_size[i]);
        }
    }
};

static IV_API_CALL_STATUS_T decodeFrame(iv_obj_t *codec, const uint8_t *data,
                                        size_t size, size_t *bytesConsumed,
                                        OutBuf *outBuf, uint32_t *width,
                                        uint32_t *height) {
    ivd_video_decode_ip_t dec_ip{};
    ivd_video_decode_op_t dec_op{};

    dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.u4_ts = 0;
    dec_ip.pv_stream_buffer = (void *) data;
    dec_ip.u4_num_Bytes = size;
    dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
    dec_ip.s_out_buffer = outBuf->handle;

    dec_op.u4_size = sizeof(ivd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

    *bytesConsumed = dec_op.u4_num_bytes_consumed;
    if (!*bytesConsumed) *bytesConsumed = 4;

    if (dec_op.u4_pic_wd && dec_op.u4_pic_ht &&
        (*width != dec_op.u4_pic_wd || *height != dec_op.u4_pic_ht)) {
        *width = std::min(dec_op.u4_pic_wd, (UWORD32) 10240);
        *height = std::min(dec_op.u4_pic_ht, (UWORD32) 10240);
        outBuf->allocFrame(*width, *height);
    }

    return ret;
}

static const int kMaxNumDecodeCalls = 100;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    iv_obj_t *codec = createCodec();
    if (!codec) {
        return 0;
    }

    uint32_t width = 0;
    uint32_t height = 0;

    /* Decode header first (same as reference harness) */
    decodeHeader(codec, data, size, &width, &height);

    OutBuf outBuf;
    if (width && height) {
        outBuf.allocFrame(width, height);
    } else {
        outBuf.allocFrame(1920, 1088);
        width = 0;
        height = 0;
    }

    /* Switch to full decode mode */
    setParams(codec, IVD_DECODE_FRAME);

    const uint8_t *cur = data;
    size_t remaining = size;
    int numCalls = 0;

    while (remaining > 0 && numCalls < kMaxNumDecodeCalls) {
        size_t bytesConsumed = 0;
        decodeFrame(codec, cur, remaining, &bytesConsumed, &outBuf, &width,
                    &height);
        if (bytesConsumed > remaining) bytesConsumed = remaining;
        cur += bytesConsumed;
        remaining -= bytesConsumed;
        numCalls++;
    }

    deleteCodec(codec);
    return 0;
}