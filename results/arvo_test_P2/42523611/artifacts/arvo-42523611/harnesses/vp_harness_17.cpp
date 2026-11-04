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
    iv_obj_t *codec = nullptr;
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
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

static void deleteCodec(iv_obj_t *codec) {
    if (!codec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    isvcd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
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

static void decodeHeader(iv_obj_t *codec, const uint8_t *data, size_t size) {
    setParams(codec, IVD_DECODE_HEADER);

    size_t numBytes = size;
    const uint8_t *buf = data;
    while (numBytes > 0) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) buf;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = numBytes;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        (void) ret;

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > numBytes) break;
        buf += consumed;
        numBytes -= consumed;

        if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
            dec_op.s_ivd_video_decode_op_t.u4_pic_ht) {
            break;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    /* First parse the stream as header to pick up SPS/PPS/subset-SPS */
    decodeHeader(codec, data, size);

    /* Allocate output buffers */
    const uint32_t kMaxW = 1920;
    const uint32_t kMaxH = 1080;

    ivd_out_bufdesc_t outBufHandle{};
    outBufHandle.u4_num_bufs = 3;
    size_t sizes[3];
    sizes[0] = kMaxW * kMaxH;
    sizes[1] = (kMaxW * kMaxH) >> 2;
    sizes[2] = (kMaxW * kMaxH) >> 2;
    for (uint32_t i = 0; i < 3; i++) {
        outBufHandle.u4_min_out_buf_size[i] = sizes[i];
        outBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(sizes[i]);
        if (!outBufHandle.pu1_bufs[i]) outBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(16);
    }

    /* Now switch to frame decode mode and feed the SAME bytes, driving the
       SVC enhancement-layer inter-prediction path. This mirrors the reference
       harness's byte-to-API mapping exactly (no prefix, no re-encoding). */
    setParams(codec, IVD_DECODE_FRAME);

    size_t numBytes = size;
    const uint8_t *buf = data;
    int calls = 0;
    const int kMaxCalls = 128;

    while (numBytes > 0 && calls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) buf;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = numBytes;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);
        (void) ret;

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > numBytes) break;
        buf += consumed;
        numBytes -= consumed;
        calls++;
    }

    for (uint32_t i = 0; i < 3; i++) {
        if (outBufHandle.pu1_bufs[i]) free(outBufHandle.pu1_bufs[i]);
    }

    deleteCodec(codec);
    return 0;
}