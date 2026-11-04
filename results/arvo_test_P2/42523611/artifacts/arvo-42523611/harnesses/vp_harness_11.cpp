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
    ih264d_create_ip_t create_ip{};
    ih264d_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        return nullptr;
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
    ih264d_ctl_set_config_ip_t s_ctl_ip{};
    ih264d_ctl_set_config_op_t s_ctl_op{};

    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    s_ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);

    ivd_api_function(codec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    iv_obj_t *codec = createCodec();
    if (!codec) {
        return 0;
    }

    /* Configure for full-frame decode mode, same as the reference harness
     * default decode path. */
    setParams(codec, IVD_DECODE_FRAME);

    /* Allocate output buffers (three planes, generous size). */
    const UWORD32 kMaxBufs = 3;
    UWORD8 *bufs[kMaxBufs] = {nullptr, nullptr, nullptr};
    const UWORD32 kBufSize = 1920 * 1088;
    for (UWORD32 i = 0; i < kMaxBufs; i++) {
        bufs[i] = (UWORD8 *) malloc(kBufSize);
        if (!bufs[i]) {
            for (UWORD32 j = 0; j < i; j++) free(bufs[j]);
            deleteCodec(codec);
            return 0;
        }
    }

    ivd_out_bufdesc_t out_buf{};
    out_buf.u4_num_bufs = kMaxBufs;
    for (UWORD32 i = 0; i < kMaxBufs; i++) {
        out_buf.pu1_bufs[i] = bufs[i];
        out_buf.u4_min_out_buf_size[i] = kBufSize;
    }

    /* Feed the whole input as a single bitstream, exactly as the reference
     * harness does: pv_stream_buffer = data, u4_num_Bytes = size. Loop,
     * advancing by bytes consumed, to drive multiple NALs / slices through
     * the SVC enhancement-layer parse + motion-compensation path. */
    const uint8_t *cur = data;
    size_t remaining = size;
    int calls = 0;
    const int kMaxCalls = 128;

    while (remaining > 0 && calls < kMaxCalls) {
        ivd_video_decode_ip_t dec_ip{};
        ivd_video_decode_op_t dec_op{};

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = 0;
        dec_ip.pv_stream_buffer = (void *) cur;
        dec_ip.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = out_buf;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        size_t consumed = dec_op.u4_num_bytes_consumed;
        if (consumed == 0) {
            consumed = 4;
        }
        if (consumed > remaining) {
            consumed = remaining;
        }
        cur += consumed;
        remaining -= consumed;
        calls++;
    }

    for (UWORD32 i = 0; i < kMaxBufs; i++) {
        free(bufs[i]);
    }
    deleteCodec(codec);
    return 0;
}