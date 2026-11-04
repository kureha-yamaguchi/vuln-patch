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

static void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void fuzz_aligned_free(void *ctxt, void *buf) {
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
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    IV_API_CALL_STATUS_T ret =
        isvcd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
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

static void setTgtLayer(iv_obj_t *codec, size_t tgtLayer) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_quality_id = (UWORD8) -1;
    ip.u1_tgt_dep_id = (UWORD8) tgtLayer;
    ip.u1_tgt_temp_id = (UWORD8) -1;
    ip.u1_tgt_priority_id = (UWORD8) -1;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

static void resetCodec(iv_obj_t *codec) {
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    op.u4_size = sizeof(ivd_ctl_reset_op_t);
    isvcd_api_function(codec, (void *) &ip, (void *) &op);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    /* Explore: drive into the enhancement-layer decode path.
     * Keep decode mode so slice data is actually parsed and MC runs. */
    setParams(codec, IVD_DECODE_FRAME);

    /* Vary target layer from the input to reach non-base (enhancement) layer
     * decode in isvcd_decode_recon_tfr_nmb_non_base_lyr. */
    size_t tgtLayer = (size_t) (data[size - 1] % 3);
    setTgtLayer(codec, tgtLayer);

    /* Output buffers: allocate generously so display path doesn't early-out. */
    const uint32_t kBufW = 1920;
    const uint32_t kBufH = 1088;
    const uint32_t kYSize = kBufW * kBufH;
    const uint32_t kCSize = kYSize / 4;

    ivd_out_bufdesc_t outBuf{};
    outBuf.u4_num_bufs = 3;
    outBuf.u4_min_out_buf_size[0] = kYSize;
    outBuf.u4_min_out_buf_size[1] = kCSize;
    outBuf.u4_min_out_buf_size[2] = kCSize;
    outBuf.pu1_bufs[0] = (UWORD8 *) malloc(kYSize);
    outBuf.pu1_bufs[1] = (UWORD8 *) malloc(kCSize);
    outBuf.pu1_bufs[2] = (UWORD8 *) malloc(kCSize);

    if (!outBuf.pu1_bufs[0] || !outBuf.pu1_bufs[1] || !outBuf.pu1_bufs[2]) {
        free(outBuf.pu1_bufs[0]);
        free(outBuf.pu1_bufs[1]);
        free(outBuf.pu1_bufs[2]);
        deleteCodec(codec);
        return 0;
    }

    /* Feed the whole input to the decoder, exactly like the reference harness:
     * (data, size) -> pv_stream_buffer / u4_num_Bytes, no prefix consumed,
     * looping to consume the bitstream so parsing reaches slice data. */
    size_t offset = 0;
    int calls = 0;
    const int kMaxCalls = 100;

    while (offset < size && calls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
            (void *) (data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            isvcd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        /* On resolution change, reset and re-feed same data. */
        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            resetCodec(codec);
            setTgtLayer(codec, tgtLayer);
            continue;
        }

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        offset += consumed;
        calls++;
        (void) ret;
    }

    free(outBuf.pu1_bufs[0]);
    free(outBuf.pu1_bufs[1]);
    free(outBuf.pu1_bufs[2]);
    deleteCodec(codec);
    return 0;
}