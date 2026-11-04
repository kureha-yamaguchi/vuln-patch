#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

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

static void setParamsDecode(iv_obj_t *codec) {
    ih264d_ctl_set_config_ip_t ip{};
    ih264d_ctl_set_config_op_t op{};

    ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = IVD_DECODE_FRAME;
    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(ih264d_ctl_set_config_ip_t);
    op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(ih264d_ctl_set_config_op_t);

    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void setTgtLayer(iv_obj_t *codec, size_t tgtLayer) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};

    ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_temp_id = (UWORD8) -1;
    ip.u1_tgt_priority_id = (UWORD8) -1;
    ip.u4_tgt_spatial_layer_id = (UWORD32) tgtLayer;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);

    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void allocOutBuf(iv_obj_t *codec, ivd_out_bufdesc_t *outBuf,
                        std::uint8_t **frameBuf, size_t *frameSize) {
    ih264d_ctl_getbufinfo_ip_t ip{};
    ih264d_ctl_getbufinfo_op_t op{};
    ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(ih264d_ctl_getbufinfo_ip_t);
    op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(ih264d_ctl_getbufinfo_op_t);

    if (ivd_api_function(codec, (void *) &ip, (void *) &op) != IV_SUCCESS) {
        return;
    }

    outBuf->u4_num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_min_num_out_bufs;
    if (outBuf->u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
        outBuf->u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;

    for (UWORD32 i = 0; i < outBuf->u4_num_bufs; i++) {
        UWORD32 sz = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        if (sz == 0) sz = 1;
        outBuf->u4_min_out_buf_size[i] = sz;
        outBuf->pu1_bufs[i] = (UWORD8 *) malloc(sz);
    }
    (void) frameBuf;
    (void) frameSize;
}

static void freeOutBuf(ivd_out_bufdesc_t *outBuf) {
    for (UWORD32 i = 0; i < outBuf->u4_num_bufs; i++) {
        free(outBuf->pu1_bufs[i]);
        outBuf->pu1_bufs[i] = nullptr;
    }
    outBuf->u4_num_bufs = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    // Carve a target layer selector from the first byte, but feed ALL bytes
    // (data, size) to the decode API exactly as the reference harness does.
    size_t tgtLayer = data[0] % 2;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    setParamsDecode(codec);
    setTgtLayer(codec, tgtLayer);

    ivd_out_bufdesc_t outBuf{};
    memset(&outBuf, 0, sizeof(outBuf));
    allocOutBuf(codec, &outBuf, nullptr, nullptr);

    const uint8_t *bs = data;
    size_t remaining = size;
    int numCalls = 0;
    const int kMaxCalls = 100;

    while (remaining > 0 && numCalls < kMaxCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) bs;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBuf;
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        size_t consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (consumed == 0) consumed = 4;
        if (consumed > remaining) consumed = remaining;
        bs += consumed;
        remaining -= consumed;
        numCalls++;
    }

    freeOutBuf(&outBuf);
    deleteCodec(codec);
    return 0;
}