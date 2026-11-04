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

static void setTgtLayer(iv_obj_t *codec, UWORD8 tgtLayer) {
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = tgtLayer;
    ip.u1_tgt_quality_id = (UWORD8) -1;
    ip.u1_tgt_temp_id = (UWORD8) -1;
    ip.u1_tgt_priority_id = (UWORD8) -1;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);
    ivd_api_function(codec, (void *) &ip, (void *) &op);
}

static void allocOutBuf(iv_obj_t *codec, ivd_out_bufdesc_t *out,
                        UWORD32 width, UWORD32 height) {
    ih264d_ctl_getbufinfo_ip_t ip{};
    ih264d_ctl_getbufinfo_op_t op{};
    ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(ih264d_ctl_getbufinfo_ip_t);
    op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(ih264d_ctl_getbufinfo_op_t);
    IV_API_CALL_STATUS_T ret =
        ivd_api_function(codec, (void *) &ip, (void *) &op);
    if (ret != IV_SUCCESS) return;

    memset(out, 0, sizeof(*out));
    out->u4_num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
    if (out->u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
        out->u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
    for (UWORD32 i = 0; i < out->u4_num_bufs; i++) {
        UWORD32 sz = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        if (sz == 0) sz = width * height * 2 + 1024;
        out->u4_min_out_buf_size[i] = sz;
        out->pu1_bufs[i] = (UWORD8 *) malloc(sz);
    }
}

static void freeOutBuf(ivd_out_bufdesc_t *out) {
    for (UWORD32 i = 0; i < out->u4_num_bufs; i++) {
        if (out->pu1_bufs[i]) free(out->pu1_bufs[i]);
        out->pu1_bufs[i] = nullptr;
    }
    out->u4_num_bufs = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    /* configure decode mode (frame by frame) */
    setParams(codec, IVD_DECODE_FRAME);

    /* exercise the SVC target-layer setting path - this drives the
     * decoder into the enhancement-layer slice processing where the
     * patched inter-layer motion prediction lives. */
    UWORD8 tgtLayer = (UWORD8) (data[0] & 0x3);
    setTgtLayer(codec, tgtLayer);

    ivd_out_bufdesc_t out{};
    UWORD32 width = 0, height = 0;
    allocOutBuf(codec, &out, 1920, 1088);

    /* Feed the ENTIRE (data, size) buffer to the decode API exactly as
     * the reference harness does: no prefix consumed, no re-encoding. */
    const uint8_t *stream = data;
    size_t remaining = size;
    int calls = 0;
    while (remaining > 0 && calls < 100) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) stream;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32) remaining;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = out;

        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        UWORD32 consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;

        /* handle resolution change: reset and re-feed, like reference */
        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            ih264d_ctl_reset_ip_t rip{};
            ih264d_ctl_reset_op_t rop{};
            rip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
            rip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
            rip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(ih264d_ctl_reset_ip_t);
            rop.s_ivd_ctl_reset_op_t.u4_size = sizeof(ih264d_ctl_reset_op_t);
            ivd_api_function(codec, (void *) &rip, (void *) &rop);
            setParams(codec, IVD_DECODE_FRAME);
            continue;
        }

        if (consumed == 0) consumed = 4;

        /* re-alloc output buffers on resolution discovery */
        UWORD32 pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        UWORD32 ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (pw != width || ph != height)) {
            width = std::min(pw, (UWORD32) 10240);
            height = std::min(ph, (UWORD32) 10240);
            freeOutBuf(&out);
            allocOutBuf(codec, &out, width, height);
        }

        if (consumed > remaining) consumed = (UWORD32) remaining;
        stream += consumed;
        remaining -= consumed;
        calls++;

        (void) ret;
    }

    freeOutBuf(&out);
    deleteCodec(codec);
    return 0;
}