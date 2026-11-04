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

static void setDecodeMode(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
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

/* Allocate output buffers sized generously so display/decode paths proceed. */
static void allocOutBuf(ivd_out_bufdesc_t *outBuf) {
    memset(outBuf, 0, sizeof(*outBuf));
    const UWORD32 kWidth = 1920;
    const UWORD32 kHeight = 1088;
    outBuf->u4_num_bufs = 3;
    outBuf->u4_min_out_buf_size[0] = kWidth * kHeight;
    outBuf->u4_min_out_buf_size[1] = (kWidth * kHeight) >> 2;
    outBuf->u4_min_out_buf_size[2] = (kWidth * kHeight) >> 2;
    for (UWORD32 i = 0; i < outBuf->u4_num_bufs; i++) {
        outBuf->pu1_bufs[i] =
            (UWORD8 *) malloc(outBuf->u4_min_out_buf_size[i] + 16);
    }
}

static void freeOutBuf(ivd_out_bufdesc_t *outBuf) {
    for (UWORD32 i = 0; i < outBuf->u4_num_bufs; i++) {
        if (outBuf->pu1_bufs[i]) free(outBuf->pu1_bufs[i]);
        outBuf->pu1_bufs[i] = NULL;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    iv_obj_t *codec = createCodec();
    if (!codec) return 0;

    ivd_out_bufdesc_t outBuf;
    allocOutBuf(&outBuf);

    /* First pass: header decode to establish SPS/PPS/subset-SPS state. */
    setDecodeMode(codec, IVD_DECODE_HEADER);

    size_t bytesConsumed = 0;
    size_t offset = 0;

    /* Header-decode loop: feed chunks until header is parsed or data runs out. */
    int headerCalls = 0;
    while (offset < size && headerCalls < 64) {
        ivd_video_decode_ip_t dec_ip{};
        ivd_video_decode_op_t dec_op{};

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = 0;
        dec_ip.pv_stream_buffer = (void *) (data + offset);
        dec_ip.u4_num_Bytes = size - offset;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = outBuf;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        bytesConsumed = dec_op.u4_num_bytes_consumed;
        if (!bytesConsumed) bytesConsumed = 4;
        offset += bytesConsumed;
        headerCalls++;

        /* Once dimensions appear, header is decoded enough; switch to decode. */
        if (dec_op.u4_pic_wd && dec_op.u4_pic_ht) {
            break;
        }
    }

    /* Switch to frame-decode mode and replay the full stream. This is the
     * direct route into isvcd_video_decode -> isvcd_parse_nal_unit ->
     * isvcd_parse_decode_slice_ext_nal -> isvcd_parse_epslice ->
     * isvcd_parse_inter_slice_data_cabac_enh_lyr ->
     * isvcd_decode_recon_tfr_nmb_non_base_lyr -> motion compensation. */
    setDecodeMode(codec, IVD_DECODE_FRAME);

    offset = 0;
    int decodeCalls = 0;
    while (offset < size && decodeCalls < 100) {
        ivd_video_decode_ip_t dec_ip{};
        ivd_video_decode_op_t dec_op{};

        dec_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.u4_ts = 0;
        dec_ip.pv_stream_buffer = (void *) (data + offset);
        dec_ip.u4_num_Bytes = size - offset;
        dec_ip.u4_size = sizeof(ivd_video_decode_ip_t);
        dec_ip.s_out_buffer = outBuf;

        dec_op.u4_size = sizeof(ivd_video_decode_op_t);

        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        bytesConsumed = dec_op.u4_num_bytes_consumed;
        if (!bytesConsumed) bytesConsumed = 4;
        offset += bytesConsumed;
        decodeCalls++;
    }

    freeOutBuf(&outBuf);
    deleteCodec(codec);
    return 0;
}