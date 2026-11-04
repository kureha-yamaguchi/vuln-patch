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
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};
    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
    ivd_api_function(codec, (void *) &delete_ip, (void *) &delete_op);
}

static void setParams(iv_obj_t *codec, IVD_VIDEO_DECODE_MODE_T mode) {
    isvcd_ctl_set_config_ip_t s_ctl_ip{};
    isvcd_ctl_set_config_op_t s_ctl_op{};

    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    s_ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size = sizeof(isvcd_ctl_set_config_ip_t);
    s_ctl_op.s_ivd_ctl_set_config_op_t.u4_size = sizeof(isvcd_ctl_set_config_op_t);

    ivd_api_function(codec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

static void setArchitecture(iv_obj_t *codec, IVD_ARCH_T arch) {
    isvcd_ctl_set_num_cores_ip_t s_ctl_ip{};
    isvcd_ctl_set_num_cores_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    s_ctl_ip.u4_num_cores = 1;
    s_ctl_ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    s_ctl_op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    ivd_api_function(codec, (void *) &s_ctl_ip, (void *) &s_ctl_op);

    (void) arch;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    /* Match reference harness byte-to-API mapping: the first OFFSET_MAX bytes
     * carry config knobs, but the WHOLE buffer is passed to decode as the
     * stream (reference harness does not strip them). We keep the full buffer
     * as the stream so the recorded PoC remains valid. */
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    (void) numCores;

    iv_obj_t *codec = createCodec();
    if (!codec) {
        return 0;
    }

    setParams(codec, IVD_DECODE_HEADER);
    setArchitecture(codec, ARCH_X86_SSSE3);

    /* Allocate output buffers */
    const UWORD32 kMaxWd = 10240;
    const UWORD32 kMaxHt = 10240;
    (void) kMaxWd;
    (void) kMaxHt;

    ivd_out_bufdesc_t outBufHandle;
    memset(&outBufHandle, 0, sizeof(outBufHandle));

    uint32_t width = 0, height = 0;

    bool headerDecoded = false;

    /* First pass: decode header mode to learn dimensions */
    {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
            dec_op.s_ivd_video_decode_op_t.u4_pic_ht) {
            width = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd, kMaxWd);
            height = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht, kMaxHt);
            headerDecoded = true;
        }
    }

    if (!headerDecoded) {
        width = 1920;
        height = 1088;
    }

    /* Allocate frame buffers sized generously for YUV420 */
    {
        UWORD32 sizeY = width * height;
        UWORD32 sizeUV = sizeY >> 2;
        if (sizeY == 0) sizeY = 1920 * 1088;
        if (sizeUV == 0) sizeUV = (1920 * 1088) >> 2;

        outBufHandle.u4_num_bufs = 3;
        outBufHandle.u4_min_out_buf_size[0] = sizeY;
        outBufHandle.u4_min_out_buf_size[1] = sizeUV;
        outBufHandle.u4_min_out_buf_size[2] = sizeUV;
        outBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY);
        outBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(sizeUV);
        outBufHandle.pu1_bufs[2] = (UWORD8 *) malloc(sizeUV);

        if (!outBufHandle.pu1_bufs[0] || !outBufHandle.pu1_bufs[1] ||
            !outBufHandle.pu1_bufs[2]) {
            free(outBufHandle.pu1_bufs[0]);
            free(outBufHandle.pu1_bufs[1]);
            free(outBufHandle.pu1_bufs[2]);
            deleteCodec(codec);
            return 0;
        }
    }

    /* Switch to frame decode mode */
    setParams(codec, IVD_DECODE_FRAME);

    /* Second pass: feed the full buffer as a stream through video_decode,
     * driving the SVC enhancement-layer inter-prediction path which reaches
     * isvcd_mv_pred_ref_tfr_nby2_*, isvcd_decode_recon_tfr_nmb_non_base_lyr,
     * ih264d_motion_compensate_mp and ih264_inter_pred_luma_vert_ssse3. */
    size_t offset = 0;
    int numCalls = 0;
    const int kMaxNumDecodeCalls = 100;

    while (offset < size && numCalls < kMaxNumDecodeCalls) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) (data + offset);
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
        dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = outBufHandle;
        dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(codec, (void *) &dec_ip, (void *) &dec_op);

        size_t consumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;

        /* On resolution change, reallocate and retry (mirrors reference) */
        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            /* reset */
            isvcd_ctl_reset_ip_t rip{};
            isvcd_ctl_reset_op_t rop{};
            rip.s_ivd_ctl_reset_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
            rip.s_ivd_ctl_reset_ip_t.e_sub_cmd = IVD_CMD_CTL_RESET;
            rip.s_ivd_ctl_reset_ip_t.u4_size = sizeof(isvcd_ctl_reset_ip_t);
            rop.s_ivd_ctl_reset_op_t.u4_size = sizeof(isvcd_ctl_reset_op_t);
            ivd_api_function(codec, (void *) &rip, (void *) &rop);
            setParams(codec, IVD_DECODE_FRAME);
            setArchitecture(codec, ARCH_X86_SSSE3);
            continue;
        }

        if (consumed == 0) {
            consumed = 4;
        }

        offset += consumed;
        numCalls++;

        (void) ret;
    }

    free(outBufHandle.pu1_bufs[0]);
    free(outBufHandle.pu1_bufs[1]);
    free(outBufHandle.pu1_bufs[2]);

    deleteCodec(codec);
    return 0;
}