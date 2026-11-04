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

/* ----- aligned alloc/free matching the reference harness ----- */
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

/* layout-equivalent offsets used by the reference harness */
enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const IV_COLOR_FORMAT_T supportedColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
static const IVD_ARCH_T supportedArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

static const int kSupportedColorFormats =
    (int)(sizeof(supportedColorFormats) / sizeof(supportedColorFormats[0]));
static const int kSupportedArchitectures =
    (int)(sizeof(supportedArchitectures) / sizeof(supportedArchitectures[0]));
static const int kMaxCores = 4;
static const int kMaxTgtLayer = 2;
static const int kMaxNumDecodeCalls = 100;

/* ---------------- minimal codec driver ---------------- */
namespace {

struct Harness {
    iv_obj_t *mCodec = nullptr;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth = 0;
    uint32_t mHeight = 0;
    IV_COLOR_FORMAT_T mColorFormat = IV_YUV_420P;
    size_t mNumCores = 1;

    Harness() { memset(&mOutBufHandle, 0, sizeof(mOutBufHandle)); }

    void createCodec() {
        isvcd_create_ip_t create_ip{};
        isvcd_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(nullptr, (void *)&create_ip, (void *)&create_op);
        if (ret != IV_SUCCESS) {
            mCodec = nullptr;
            return;
        }
        mCodec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
        mCodec->pv_fxns = (void *)&ivd_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
    }

    void deleteCodec() {
        if (!mCodec) return;
        isvcd_delete_ip_t delete_ip{};
        isvcd_delete_op_t delete_op{};
        delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
        delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
        ivd_api_function(mCodec, (void *)&delete_ip, (void *)&delete_op);
        mCodec = nullptr;
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
        if (!mCodec) return;
        isvcd_ctl_set_config_ip_t ctl_ip{};
        isvcd_ctl_set_config_op_t ctl_op{};
        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_disp_wd = 0;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_skip_mode = IVD_SKIP_NONE;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_vid_dec_mode = mode;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.s_ivd_ctl_set_config_ip_t.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ctl_ip.s_ivd_ctl_set_config_ip_t.u4_size =
            sizeof(isvcd_ctl_set_config_ip_t);
        ctl_op.s_ivd_ctl_set_config_op_t.u4_size =
            sizeof(isvcd_ctl_set_config_op_t);
        ivd_api_function(mCodec, (void *)&ctl_ip, (void *)&ctl_op);
    }

    void setArchitecture(IVD_ARCH_T arch) {
        if (!mCodec) return;
        isvcd_ctl_set_num_cores_ip_t ctl_ip{};
        isvcd_ctl_set_num_cores_op_t ctl_op{};
        /* reuse arch ctl */
        isvcd_ctl_set_arch_ip_t arch_ip{};
        isvcd_ctl_set_arch_op_t arch_op{};
        arch_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        arch_ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_ARCH;
        arch_ip.e_arch = arch;
        arch_ip.e_soc = SOC_GENERIC;
        arch_ip.u4_size = sizeof(isvcd_ctl_set_arch_ip_t);
        arch_op.u4_size = sizeof(isvcd_ctl_set_arch_op_t);
        ivd_api_function(mCodec, (void *)&arch_ip, (void *)&arch_op);
        (void)ctl_ip;
        (void)ctl_op;
    }

    void setCores() {
        if (!mCodec) return;
        isvcd_ctl_set_num_cores_ip_t ctl_ip{};
        isvcd_ctl_set_num_cores_op_t ctl_op{};
        ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_NUM_CORES;
        ctl_ip.u4_num_cores = (UWORD32)mNumCores;
        ctl_ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
        ctl_op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
        ivd_api_function(mCodec, (void *)&ctl_ip, (void *)&ctl_op);
    }

    void setTgtLayer(size_t tgtLayer) {
        if (!mCodec) return;
        isvcd_set_target_layer_ip_t ctl_ip{};
        isvcd_set_target_layer_op_t ctl_op{};
        ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SVC_SET_TARGET_LAYER;
        ctl_ip.u1_tgt_layer_id = (UWORD8)tgtLayer;
        ctl_ip.u1_tgt_quality_id = 0;
        ctl_ip.u1_tgt_temp_id = 0;
        ctl_ip.u1_tgt_priority_id = 0;
        ctl_ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
        ctl_op.u4_size = sizeof(isvcd_set_target_layer_op_t);
        ivd_api_function(mCodec, (void *)&ctl_ip, (void *)&ctl_op);
    }

    void resetCodec() {
        if (!mCodec) return;
        ivd_ctl_reset_ip_t ctl_ip{};
        ivd_ctl_reset_op_t ctl_op{};
        ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
        ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);
        ivd_api_function(mCodec, (void *)&ctl_ip, (void *)&ctl_op);
    }

    void allocFrame() {
        freeFrame();
        UWORD32 sizes[4] = {0};
        UWORD32 num_bufs = 1;
        switch (mColorFormat) {
            case IV_YUV_420SP_UV:
            case IV_YUV_420SP_VU:
                num_bufs = 2;
                sizes[0] = mWidth * mHeight;
                sizes[1] = mWidth * (mHeight >> 1);
                break;
            case IV_YUV_422ILE:
                num_bufs = 1;
                sizes[0] = mWidth * mHeight * 2;
                break;
            case IV_RGB_565:
                num_bufs = 1;
                sizes[0] = mWidth * mHeight * 2;
                break;
            case IV_RGBA_8888:
                num_bufs = 1;
                sizes[0] = mWidth * mHeight * 4;
                break;
            default:
                num_bufs = 3;
                sizes[0] = mWidth * mHeight;
                sizes[1] = mWidth * (mHeight >> 1) / 2;
                sizes[2] = mWidth * (mHeight >> 1) / 2;
                break;
        }
        mOutBufHandle.u4_num_bufs = num_bufs;
        for (UWORD32 i = 0; i < num_bufs; i++) {
            if (sizes[i] == 0) sizes[i] = 1;
            mOutBufHandle.u4_min_out_buf_size[i] = sizes[i];
            mOutBufHandle.pu1_bufs[i] = (UWORD8 *)malloc(sizes[i]);
        }
    }

    void freeFrame() {
        for (UWORD32 i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
            if (mOutBufHandle.pu1_bufs[i]) {
                free(mOutBufHandle.pu1_bufs[i]);
                mOutBufHandle.pu1_bufs[i] = nullptr;
            }
        }
        mOutBufHandle.u4_num_bufs = 0;
    }

    /* Mirror of the reference harness decodeFrame mapping:
     * pass (data,size) raw as the stream buffer. */
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *bytesConsumed) {
        isvcd_video_decode_ip_t dec_ip{};
        isvcd_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(isvcd_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(isvcd_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(mCodec, (void *)&dec_ip, (void *)&dec_op);

        if (IVD_RES_CHANGED ==
            (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
            resetCodec();
            ret = ivd_api_function(mCodec, (void *)&dec_ip, (void *)&dec_op);
        }

        *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (!*bytesConsumed) *bytesConsumed = 4;

        if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
            dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
            (mWidth != dec_op.s_ivd_video_decode_op_t.u4_pic_wd ||
             mHeight != dec_op.s_ivd_video_decode_op_t.u4_pic_ht)) {
            mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd,
                              (UWORD32)10240);
            mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht,
                               (UWORD32)10240);
            allocFrame();
        }
        return ret;
    }
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    /* Carve config exactly as the reference harness does: from the header
     * bytes of the PoC. These same bytes are also part of the stream payload
     * passed to decode, so the PoC mapping is preserved. */
    size_t colorFormatIdx = data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats;
    size_t numCores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;
    size_t archIdx = data[OFFSET_ARCH] % kSupportedArchitectures;
    size_t tgtLayer = data[OFFSET_TGT_LAYER] % kMaxTgtLayer;

    Harness c;
    c.mColorFormat = supportedColorFormats[colorFormatIdx];
    c.mNumCores = numCores;

    c.createCodec();
    if (!c.mCodec) return 0;

    c.setArchitecture(supportedArchitectures[archIdx]);
    c.setParams(IVD_DECODE_FRAME);
    c.setCores();
    c.setTgtLayer(tgtLayer);
    c.setParams(IVD_DECODE_FRAME);

    /* default frame buffer so the first decode has a valid out buffer */
    c.mWidth = 320;
    c.mHeight = 320;
    c.allocFrame();

    /* H4 exploration: drive the same EP-slice-bearing stream through decode,
     * but interleave IVD_CMD_VIDEO_CTL resets between/within decode calls so
     * that the reorder-fed ref-pic buffers can become stale while the parser
     * (isvcd_parse_epslice) re-reads num_ref_idx_override / ref list
     * reordering commands and sets ps_ref_pic_buf_lx from the DPB. The reset
     * frees dynamic buffers; the subsequent decode of the same bytes reuses
     * state that points into them.
     *
     * The fuzzer owns the reorder commands and header fields via mutation of
     * the raw payload. We keep the byte-to-API mapping identical to the
     * reference harness (raw (ptr,size) stream buffer, no re-encoding). */

    const uint8_t *frameData = data;
    size_t frameSize = size;
    int numDecodeCalls = 0;

    /* Use a low byte of the header to decide reset cadence, giving libFuzzer
     * control over when the stale-buffer window opens. */
    const int resetEvery = 1 + (data[0] & 0x3);

    while (frameSize > 0 && numDecodeCalls < kMaxNumDecodeCalls) {
        size_t bytesConsumed = 0;
        c.decodeFrame(frameData, frameSize, &bytesConsumed);

        if (bytesConsumed > frameSize) bytesConsumed = frameSize;
        frameData += bytesConsumed;
        frameSize -= bytesConsumed;
        numDecodeCalls++;

        /* Issue a CTL reset to free dynamic buffers while downstream state
         * (ref pic list / pred pointers) may still reference them. Then feed
         * the remaining EP-slice bytes again: the reorder branch in
         * isvcd_parse_epslice will re-seat ps_ref_pic_buf_lx from a DPB that
         * may now dangle. */
        if ((numDecodeCalls % resetEvery) == 0) {
            c.resetCodec();
            /* re-apply decode mode after reset */
            c.setParams(IVD_DECODE_FRAME);
            c.setTgtLayer(tgtLayer);

            /* Replay the whole original stream once more through the just-reset
             * decoder so the parser runs its reorder path against reallocated
             * geometry. */
            size_t replayConsumed = 0;
            c.decodeFrame(data, size, &replayConsumed);
        }
    }

    c.freeFrame();
    c.deleteCodec();
    return 0;
}