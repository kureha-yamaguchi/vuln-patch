/******************************************************************************
 * H7 sibling harness: ih264d_video_decode (plain H.264 / non-SVC AVC path)
 *
 * Root cause under analysis: the decode path assumes the decoder's dynamic
 * buffers (reference-picture / prediction buffers) stay live for the whole
 * slice decode, but an IVD_CMD_VIDEO_CTL reset frees them while downstream
 * motion-compensation state still points into them -> heap-use-after-free in
 * ih264_inter_pred_luma_vert_ssse3 via ih264d_motion_compensate_mp.
 *
 * The PoC was shaped for the SVC fuzzer; this harness drives the SAME bytes
 * through the parallel non-SVC AVC decoder (ih264d_api_function via
 * ivd_api_function), interleaving IVD_CMD_VIDEO_CTL resets between/within the
 * decode calls so that a reset-realloc can strand the MC pointers along the
 * ih264d_motion_compensate_mp -> ih264_inter_pred_luma_vert_ssse3 route the
 * fix did not harden on the base path.
 *
 * We keep the reference harness's bytes-to-API mapping intact: the full
 * (data, size) buffer is handed to IVD_CMD_VIDEO_DECODE as pv_stream_buffer /
 * u4_num_Bytes with no re-encoding or length prefix. A few leading bytes only
 * choose fuzzer-owned config knobs (color format / cores / arch / reset
 * cadence), exactly like the OFFSET_* scheme in the reference fuzzer.
 *****************************************************************************/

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

/* This harness exercises the NON-SVC (plain H.264) decoder, so unlike the
 * reference svc_dec_fuzzer we bind to ih264d_api_function. */
#define ivd_api_function ih264d_api_function

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))

static const IV_COLOR_FORMAT_T supportedColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

static const IVD_ARCH_T supportedArchitectures[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_RESET_CADENCE,
    OFFSET_MAX,
};

static const int kMaxNumDecodeCalls = 64;
static const int kSupportedColorFormats = NELEMENTS(supportedColorFormats);
static const int kSupportedArchitectures = NELEMENTS(supportedArchitectures);
static const int kMaxCores = 4;

/* ---- allocation hooks (same contract as the reference harness) ---- */
static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void)ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

/* ---- minimal non-SVC AVC decoder driver ---- */
namespace {

class AvcCodec {
   public:
    AvcCodec(IV_COLOR_FORMAT_T colorFormat, size_t numCores)
        : mColorFormat(colorFormat),
          mNumCores(numCores),
          mCodec(nullptr),
          mWidth(0),
          mHeight(0) {
        memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
    }

    ~AvcCodec() {
        deleteCodec();
        freeFrame();
    }

    bool createCodec() {
        ih264d_create_ip_t create_ip{};
        ih264d_create_op_t create_op{};

        create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
        create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        create_ip.s_ivd_create_ip_t.u4_size = sizeof(ih264d_create_ip_t);
        create_op.s_ivd_create_op_t.u4_size = sizeof(ih264d_create_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(nullptr, &create_ip, &create_op);
        if (ret != IV_SUCCESS) {
            mCodec = nullptr;
            return false;
        }
        mCodec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
        if (!mCodec) return false;
        mCodec->pv_fxns = (void *)&ih264d_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
        return true;
    }

    void deleteCodec() {
        if (!mCodec) return;
        ih264d_delete_ip_t delete_ip{};
        ih264d_delete_op_t delete_op{};
        delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(ih264d_delete_ip_t);
        delete_op.s_ivd_delete_op_t.u4_size = sizeof(ih264d_delete_op_t);
        ih264d_api_function(mCodec, &delete_ip, &delete_op);
        mCodec = nullptr;
    }

    /* IVD_CMD_VIDEO_CTL / RESET -- the operation that frees dynamic bufs. */
    void resetCodec() {
        if (!mCodec) return;
        ivd_ctl_reset_ip_t ctl_ip{};
        ivd_ctl_reset_op_t ctl_op{};
        ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
        ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);
        ih264d_api_function(mCodec, &ctl_ip, &ctl_op);
    }

    void setCores() {
        if (!mCodec) return;
        ih264d_ctl_set_num_cores_ip_t ip{};
        ih264d_ctl_set_num_cores_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = mNumCores;
        ip.u4_size = sizeof(ih264d_ctl_set_num_cores_ip_t);
        op.u4_size = sizeof(ih264d_ctl_set_num_cores_op_t);
        ih264d_api_function(mCodec, &ip, &op);
    }

    void setArchitecture(IVD_ARCH_T arch) {
        if (!mCodec) return;
        ih264d_ctl_set_processor_ip_t ip{};
        ih264d_ctl_set_processor_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T)IH264D_CMD_CTL_SET_PROCESSOR;
        ip.u4_arch = arch;
        ip.u4_soc = SOC_GENERIC;
        ip.u4_size = sizeof(ih264d_ctl_set_processor_ip_t);
        op.u4_size = sizeof(ih264d_ctl_set_processor_op_t);
        ih264d_api_function(mCodec, &ip, &op);
    }

    /* Put decoder into full decode (not header-only) mode so the MC path
     * is actually reachable. */
    void setDecodeMode() {
        if (!mCodec) return;
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.u4_disp_wd = 0;
        ip.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.e_vid_dec_mode = IVD_DECODE_FRAME;
        ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
        op.u4_size = sizeof(ivd_ctl_set_config_op_t);
        ih264d_api_function(mCodec, &ip, &op);
    }

    void freeFrame() {
        for (int i = 0; i < (int)mOutBufHandle.u4_num_bufs; ++i) {
            if (mOutBufHandle.pu1_bufs[i]) {
                free(mOutBufHandle.pu1_bufs[i]);
                mOutBufHandle.pu1_bufs[i] = nullptr;
            }
        }
        memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
    }

    void allocFrame() {
        freeFrame();
        if (!mWidth || !mHeight) return;

        size_t sizes[4] = {0, 0, 0, 0};
        uint32_t numBufs = 1;
        uint32_t w = mWidth, h = mHeight;

        switch (mColorFormat) {
            case IV_YUV_420SP_UV:
            case IV_YUV_420SP_VU:
                numBufs = 2;
                sizes[0] = (size_t)w * h;
                sizes[1] = (size_t)w * h / 2;
                break;
            case IV_YUV_420P:
                numBufs = 3;
                sizes[0] = (size_t)w * h;
                sizes[1] = (size_t)w * h / 4;
                sizes[2] = (size_t)w * h / 4;
                break;
            case IV_YUV_422ILE:
                numBufs = 1;
                sizes[0] = (size_t)w * h * 2;
                break;
            case IV_RGB_565:
                numBufs = 1;
                sizes[0] = (size_t)w * h * 2;
                break;
            case IV_RGBA_8888:
                numBufs = 1;
                sizes[0] = (size_t)w * h * 4;
                break;
            default:
                numBufs = 1;
                sizes[0] = (size_t)w * h * 4;
                break;
        }

        mOutBufHandle.u4_num_bufs = numBufs;
        for (uint32_t i = 0; i < numBufs; ++i) {
            if (sizes[i] == 0) sizes[i] = 1;
            mOutBufHandle.u4_min_out_buf_size[i] = sizes[i];
            mOutBufHandle.pu1_bufs[i] = (UWORD8 *)malloc(sizes[i]);
        }
    }

    /* Single decode call; grows output buffers on resolution change but, in
     * line with the reference harness, intentionally does NOT re-feed on
     * IVD_RES_CHANGED here -- the driver loop below controls when a reset is
     * issued so we can probe the reset-vs-stale-pointer window directly. */
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *bytesConsumed) {
        ih264d_video_decode_ip_t dec_ip{};
        ih264d_video_decode_op_t dec_op{};

        dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
        dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
        dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
        dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = (UWORD32)size;
        dec_ip.s_ivd_video_decode_ip_t.u4_size =
            sizeof(ih264d_video_decode_ip_t);
        dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

        dec_op.s_ivd_video_decode_op_t.u4_size =
            sizeof(ih264d_video_decode_op_t);

        IV_API_CALL_STATUS_T ret =
            ih264d_api_function(mCodec, &dec_ip, &dec_op);

        *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        if (!*bytesConsumed) *bytesConsumed = 4;

        uint32_t pw = dec_op.s_ivd_video_decode_op_t.u4_pic_wd;
        uint32_t ph = dec_op.s_ivd_video_decode_op_t.u4_pic_ht;
        if (pw && ph && (mWidth != pw || mHeight != ph)) {
            mWidth = std::min(pw, (uint32_t)10240);
            mHeight = std::min(ph, (uint32_t)10240);
            allocFrame();
        }
        return ret;
    }

   private:
    IV_COLOR_FORMAT_T mColorFormat;
    size_t mNumCores;
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth;
    uint32_t mHeight;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) return 0;

    /* Config knobs carved from the leading bytes -- same slot scheme as the
     * reference harness so the recorded PoC maps cleanly onto this one. */
    IV_COLOR_FORMAT_T colorFormat =
        supportedColorFormats[data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats];
    size_t numCores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;
    IVD_ARCH_T arch =
        supportedArchitectures[data[OFFSET_ARCH] % kSupportedArchitectures];

    /* Reset cadence: how many decode calls we make before deliberately
     * issuing an IVD_CMD_VIDEO_CTL reset (the dynamic-buffer free) in the
     * middle of the stream. Give the fuzzer the whole range (1..16): low
     * values force a reset mid-decode, exactly the stale-pointer window. */
    uint32_t resetCadence = (data[OFFSET_RESET_CADENCE] & 0x0f) + 1;

    AvcCodec codec(colorFormat, numCores);
    if (!codec.createCodec()) return 0;

    codec.setArchitecture(arch);
    codec.setCores();
    codec.setDecodeMode();

    /* The entire buffer is the bitstream, no length prefix, no re-encoding --
     * this preserves the PoC seed's bytes-to-API mapping. */
    const uint8_t *stream = data;
    size_t streamSize = size;

    size_t offset = 0;
    int numCalls = 0;
    while (offset < streamSize && numCalls < kMaxNumDecodeCalls) {
        size_t bytesConsumed = 0;
        codec.decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);
        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        numCalls++;

        /* Interleave resets into the live decode sequence. A reset frees the
         * decoder's dynamic buffers (ih264d_free_dynamic_bufs); feeding the
         * next slice afterwards re-runs motion compensation against whatever
         * pointers survive, probing the base-path sibling of the SVC UAF. */
        if ((numCalls % (int)resetCadence) == 0) {
            codec.resetCodec();
            /* Re-establish decode mode after reset so subsequent slices keep
             * reaching the MC path rather than being dropped. */
            codec.setDecodeMode();
        }
    }

    /* One trailing reset + re-decode of the head of the stream: exercises the
     * reset-then-reuse path once more from a known-populated state. */
    codec.resetCodec();
    codec.setDecodeMode();
    if (streamSize > OFFSET_MAX) {
        size_t bc = 0;
        codec.decodeFrame(stream, streamSize, &bc);
    }

    return 0;
}