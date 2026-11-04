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

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))
#define ivd_api_function isvcd_api_function

static const IV_COLOR_FORMAT_T supportedColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

static const IVD_ARCH_T supportedArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const int kMaxNumDecodeCalls = 100;
static const int kSupportedColorFormats = NELEMENTS(supportedColorFormats);
static const int kSupportedArchitectures = NELEMENTS(supportedArchitectures);
static const int kMaxCores = 4;
static const int kMaxTgtLayer = 2;

void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void)ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

void iv_aligned_free(void *ctxt, void *buf) {
    (void)ctxt;
    free(buf);
}

/* ------------------------------------------------------------------ */
/* Minimal SVC codec wrapper mirroring the reference harness mapping   */
/* ------------------------------------------------------------------ */

namespace {

class Codec {
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    void createCodec();
    void deleteCodec();
    void resetCodec();
    void setCores();
    void allocFrame();
    void freeFrame();
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed);
    void setParams(IVD_VIDEO_DECODE_MODE_T mode);
    void setArchitecture(IVD_ARCH_T arch);
    void setTgtLayer(size_t tgtLayer);
    void videoCtlReset();

   private:
    IV_COLOR_FORMAT_T mColorFormat;
    size_t mNumCores;
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth;
    uint32_t mHeight;
};

Codec::Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores) {
    mColorFormat = colorFormat;
    mNumCores = numCores;
    mCodec = nullptr;
    mWidth = 0;
    mHeight = 0;
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

Codec::~Codec() {}

void Codec::createCodec() {
    IV_API_CALL_STATUS_T ret;
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};
    void *fxns = (void *)&ivd_api_function;

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    ret = ivd_api_function(nullptr, (void *)&create_ip, (void *)&create_op);
    if (ret != IV_SUCCESS) {
        mCodec = nullptr;
        return;
    }
    mCodec = (iv_obj_t *)create_op.s_ivd_create_op_t.pv_handle;
    if (mCodec) {
        mCodec->pv_fxns = fxns;
        mCodec->u4_size = sizeof(iv_obj_t);
    }
}

void Codec::deleteCodec() {
    if (!mCodec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};

    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);

    ivd_api_function(mCodec, (void *)&delete_ip, (void *)&delete_op);
    mCodec = nullptr;
}

void Codec::resetCodec() {
    if (!mCodec) return;
    ivd_ctl_reset_ip_t reset_ip{};
    ivd_ctl_reset_op_t reset_op{};

    reset_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    reset_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    reset_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    reset_op.u4_size = sizeof(ivd_ctl_reset_op_t);

    ivd_api_function(mCodec, (void *)&reset_ip, (void *)&reset_op);
}

/* Explicit VIDEO_CTL reset as an extra exploration path.  This is the exact
 * command (isvcd_ctl -> isvcd_reset -> isvcd_init_decoder ->
 * isvcd_free_dynamic_bufs) named in the root-cause free stack.  Issuing it
 * between / around decode calls is the mechanism that frees dynamic buffers
 * while downstream state still points into them. */
void Codec::videoCtlReset() { resetCodec(); }

void Codec::setCores() {
    if (!mCodec) return;
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = mNumCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    ivd_api_function(mCodec, (void *)&ip, (void *)&op);
}

void Codec::setArchitecture(IVD_ARCH_T arch) {
    if (!mCodec) return;
    isvcd_ctl_set_processor_ip_t ip{};
    isvcd_ctl_set_processor_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);

    ivd_api_function(mCodec, (void *)&ip, (void *)&op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!mCodec) return;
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

    ivd_api_function(mCodec, (void *)&ip, (void *)&op);
}

void Codec::setTgtLayer(size_t tgtLayer) {
    if (!mCodec) return;
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T)ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_dep_id = (UWORD8)tgtLayer;
    ip.u1_tgt_quality_id = 15;
    ip.u1_tgt_temp_id = 7;
    ip.u1_tgt_priority_id = 63;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);

    ivd_api_function(mCodec, (void *)&ip, (void *)&op);
}

void Codec::allocFrame() {
    if (!mCodec) return;
    freeFrame();

    size_t sizes[4] = {0};
    size_t num_bufs = 0;

    uint32_t w = mWidth ? mWidth : 1920;
    uint32_t h = mHeight ? mHeight : 1080;

    switch (mColorFormat) {
        case IV_YUV_420SP_UV:
        case IV_YUV_420SP_VU:
            sizes[0] = w * h;
            sizes[1] = w * h >> 1;
            num_bufs = 2;
            break;
        case IV_YUV_422ILE:
            sizes[0] = w * h * 2;
            num_bufs = 1;
            break;
        case IV_RGB_565:
            sizes[0] = w * h * 2;
            num_bufs = 1;
            break;
        case IV_RGBA_8888:
            sizes[0] = w * h * 4;
            num_bufs = 1;
            break;
        case IV_YUV_420P:
        default:
            sizes[0] = w * h;
            sizes[1] = w * h >> 2;
            sizes[2] = w * h >> 2;
            num_bufs = 3;
            break;
    }

    mOutBufHandle.u4_num_bufs = num_bufs;
    for (size_t i = 0; i < num_bufs; ++i) {
        mOutBufHandle.u4_min_out_buf_size[i] = sizes[i];
        mOutBufHandle.pu1_bufs[i] = (UWORD8 *)malloc(sizes[i] ? sizes[i] : 1);
    }
}

void Codec::freeFrame() {
    for (size_t i = 0; i < mOutBufHandle.u4_num_bufs; ++i) {
        if (mOutBufHandle.pu1_bufs[i]) {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size,
                                        size_t *bytesConsumed) {
    IV_API_CALL_STATUS_T ret;
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *)data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    ret = ivd_api_function(mCodec, (void *)&dec_ip, (void *)&dec_op);

    /* In case of change in resolution, reset codec and feed the same data
     * again.  This reset-then-decode is exactly the sequence that frees the
     * dynamic buffers while the slice state is replayed against them. */
    if (IVD_RES_CHANGED ==
        (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
        resetCodec();
        ret = ivd_api_function(mCodec, (void *)&dec_ip, (void *)&dec_op);
    }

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

}  // namespace

/* ------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    /* Keep the reference harness's byte-to-option mapping EXACTLY so the
     * recorded PoC lands on the same branch.  The option bytes live at fixed
     * offsets and the bitstream payload begins at OFFSET_MAX. */
    size_t colorIdx = data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats;
    IV_COLOR_FORMAT_T colorFormat = supportedColorFormats[colorIdx];

    size_t numCores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;

    size_t archIdx = data[OFFSET_ARCH] % kSupportedArchitectures;
    IVD_ARCH_T arch = supportedArchitectures[archIdx];

    size_t tgtLayer = data[OFFSET_TGT_LAYER] % kMaxTgtLayer;

    Codec codec(colorFormat, numCores);
    codec.createCodec();
    codec.setArchitecture(arch);
    codec.setParams(IVD_DECODE_FRAME);
    codec.setCores();
    codec.setTgtLayer(tgtLayer);
    codec.allocFrame();

    /* The payload for decode, same split as the reference harness. */
    const uint8_t *payload = data + OFFSET_MAX;
    size_t payloadSize = size - OFFSET_MAX;

    size_t offset = 0;
    int numDecodeCalls = 0;

    /* EXPLORATION: the H7 root cause is a reset (VIDEO_CTL / isvcd_reset ->
     * isvcd_free_dynamic_bufs) happening between or around decode calls while
     * slice state still references the freed dynamic buffers.  We carve a
     * reset cadence from the option bytes and give libFuzzer the whole range,
     * firing resets interleaved with the ongoing decode loop so the same
     * parsed slice state is driven against reallocated / freed buffers.  The
     * primary decode loop keeps the reference harness's mapping intact so the
     * seeded PoC still fires through its original path. */
    uint8_t resetMask = data[OFFSET_ARCH];      /* full fuzz range */
    uint8_t resetPeriod = (data[OFFSET_NUM_CORES] & 0x7) + 1;

    while (offset < payloadSize && numDecodeCalls < kMaxNumDecodeCalls) {
        size_t bytesConsumed = 0;
        codec.decodeFrame(payload + offset, payloadSize - offset,
                          &bytesConsumed);

        offset += bytesConsumed;
        numDecodeCalls++;

        /* Interleave VIDEO_CTL resets.  A reset here frees dynamic buffers;
         * the subsequent decode call re-enters slice decode which may still
         * hold stale ps_pred->pu1_y_ref pointers -> motion compensation UAF. */
        if ((numDecodeCalls % resetPeriod) == 0) {
            if (resetMask & 0x1) {
                codec.videoCtlReset();
            }
            if (resetMask & 0x2) {
                /* Re-feed the current window immediately after the reset,
                 * exercising decode-against-freed-buffers directly. */
                size_t bc2 = 0;
                if (offset < payloadSize) {
                    codec.decodeFrame(payload + offset,
                                      payloadSize - offset, &bc2);
                    offset += bc2;
                    numDecodeCalls++;
                }
            }
        }
    }

    /* Final flush-style exploration: reset once more then attempt a decode of
     * the head of the payload, which replays slice state over freed buffers. */
    if (resetMask & 0x4) {
        codec.videoCtlReset();
        size_t bc = 0;
        codec.decodeFrame(payload, payloadSize, &bc);
    }

    codec.deleteCodec();
    codec.freeFrame();
    return 0;
}