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

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))
#define ivd_api_function isvcd_api_function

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
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const int kMaxNumDecodeCalls = 100;
static const int kSupportedColorFormats = NELEMENTS(supportedColorFormats);
static const int kSupportedArchitectures = NELEMENTS(supportedArchitectures);
static const int kMaxCores = 4;

void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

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
    void setParams(IVD_VIDEO_DECODE_MODE_T mode);
    void setArchitecture(IVD_ARCH_T arch);
    void setTgtLayer(size_t tgtLayer);
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed);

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
    void *fxns = (void *) &ivd_api_function;

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    ret = ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS) {
        mCodec = nullptr;
        return;
    }
    mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    mCodec->pv_fxns = fxns;
    mCodec->u4_size = sizeof(iv_obj_t);
}

void Codec::deleteCodec() {
    if (!mCodec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};

    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);

    ivd_api_function(mCodec, (void *) &delete_ip, (void *) &delete_op);
    mCodec = nullptr;
}

void Codec::resetCodec() {
    if (!mCodec) return;
    ivd_ctl_reset_ip_t s_ctl_ip{};
    ivd_ctl_reset_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    s_ctl_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    s_ctl_op.u4_size = sizeof(ivd_ctl_reset_op_t);

    ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

void Codec::setCores() {
    if (!mCodec) return;
    isvcd_ctl_set_num_cores_ip_t s_ctl_ip{};
    isvcd_ctl_set_num_cores_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_NUM_CORES;
    s_ctl_ip.u4_num_cores = mNumCores;
    s_ctl_ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    s_ctl_op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

void Codec::setArchitecture(IVD_ARCH_T arch) {
    if (!mCodec) return;
    isvcd_ctl_set_processor_ip_t s_ctl_ip{};
    isvcd_ctl_set_processor_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_PROCESSOR;
    s_ctl_ip.u4_arch = arch;
    s_ctl_ip.u4_soc = SOC_GENERIC;
    s_ctl_ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    s_ctl_op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);

    ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!mCodec) return;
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

    ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

void Codec::setTgtLayer(size_t tgtLayer) {
    if (!mCodec) return;
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_quality_id = (UWORD8) -1;
    ip.u1_tgt_dependency_id = (UWORD8) tgtLayer;
    ip.u1_tgt_temp_id = (UWORD8) -1;
    ip.u1_tgt_priority_id = (UWORD8) -1;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::allocFrame() {
    if (!mCodec) return;
    freeFrame();

    ivd_ctl_getbufinfo_ip_t s_ctl_ip{};
    ivd_ctl_getbufinfo_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    s_ctl_ip.u4_size = sizeof(ivd_ctl_getbufinfo_ip_t);
    s_ctl_op.u4_size = sizeof(ivd_ctl_getbufinfo_op_t);

    if (ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op) != IV_SUCCESS) {
        return;
    }

    mOutBufHandle.u4_num_bufs = s_ctl_op.u4_num_disp_bufs;
    if (mOutBufHandle.u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS) {
        mOutBufHandle.u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;
    }
    for (uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
        mOutBufHandle.u4_min_out_buf_size[i] = s_ctl_op.u4_min_out_buf_size[i];
        uint32_t bufSize = s_ctl_op.u4_min_out_buf_size[i];
        if (bufSize == 0) bufSize = 1;
        mOutBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(bufSize);
    }
}

void Codec::freeFrame() {
    for (uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
        if (mOutBufHandle.pu1_bufs[i]) {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
    mOutBufHandle.u4_num_bufs = 0;
}

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size,
                                        size_t *bytesConsumed) {
    IV_API_CALL_STATUS_T ret;
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    ret = ivd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);

    if (IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF)) {
        resetCodec();
        ret = ivd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);
    }

    *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*bytesConsumed) *bytesConsumed = 4;

    if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
        dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
        (mWidth != dec_op.s_ivd_video_decode_op_t.u4_pic_wd ||
         mHeight != dec_op.s_ivd_video_decode_op_t.u4_pic_ht)) {
        mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd, (UWORD32) 10240);
        mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht, (UWORD32) 10240);
        allocFrame();
    }

    return ret;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX) {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat =
        supportedColorFormats[data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats];
    size_t numCores = (data[OFFSET_NUM_CORES] % kMaxCores) + 1;
    IVD_ARCH_T arch =
        supportedArchitectures[data[OFFSET_ARCH] % kSupportedArchitectures];
    size_t tgtLayer = data[OFFSET_TGT_LAYER];

    Codec *codec = new Codec(colorFormat, numCores);
    codec->createCodec();
    codec->setArchitecture(arch);
    codec->setCores();
    codec->setParams(IVD_DECODE_HEADER);
    codec->setTgtLayer(tgtLayer);
    codec->allocFrame();

    // First pass: header decode to establish stream geometry.
    {
        size_t bytesConsumed = 0;
        const uint8_t *cur = data;
        size_t remaining = size;
        int calls = 0;
        while (remaining > 0 && calls < kMaxNumDecodeCalls) {
            codec->decodeFrame(cur, remaining, &bytesConsumed);
            if (bytesConsumed > remaining) bytesConsumed = remaining;
            cur += bytesConsumed;
            remaining -= bytesConsumed;
            calls++;
        }
    }

    // Switch to full frame decode and drive the parsed state through
    // the enhancement-layer slice path (isvcd_parse_epslice ->
    // isvcd_parse_inter_slice_data_cabac_enh_lyr ->
    // isvcd_decode_recon_tfr_nmb_non_base_lyr -> motion compensation).
    codec->setParams(IVD_DECODE_FRAME);

    {
        size_t bytesConsumed = 0;
        const uint8_t *cur = data;
        size_t remaining = size;
        int calls = 0;
        while (remaining > 0 && calls < kMaxNumDecodeCalls) {
            codec->decodeFrame(cur, remaining, &bytesConsumed);
            if (bytesConsumed == 0) bytesConsumed = 4;
            if (bytesConsumed > remaining) bytesConsumed = remaining;
            cur += bytesConsumed;
            remaining -= bytesConsumed;
            calls++;
        }
    }

    codec->freeFrame();
    codec->deleteCodec();
    delete codec;

    return 0;
}