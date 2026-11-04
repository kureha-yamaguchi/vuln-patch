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

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))
#define ivd_api_function isvcd_api_function

const IV_COLOR_FORMAT_T supportedColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

const IVD_ARCH_T supportedArchitectures[] = {
    ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

enum
{
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

const static int kSupportedColorFormats = NELEMENTS(supportedColorFormats);
const static int kSupportedArchitectures = NELEMENTS(supportedArchitectures);

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size)
{
    void *buf = NULL;
    (void) ctxt;
    if(0 != posix_memalign(&buf, alignment, size))
    {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf)
{
    (void) ctxt;
    free(buf);
}

class Codec
{
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    void createCodec();
    void deleteCodec();
    void resetCodec();
    void setCores();
    void setArchitecture(IVD_ARCH_T arch);
    void setTgtLayer(size_t tgtLayer);
    void setParams(IVD_VIDEO_DECODE_MODE_T mode);
    void allocFrame();
    void freeFrame();
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed);

   private:
    IV_COLOR_FORMAT_T mColorFormat;
    size_t mNumCores;
    iv_obj_t *mCodec;
    ivd_out_bufdesc_t mOutBufHandle;
    uint32_t mWidth;
    uint32_t mHeight;
};

Codec::Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores)
{
    mColorFormat = colorFormat;
    mNumCores = numCores;
    mCodec = nullptr;
    mWidth = 0;
    mHeight = 0;
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

Codec::~Codec() {}

void Codec::createCodec()
{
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
        ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if(ret != IV_SUCCESS)
    {
        mCodec = nullptr;
        return;
    }
    mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    mCodec->pv_fxns = (void *) &ivd_api_function;
    mCodec->u4_size = sizeof(iv_obj_t);
}

void Codec::deleteCodec()
{
    if(!mCodec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};

    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);

    ivd_api_function(mCodec, (void *) &delete_ip, (void *) &delete_op);
    mCodec = nullptr;
}

void Codec::resetCodec()
{
    if(!mCodec) return;
    ivd_ctl_reset_ip_t reset_ip{};
    ivd_ctl_reset_op_t reset_op{};

    reset_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    reset_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    reset_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    reset_op.u4_size = sizeof(ivd_ctl_reset_op_t);

    ivd_api_function(mCodec, (void *) &reset_ip, (void *) &reset_op);
}

void Codec::setCores()
{
    if(!mCodec) return;
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = mNumCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::setArchitecture(IVD_ARCH_T arch)
{
    if(!mCodec) return;
    isvcd_ctl_set_processor_ip_t ip{};
    isvcd_ctl_set_processor_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_PROCESSOR;
    ip.u4_arch = arch;
    ip.u4_soc = SOC_GENERIC;
    ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::setTgtLayer(size_t tgtLayer)
{
    if(!mCodec) return;
    isvcd_set_target_layer_ip_t ip{};
    isvcd_set_target_layer_op_t op{};

    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
    ip.u1_tgt_quality_id = 0;
    ip.u1_tgt_dependency_id = (UWORD8) tgtLayer;
    ip.u1_tgt_temp_id = 0;
    ip.u1_tgt_priority_id = 0;
    ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
    op.u4_size = sizeof(isvcd_set_target_layer_op_t);

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode)
{
    if(!mCodec) return;
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};

    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = mode;
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.u4_size = sizeof(ivd_ctl_set_config_ip_t);
    op.u4_size = sizeof(ivd_ctl_set_config_op_t);

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::freeFrame()
{
    for(int i = 0; i < 3; i++)
    {
        if(mOutBufHandle.pu1_bufs[i])
        {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
}

void Codec::allocFrame()
{
    freeFrame();

    size_t sizeY = (size_t) mWidth * mHeight;
    size_t sizeUV = sizeY >> 2;
    if(sizeY == 0)
    {
        sizeY = 1;
        sizeUV = 1;
    }

    switch(mColorFormat)
    {
        case IV_YUV_420SP_UV:
        case IV_YUV_420SP_VU:
            mOutBufHandle.u4_num_bufs = 2;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
            mOutBufHandle.u4_min_out_buf_size[1] = sizeUV << 1;
            mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY);
            mOutBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(sizeUV << 1);
            break;
        case IV_RGBA_8888:
            mOutBufHandle.u4_num_bufs = 1;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY * 4;
            mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY * 4);
            break;
        case IV_RGB_565:
            mOutBufHandle.u4_num_bufs = 1;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY * 2;
            mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY * 2);
            break;
        default:
            mOutBufHandle.u4_num_bufs = 3;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
            mOutBufHandle.u4_min_out_buf_size[1] = sizeUV;
            mOutBufHandle.u4_min_out_buf_size[2] = sizeUV;
            mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY);
            mOutBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(sizeUV);
            mOutBufHandle.pu1_bufs[2] = (UWORD8 *) malloc(sizeUV);
            break;
    }
}

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size,
                                        size_t *bytesConsumed)
{
    isvcd_video_decode_ip_t dec_ip{};
    isvcd_video_decode_op_t dec_op{};

    dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer = (void *) data;
    dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size;
    dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
    dec_ip.s_ivd_video_decode_ip_t.s_out_buffer = mOutBufHandle;

    dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);

    if(IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
    {
        resetCodec();
        ret = ivd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);
    }

    *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if(!*bytesConsumed) *bytesConsumed = 4;

    if(dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
       dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
       (mWidth != dec_op.s_ivd_video_decode_op_t.u4_pic_wd ||
        mHeight != dec_op.s_ivd_video_decode_op_t.u4_pic_ht))
    {
        mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd, (UWORD32) 10240);
        mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht, (UWORD32) 10240);
        allocFrame();
    }

    return ret;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < OFFSET_MAX) return 0;

    IV_COLOR_FORMAT_T colorFormat =
        supportedColorFormats[data[OFFSET_COLOR_FORMAT] % kSupportedColorFormats];
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;
    IVD_ARCH_T arch =
        supportedArchitectures[data[OFFSET_ARCH] % kSupportedArchitectures];
    size_t tgtLayer = data[OFFSET_TGT_LAYER] % 2;

    Codec *codec = new Codec(colorFormat, numCores);
    codec->createCodec();

    codec->setArchitecture(arch);
    codec->setCores();
    codec->setParams(IVD_DECODE_FRAME);
    codec->setTgtLayer(tgtLayer);

    // Drive the same payload (unchanged bytes) deeper via repeated decode calls,
    // exercising the SVC enhancement-layer inter-pred motion comp path that
    // can touch dynamic buffers freed during reset.
    size_t offset = 0;
    int numDecodeCalls = 0;
    const int kMaxNumDecodeCalls = 100;
    while(offset < size && numDecodeCalls < kMaxNumDecodeCalls)
    {
        size_t bytesConsumed = 0;
        codec->decodeFrame(data + offset, size - offset, &bytesConsumed);
        offset += bytesConsumed;
        numDecodeCalls++;
    }

    // Re-entrant exercise: reset and feed again to drive the free/realloc of
    // dynamic bufs through the inter-pred path a second time.
    codec->resetCodec();
    codec->setParams(IVD_DECODE_FRAME);
    codec->setTgtLayer(tgtLayer);

    offset = 0;
    numDecodeCalls = 0;
    while(offset < size && numDecodeCalls < kMaxNumDecodeCalls)
    {
        size_t bytesConsumed = 0;
        codec->decodeFrame(data + offset, size - offset, &bytesConsumed);
        offset += bytesConsumed;
        numDecodeCalls++;
    }

    codec->freeFrame();
    codec->deleteCodec();
    delete codec;

    return 0;
}