/******************************************************************************
 * SVC decoder fuzzer harness — variant-analysis sibling-bug probe.
 * Keeps the reference harness's byte-to-API mapping for the main input, and
 * drives the parsed state deeper through repeated decode calls.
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

#define NELEMENTS(x) (sizeof(x) / sizeof(x[0]))
#define ivd_api_function isvcd_api_function

const IV_COLOR_FORMAT_T supportedColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

enum
{
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

const static int kMaxNumDecodeCalls = 100;
const static int kSupportedColorFormats = NELEMENTS(supportedColorFormats);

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
    void setCores();
    void allocFrame();
    void freeFrame();
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed);
    void setParams(IVD_VIDEO_DECODE_MODE_T mode);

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
    IV_API_CALL_STATUS_T ret;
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

    ret = ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if(ret != IV_SUCCESS)
    {
        mCodec = nullptr;
        return;
    }
    mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    if(mCodec)
    {
        mCodec->pv_fxns = (void *) &ivd_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
    }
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

void Codec::setCores()
{
    if(!mCodec) return;
    isvcd_ctl_set_num_cores_ip_t ip{};
    isvcd_ctl_set_num_cores_op_t op{};
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    ip.u4_num_cores = (UWORD32) mNumCores;
    ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode)
{
    if(!mCodec) return;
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
    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::allocFrame()
{
    if(!mCodec) return;
    freeFrame();

    isvcd_ctl_getbufinfo_ip_t ip{};
    isvcd_ctl_getbufinfo_op_t op{};
    ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ip.s_ivd_ctl_getbufinfo_ip_t.u4_size = sizeof(isvcd_ctl_getbufinfo_ip_t);
    op.s_ivd_ctl_getbufinfo_op_t.u4_size = sizeof(isvcd_ctl_getbufinfo_op_t);
    if(ivd_api_function(mCodec, (void *) &ip, (void *) &op) != IV_SUCCESS) return;

    mOutBufHandle.u4_num_bufs = op.s_ivd_ctl_getbufinfo_op_t.u4_num_disp_bufs;
    if(mOutBufHandle.u4_num_bufs > IVD_VIDDEC_MAX_IO_BUFFERS)
        mOutBufHandle.u4_num_bufs = IVD_VIDDEC_MAX_IO_BUFFERS;

    for(uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++)
    {
        mOutBufHandle.u4_min_out_buf_size[i] =
            op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        UWORD32 sz = op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
        if(sz == 0) sz = 1;
        mOutBufHandle.pu1_bufs[i] = (UWORD8 *) malloc(sz);
    }
}

void Codec::freeFrame()
{
    for(uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++)
    {
        if(mOutBufHandle.pu1_bufs[i])
        {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
    mOutBufHandle.u4_num_bufs = 0;
}

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size,
                                        size_t *bytesConsumed)
{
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

    Codec codec(colorFormat, numCores);
    codec.createCodec();
    codec.setCores();
    codec.setParams(IVD_DECODE_FRAME);
    codec.allocFrame();

    size_t bytesConsumed = 0;
    int numCalls = 0;
    const uint8_t *cur = data;
    size_t remaining = size;

    while(remaining > 0 && numCalls < kMaxNumDecodeCalls)
    {
        bytesConsumed = 0;
        codec.decodeFrame(cur, remaining, &bytesConsumed);
        if(bytesConsumed == 0) bytesConsumed = 4;
        if(bytesConsumed > remaining) bytesConsumed = remaining;
        cur += bytesConsumed;
        remaining -= bytesConsumed;
        numCalls++;
    }

    codec.freeFrame();
    codec.deleteCodec();
    return 0;
}