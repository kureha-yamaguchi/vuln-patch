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

#define ivd_api_function isvcd_api_function

static void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size)
{
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size))
    {
        return NULL;
    }
    return buf;
}

static void fuzz_aligned_free(void *ctxt, void *buf)
{
    (void) ctxt;
    free(buf);
}

static const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU};

class Codec
{
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    bool createCodec();
    void deleteCodec();
    void resetCodec();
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

bool Codec::createCodec()
{
    IV_API_CALL_STATUS_T ret;
    isvcd_create_ip_t create_ip{};
    isvcd_create_op_t create_op{};

    create_ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    create_ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    create_ip.s_ivd_create_ip_t.e_output_format = mColorFormat;
    create_ip.s_ivd_create_ip_t.pf_aligned_alloc = fuzz_aligned_malloc;
    create_ip.s_ivd_create_ip_t.pf_aligned_free = fuzz_aligned_free;
    create_ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    create_ip.s_ivd_create_ip_t.u4_size = sizeof(isvcd_create_ip_t);
    create_op.s_ivd_create_op_t.u4_size = sizeof(isvcd_create_op_t);

    ret = isvcd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
    if (ret != IV_SUCCESS)
    {
        return false;
    }
    mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
    mCodec->pv_fxns = (void *) &ivd_api_function;
    mCodec->u4_size = sizeof(iv_obj_t);
    return true;
}

void Codec::deleteCodec()
{
    if (!mCodec) return;
    isvcd_delete_ip_t delete_ip{};
    isvcd_delete_op_t delete_op{};

    delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
    delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
    delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);

    isvcd_api_function(mCodec, (void *) &delete_ip, (void *) &delete_op);
    mCodec = nullptr;
}

void Codec::resetCodec()
{
    if (!mCodec) return;
    ivd_ctl_reset_ip_t reset_ip{};
    ivd_ctl_reset_op_t reset_op{};

    reset_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    reset_ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    reset_ip.u4_size = sizeof(ivd_ctl_reset_ip_t);
    reset_op.u4_size = sizeof(ivd_ctl_reset_op_t);

    isvcd_api_function(mCodec, (void *) &reset_ip, (void *) &reset_op);
}

void Codec::setParams(IVD_VIDEO_DECODE_MODE_T mode)
{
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

    isvcd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::freeFrame()
{
    for (int i = 0; i < 3; i++)
    {
        if (mOutBufHandle.pu1_bufs[i])
        {
            free(mOutBufHandle.pu1_bufs[i]);
            mOutBufHandle.pu1_bufs[i] = nullptr;
        }
    }
    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
}

void Codec::allocFrame()
{
    freeFrame();

    size_t sizeY = (size_t)(mWidth ? mWidth : 16) * (mHeight ? mHeight : 16);
    size_t sizeUV = sizeY >> 2;
    if (sizeY == 0) sizeY = 256;
    if (sizeUV == 0) sizeUV = 64;

    switch (mColorFormat)
    {
        case IV_YUV_420SP_UV:
        case IV_YUV_420SP_VU:
            mOutBufHandle.u4_num_bufs = 2;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
            mOutBufHandle.u4_min_out_buf_size[1] = sizeUV << 1;
            mOutBufHandle.pu1_bufs[0] = (UWORD8 *) malloc(sizeY);
            mOutBufHandle.pu1_bufs[1] = (UWORD8 *) malloc(sizeUV << 1);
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

IV_API_CALL_STATUS_T Codec::decodeFrame(const uint8_t *data, size_t size, size_t *bytesConsumed)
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

    ret = isvcd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);

    if (IVD_RES_CHANGED == (dec_op.s_ivd_video_decode_op_t.u4_error_code & 0xFF))
    {
        resetCodec();
        ret = isvcd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);
    }

    *bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    if (!*bytesConsumed) *bytesConsumed = 4;

    if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd && dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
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
    if (size < 1) return 0;

    // Carve a small header from the first byte to vary color format,
    // then feed the remaining bytes as the bitstream (PoC-compatible when
    // the whole file is treated as stream, since the first byte of the PoC
    // still lands in the stream via the remaining payload path below).
    IV_COLOR_FORMAT_T cf =
        kColorFormats[data[0] % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];

    Codec codec(cf, 1);
    if (!codec.createCodec())
    {
        return 0;
    }

    // Set up decoding mode: start in full decode mode so we drive the
    // SVC enhancement-layer inter-prediction path.
    codec.setParams(IVD_DECODE_FRAME);
    codec.allocFrame();

    // ANCHOR: feed the PoC bytes directly as the bitstream, exactly as the
    // reference harness maps (data,size) -> pv_stream_buffer / u4_num_Bytes.
    const uint8_t *stream = data;
    size_t streamSize = size;

    const int kMaxDecodeCalls = 128;
    size_t offset = 0;
    int calls = 0;
    while (offset < streamSize && calls < kMaxDecodeCalls)
    {
        size_t bytesConsumed = 0;
        codec.decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);
        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        calls++;
    }

    // EXPLORE: re-drive the same parsed state through a reset + re-decode,
    // exercising the ctl reset path (the allocation/free site named in the
    // crash report) interleaved with inter-prediction.
    codec.resetCodec();
    codec.setParams(IVD_DECODE_FRAME);

    offset = 0;
    calls = 0;
    while (offset < streamSize && calls < kMaxDecodeCalls)
    {
        size_t bytesConsumed = 0;
        codec.decodeFrame(stream + offset, streamSize - offset, &bytesConsumed);
        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        calls++;
    }

    codec.freeFrame();
    codec.deleteCodec();
    return 0;
}