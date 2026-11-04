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

#define ivd_api_function isvcd_api_function

static void *iv_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    (void) ctxt;
    void *buf = NULL;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

static void iv_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

class Codec {
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    void createCodec();
    void deleteCodec();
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

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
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

    ivd_api_function(mCodec, (void *) &ip, (void *) &op);
}

void Codec::allocFrame() {
    freeFrame();

    size_t sizeY = (size_t) mWidth * mHeight;
    size_t sizeUV = sizeY >> 2;
    if (sizeY == 0) {
        sizeY = 1;
        sizeUV = 1;
    }

    switch (mColorFormat) {
        case IV_YUV_420SP_UV:
        case IV_YUV_420SP_VU:
            mOutBufHandle.u4_num_bufs = 2;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
            mOutBufHandle.u4_min_out_buf_size[1] = sizeUV << 1;
            break;
        case IV_YUV_422ILE:
            mOutBufHandle.u4_num_bufs = 1;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY << 1;
            break;
        case IV_RGB_565:
            mOutBufHandle.u4_num_bufs = 1;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY << 1;
            break;
        case IV_RGBA_8888:
            mOutBufHandle.u4_num_bufs = 1;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY << 2;
            break;
        case IV_YUV_420P:
        default:
            mOutBufHandle.u4_num_bufs = 3;
            mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
            mOutBufHandle.u4_min_out_buf_size[1] = sizeUV;
            mOutBufHandle.u4_min_out_buf_size[2] = sizeUV;
            break;
    }

    for (uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
        mOutBufHandle.pu1_bufs[i] =
            (UWORD8 *) malloc(mOutBufHandle.u4_min_out_buf_size[i]);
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
    if (size < 1) {
        return 0;
    }

    Codec codec(IV_YUV_420P, 1);
    codec.createCodec();

    codec.setParams(IVD_DECODE_FRAME);
    codec.allocFrame();

    size_t offset = 0;
    const int kMaxNumDecodeCalls = 100;
    int calls = 0;
    while (offset < size && calls < kMaxNumDecodeCalls) {
        size_t bytesConsumed = 0;
        codec.decodeFrame(data + offset, size - offset, &bytesConsumed);
        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        calls++;
    }

    codec.deleteCodec();
    return 0;
}