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

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX,
};

static const int kSupportedColorFormats = NELEMENTS(supportedColorFormats);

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

class Codec {
   public:
    Codec(IV_COLOR_FORMAT_T colorFormat, size_t numCores);
    ~Codec();

    void createCodec();
    void deleteCodec();
    void setCores();
    void allocFrame();
    void freeFrame();
    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
                                     size_t *bytesConsumed);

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
    mCodec->pv_fxns = (void *) &ivd_api_function;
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

void Codec::setCores() {
    if (!mCodec) return;
    isvcd_ctl_set_num_cores_ip_t s_ctl_ip{};
    isvcd_ctl_set_num_cores_op_t s_ctl_op{};

    s_ctl_ip.e_cmd = IVD_CMD_VIDEO_CTL;
    s_ctl_ip.e_sub_cmd =
        (IVD_CONTROL_API_COMMAND_TYPE_T) IVD_CMD_CTL_SET_NUM_CORES;
    s_ctl_ip.u4_num_cores = (UWORD32) mNumCores;
    s_ctl_ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
    s_ctl_op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);

    ivd_api_function(mCodec, (void *) &s_ctl_ip, (void *) &s_ctl_op);
}

void Codec::allocFrame() {
    if (!mCodec) return;
    freeFrame();

    memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));

    isvcd_ctl_getbufinfo_ip_t ctl_ip{};
    isvcd_ctl_getbufinfo_op_t ctl_op{};

    ctl_ip.s_ivd_ctl_getbufinfo_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
    ctl_ip.s_ivd_ctl_getbufinfo_ip_t.e_sub_cmd = IVD_CMD_CTL_GETBUFINFO;
    ctl_ip.s_ivd_ctl_getbufinfo_ip_t.u4_size =
        sizeof(isvcd_ctl_getbufinfo_ip_t);
    ctl_op.s_ivd_ctl_getbufinfo_op_t.u4_size =
        sizeof(isvcd_ctl_getbufinfo_op_t);

    IV_API_CALL_STATUS_T ret =
        ivd_api_function(mCodec, (void *) &ctl_ip, (void *) &ctl_op);
    if (ret != IV_SUCCESS) return;

    mOutBufHandle.u4_num_bufs =
        ctl_op.s_ivd_ctl_getbufinfo_op_t.u4_min_num_out_bufs;
    for (uint32_t i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
        mOutBufHandle.u4_min_out_buf_size[i] =
            ctl_op.s_ivd_ctl_getbufinfo_op_t.u4_min_out_buf_size[i];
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
    if (!*bytesConsumed) *bytesConsumed = 4;

    if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
        dec_op.s_ivd_video_decode_op_t.u4_pic_ht &&
        (mWidth != dec_op.s_ivd_video_decode_op_t.u4_pic_wd ||
         mHeight != dec_op.s_ivd_video_decode_op_t.u4_pic_ht)) {
        mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd,
                          (UWORD32) 10240);
        mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht,
                           (UWORD32) 10240);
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
    size_t numCores = (data[OFFSET_NUM_CORES] % 4) + 1;

    Codec codec(colorFormat, numCores);
    codec.createCodec();

    codec.setCores();
    codec.allocFrame();

    size_t bytesConsumed = 0;
    size_t offset = 0;
    int decodeCalls = 0;
    const int kMaxNumDecodeCalls = 100;

    while (offset < size && decodeCalls < kMaxNumDecodeCalls) {
        const uint8_t *cur = data + offset;
        size_t remaining = size - offset;

        codec.decodeFrame(cur, remaining, &bytesConsumed);
        if (bytesConsumed == 0) bytesConsumed = 4;
        offset += bytesConsumed;
        decodeCalls++;
    }

    codec.deleteCodec();
    return 0;
}