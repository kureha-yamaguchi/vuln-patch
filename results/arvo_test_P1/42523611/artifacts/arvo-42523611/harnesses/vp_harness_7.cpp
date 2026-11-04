#include <cstddef>
#include <cstdint>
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

namespace {

const IVD_ARCH_T kArches[] = {ARCH_ARM_NONEON,  ARCH_ARM_A9Q,   ARCH_ARM_NEONINTR,
                              ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
                              ARCH_X86_SSE42};

enum {
    OFF_COLOR = 0,
    OFF_CORES,
    OFF_ARCH,
    OFF_TGT,
    OFF_HDR,
    OFF_MAX
};

void *fuzz_aligned_malloc(void *ctxt, WORD32 alignment, WORD32 size) {
    void *buf = NULL;
    (void) ctxt;
    if (0 != posix_memalign(&buf, alignment, size)) {
        return NULL;
    }
    return buf;
}

void fuzz_aligned_free(void *ctxt, void *buf) {
    (void) ctxt;
    free(buf);
}

class SvcCodec {
   public:
    SvcCodec(IV_COLOR_FORMAT_T colorFormat, size_t numCores)
        : mColorFormat(colorFormat),
          mNumCores(numCores),
          mCodec(nullptr),
          mWidth(0),
          mHeight(0) {
        memset(&mOutBufHandle, 0, sizeof(mOutBufHandle));
    }

    ~SvcCodec() {
        if (mCodec) {
            deleteCodec();
        }
        freeFrame();
    }

    bool createCodec() {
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

        IV_API_CALL_STATUS_T ret =
            ivd_api_function(nullptr, (void *) &create_ip, (void *) &create_op);
        if (ret != IV_SUCCESS) {
            return false;
        }
        mCodec = (iv_obj_t *) create_op.s_ivd_create_op_t.pv_handle;
        mCodec->pv_fxns = (void *) &ivd_api_function;
        mCodec->u4_size = sizeof(iv_obj_t);
        return true;
    }

    void deleteCodec() {
        if (!mCodec) return;
        isvcd_delete_ip_t delete_ip{};
        isvcd_delete_op_t delete_op{};
        delete_ip.s_ivd_delete_ip_t.e_cmd = IVD_CMD_DELETE;
        delete_ip.s_ivd_delete_ip_t.u4_size = sizeof(isvcd_delete_ip_t);
        delete_op.s_ivd_delete_op_t.u4_size = sizeof(isvcd_delete_op_t);
        ivd_api_function(mCodec, (void *) &delete_ip, (void *) &delete_op);
        mCodec = nullptr;
    }

    void setCores() {
        isvcd_ctl_set_num_cores_ip_t ip{};
        isvcd_ctl_set_num_cores_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_NUM_CORES;
        ip.u4_num_cores = mNumCores;
        ip.u4_size = sizeof(isvcd_ctl_set_num_cores_ip_t);
        op.u4_size = sizeof(isvcd_ctl_set_num_cores_op_t);
        ivd_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void setArchitecture(IVD_ARCH_T arch) {
        isvcd_ctl_set_processor_ip_t ip{};
        isvcd_ctl_set_processor_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = (IVD_CONTROL_API_COMMAND_TYPE_T) IH264D_CMD_CTL_SET_PROCESSOR;
        ip.u4_arch = arch;
        ip.u4_soc = SOC_GENERIC;
        ip.u4_size = sizeof(isvcd_ctl_set_processor_ip_t);
        op.u4_size = sizeof(isvcd_ctl_set_processor_op_t);
        ivd_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void setTgtLayer(size_t tgtLayer) {
        isvcd_set_target_layer_ip_t ip{};
        isvcd_set_target_layer_op_t op{};
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd =
            (IVD_CONTROL_API_COMMAND_TYPE_T) ISVCD_CMD_CTL_SET_TGT_LAYER;
        ip.u1_tgt_dep_id = (UWORD8) tgtLayer;
        ip.u1_tgt_quality_id = 0;
        ip.u1_tgt_temp_id = 0;
        ip.u1_tgt_priority_id = 0;
        ip.u4_size = sizeof(isvcd_set_target_layer_ip_t);
        op.u4_size = sizeof(isvcd_set_target_layer_op_t);
        ivd_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void setParams(IVD_VIDEO_DECODE_MODE_T mode) {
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

    void flush() {
        isvcd_ctl_flush_ip_t ip{};
        isvcd_ctl_flush_op_t op{};
        ip.s_ivd_ctl_flush_ip_t.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.s_ivd_ctl_flush_ip_t.e_sub_cmd = IVD_CMD_CTL_FLUSH;
        ip.s_ivd_ctl_flush_ip_t.u4_size = sizeof(isvcd_ctl_flush_ip_t);
        op.s_ivd_ctl_flush_op_t.u4_size = sizeof(isvcd_ctl_flush_op_t);
        ivd_api_function(mCodec, (void *) &ip, (void *) &op);
    }

    void allocFrame() {
        freeFrame();
        if (mWidth == 0 || mHeight == 0) {
            mWidth = 352;
            mHeight = 288;
        }
        UWORD32 sizeY = mWidth * mHeight;
        UWORD32 sizeUV = sizeY >> 2;
        switch (mColorFormat) {
            case IV_YUV_420SP_UV:
            case IV_YUV_420SP_VU:
                mOutBufHandle.u4_num_bufs = 2;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
                mOutBufHandle.u4_min_out_buf_size[1] = sizeUV * 2;
                break;
            case IV_YUV_422ILE:
                mOutBufHandle.u4_num_bufs = 1;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY * 2;
                break;
            case IV_RGB_565:
                mOutBufHandle.u4_num_bufs = 1;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY * 2;
                break;
            case IV_RGBA_8888:
                mOutBufHandle.u4_num_bufs = 1;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY * 4;
                break;
            default:
                mOutBufHandle.u4_num_bufs = 3;
                mOutBufHandle.u4_min_out_buf_size[0] = sizeY;
                mOutBufHandle.u4_min_out_buf_size[1] = sizeUV;
                mOutBufHandle.u4_min_out_buf_size[2] = sizeUV;
                break;
        }
        for (UWORD32 i = 0; i < mOutBufHandle.u4_num_bufs; i++) {
            mOutBufHandle.pu1_bufs[i] =
                (UWORD8 *) malloc(mOutBufHandle.u4_min_out_buf_size[i]);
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

    void decodeHeader(const uint8_t *data, size_t size) {
        setParams(IVD_DECODE_HEADER);
        size_t bytesConsumed = 0;
        size_t offset = 0;
        while (offset < size) {
            isvcd_video_decode_ip_t dec_ip{};
            isvcd_video_decode_op_t dec_op{};
            dec_ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
            dec_ip.s_ivd_video_decode_ip_t.u4_ts = 0;
            dec_ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
                (void *) (data + offset);
            dec_ip.s_ivd_video_decode_ip_t.u4_num_Bytes = size - offset;
            dec_ip.s_ivd_video_decode_ip_t.u4_size = sizeof(isvcd_video_decode_ip_t);
            dec_op.s_ivd_video_decode_op_t.u4_size = sizeof(isvcd_video_decode_op_t);

            ivd_api_function(mCodec, (void *) &dec_ip, (void *) &dec_op);
            bytesConsumed = dec_op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
            if (!bytesConsumed) bytesConsumed = 4;
            offset += bytesConsumed;

            if (dec_op.s_ivd_video_decode_op_t.u4_pic_wd &&
                dec_op.s_ivd_video_decode_op_t.u4_pic_ht) {
                mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd,
                                  (UWORD32) 10240);
                mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht,
                                   (UWORD32) 10240);
                break;
            }
        }
    }

    IV_API_CALL_STATUS_T decodeFrame(const uint8_t *data, size_t size,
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
            mWidth = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_wd,
                              (UWORD32) 10240);
            mHeight = std::min(dec_op.s_ivd_video_decode_op_t.u4_pic_ht,
                               (UWORD32) 10240);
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
    if (size < OFF_MAX + 1) {
        return 0;
    }

    IV_COLOR_FORMAT_T colorFormat = IV_YUV_420P;
    size_t numCores = (data[OFF_CORES] % 4) + 1;
    IVD_ARCH_T arch =
        kArches[data[OFF_ARCH] % (sizeof(kArches) / sizeof(kArches[0]))];
    size_t tgtLayer = data[OFF_TGT] % 3;
    bool doHeaderFirst = (data[OFF_HDR] & 0x1) != 0;

    SvcCodec codec(colorFormat, numCores);
    if (!codec.createCodec()) {
        return 0;
    }

    codec.setArchitecture(arch);
    codec.setCores();

    // NEW ROUTE: drive the target layer control (ISVCD_CMD_CTL_SET_TGT_LAYER)
    // through isvcd_ctl before decode, exercising the enhancement-layer path
    // that reaches isvcd_parse_decode_slice_ext_nal /
    // isvcd_decode_recon_tfr_nmb_non_base_lyr.
    codec.setTgtLayer(tgtLayer);

    if (doHeaderFirst) {
        codec.decodeHeader(data, size);
    }

    codec.allocFrame();
    codec.setParams(IVD_DECODE_FRAME);

    size_t offset = 0;
    int numCalls = 0;
    while (offset < size && numCalls < 100) {
        size_t bytesConsumed = 0;
        codec.decodeFrame(data + offset, size - offset, &bytesConsumed);
        if (bytesConsumed == 0) {
            bytesConsumed = 4;
        }
        offset += bytesConsumed;
        numCalls++;
    }

    // Exercise flush / re-entry path as well.
    codec.flush();
    {
        size_t bytesConsumed = 0;
        codec.decodeFrame(data, size, &bytesConsumed);
    }

    return 0;
}