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

#include <limits.h>
#include <vector>

/* This function is defined in the decoder source shown in the crash report,
 * but is not declared by the public headers included above. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

enum {
    OFFSET_COLOR_FORMAT = 6,
    OFFSET_NUM_CORES,
    OFFSET_ARCH,
    OFFSET_TGT_LAYER,
    OFFSET_MAX
};

void *alignedAlloc(void *, WORD32 alignment, WORD32 size) {
    void *p = nullptr;
    if (posix_memalign(&p, alignment, size) != 0) return nullptr;
    return p;
}

void alignedFree(void *, void *p) {
    free(p);
}

class Codec {
public:
    explicit Codec(IV_COLOR_FORMAT_T format)
        : handle_(nullptr), format_(format), width_(0), height_(0) {
        memset(&out_, 0, sizeof(out_));
        memset(buffers_, 0, sizeof(buffers_));
    }

    ~Codec() {
        if (handle_) {
            UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
            UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
            isvcd_api_function(handle_, ip, op);
        }
        for (void *p : buffers_) free(p);
    }

    bool create() {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = alignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = alignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
            return false;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if (!handle_) return false;
        handle_->u4_size = sizeof(*handle_);
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return true;
    }

    void setCores(UWORD32 cores) {
        UWORD32 ip[4] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IVD_CMD_CTL_SET_NUM_CORES, cores
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setArchitecture(IVD_ARCH_T arch) {
        UWORD32 ip[5] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(arch), 0
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setTargetLayer(UWORD32 layer) {
        /*
         * Supply storage for the complete control request. The four trailing
         * words describe dependency, quality, temporal and priority targets.
         */
        UWORD32 ip[7] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            ISVCD_CMD_CTL_SET_TGT_LAYER, layer, 0, 0, 0
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.e_vid_dec_mode = mode;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void reset() {
        UWORD32 ip[3] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IVD_CMD_CTL_RESET
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void decodeHeader(const uint8_t *data, size_t size) {
        ivd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        ip.pv_stream_buffer = const_cast<uint8_t *>(data);
        ip.u4_num_Bytes = static_cast<UWORD32>(size);
        op.s_ivd_video_decode_op_t.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
        updateFrame(op.s_ivd_video_decode_op_t);
    }

    /* The anchored path: the unmodified input is passed directly as the
     * reference decoder's decodeFrame passes it. */
    void decodeFrame(const uint8_t *data, size_t size, size_t *consumed) {
        ivd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        ip.u4_ts = 0;
        ip.pv_stream_buffer = const_cast<uint8_t *>(data);
        ip.u4_num_Bytes = static_cast<UWORD32>(size);
        ip.s_out_buffer = out_;
        op.s_ivd_video_decode_op_t.u4_size = sizeof(op);

        isvcd_api_function(handle_, &ip, &op);
        if ((op.s_ivd_video_decode_op_t.u4_error_code & 0xff) ==
            IVD_RES_CHANGED) {
            reset();
            op.s_ivd_video_decode_op_t.u4_size = sizeof(op);
            isvcd_api_function(handle_, &ip, &op);
        }

        const ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
        *consumed = result.u4_num_bytes_consumed;
        if (!*consumed) *consumed = 4;
        updateFrame(result);
    }

    /* Exercise the decoder entry point itself, using SVC-sized input and
     * output objects. In particular, a base ivd_video_decode_op_t on the
     * stack is NOT large enough for this function's output memset. */
    void decodeDirect(const uint8_t *data, size_t size) {
        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ivd_video_decode_ip_t &base = ip.s_ivd_video_decode_ip_t;
        base.u4_size = sizeof(ip);
        base.e_cmd = IVD_CMD_VIDEO_DECODE;
        base.u4_ts = 0;
        base.pv_stream_buffer = const_cast<uint8_t *>(data);
        base.u4_num_Bytes = static_cast<UWORD32>(size);
        base.s_out_buffer = out_;
        op.s_ivd_video_decode_op_t.u4_size = sizeof(op);
        isvcd_video_decode(handle_, &ip, &op);
        updateFrame(op.s_ivd_video_decode_op_t);
    }

private:
    void updateFrame(const ivd_video_decode_op_t &op) {
        if (!op.u4_pic_wd || !op.u4_pic_ht) return;
        UWORD32 w = std::min(op.u4_pic_wd, static_cast<UWORD32>(10240));
        UWORD32 h = std::min(op.u4_pic_ht, static_cast<UWORD32>(10240));
        if (w == width_ && h == height_) return;
        width_ = w;
        height_ = h;

        /* Keep pathological dimensions from causing harness-side OOM. */
        size_t pixels = static_cast<size_t>(w) * h;
        if (pixels > 16U * 1024U * 1024U) return;
        size_t capacity = pixels * 4 + 4096;
        for (unsigned i = 0; i < 3; ++i) {
            void *p = malloc(capacity);
            if (!p) return;
            free(buffers_[i]);
            buffers_[i] = p;
            out_.pu1_bufs[i] = static_cast<UWORD8 *>(p);
            out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(capacity);
        }
        out_.u4_num_bufs = 3;
    }

    iv_obj_t *handle_;
    IV_COLOR_FORMAT_T format_;
    ivd_out_bufdesc_t out_;
    void *buffers_[3];
    UWORD32 width_, height_;
};

void configure(Codec &codec, const uint8_t *data) {
    codec.setCores(data[OFFSET_NUM_CORES] % 4 + 1);
    codec.setArchitecture(
        kArchitectures[data[OFFSET_ARCH] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))]);
    codec.setTargetLayer(data[OFFSET_TGT_LAYER] % 2);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < OFFSET_MAX || size > UINT32_MAX - 64) return 0;

    IV_COLOR_FORMAT_T format =
        kFormats[data[OFFSET_COLOR_FORMAT] %
                 (sizeof(kFormats) / sizeof(kFormats[0]))];

    /*
     * Probe the CABAC enhancement-layer B-slice route before the anchored
     * call. Preserve the original stream as a prefix, then add a separate
     * Annex-B SVC extension NAL. Its CABAC body comes directly from the
     * mutable input; the B slice-type header remains in the container.
     */
    {
        std::vector<uint8_t> variant(data, data + size);
        const uint8_t b_slice_prefix[] = {
            0x00, 0x00, 0x00, 0x01,
            0x14,             // SVC coded-slice extension, non-reference
            0x80, 0x90, 0x03, // SVC extension: dependency layer 1
            0xa8              // first_mb=0, slice_type=B, pps_id=0
        };
        variant.insert(variant.end(), b_slice_prefix,
                       b_slice_prefix + sizeof(b_slice_prefix));
        variant.insert(variant.end(), data, data + size);
        variant.push_back(0x80);

        Codec probe(format);
        if (probe.create()) {
            configure(probe, data);
            probe.setMode(IVD_DECODE_HEADER);
            probe.decodeHeader(data, size);
            probe.setMode(IVD_DECODE_FRAME);
            probe.reset();
            probe.decodeDirect(variant.data(), variant.size());
        }
    }

    /* Keep the recorded PoC's original, unsplit bytes-to-API mapping. */
    Codec codec(format);
    if (!codec.create()) return 0;
    configure(codec, data);
    codec.setMode(IVD_DECODE_HEADER);
    codec.decodeHeader(data, size);
    codec.setMode(IVD_DECODE_FRAME);

    const uint8_t *cursor = data;
    size_t remaining = size;
    for (int i = 0; i < 100 && remaining; ++i) {
        size_t consumed = 0;
        codec.decodeFrame(cursor, remaining, &consumed);
        consumed = std::min(consumed, remaining);
        cursor += consumed;
        remaining -= consumed;
    }
    return 0;
}