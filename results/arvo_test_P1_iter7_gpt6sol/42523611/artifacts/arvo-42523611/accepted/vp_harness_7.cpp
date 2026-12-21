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

#include <vector>

namespace {

constexpr size_t kMaxDecodeCalls = 100;
constexpr size_t kOutputBufferSize = 8 * 1024 * 1024;

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 bytes) {
    void *p = nullptr;
    if (posix_memalign(&p, alignment, bytes) != 0) return nullptr;
    return p;
}

void iv_aligned_free(void *, void *p) {
    free(p);
}

class Codec {
public:
    explicit Codec(IV_COLOR_FORMAT_T format)
        : format_(format),
          y_(new uint8_t[kOutputBufferSize]),
          u_(new uint8_t[kOutputBufferSize]),
          v_(new uint8_t[kOutputBufferSize]) {
        memset(&out_, 0, sizeof(out_));
        out_.u4_num_bufs =
            (format == IV_YUV_420SP_UV || format == IV_YUV_420SP_VU) ? 2 : 3;
        out_.pu1_bufs[0] = y_.get();
        out_.pu1_bufs[1] = u_.get();
        out_.pu1_bufs[2] = v_.get();
        for (unsigned i = 0; i < out_.u4_num_bufs; ++i)
            out_.u4_min_out_buf_size[i] = kOutputBufferSize;
    }

    ~Codec() {
        if (!handle_) return;
        UWORD32 ip[2] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_DELETE;
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    bool create() {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};

        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS ||
            !op.s_ivd_create_op_t.pv_handle)
            return false;

        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        handle_->u4_size = sizeof(iv_obj_t);
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return true;
    }

    void reset() {
        if (!handle_) return;
        UWORD32 ip[3] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IVD_CMD_CTL_RESET;
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void setArchitecture(IVD_ARCH_T arch) {
        if (!handle_) return;
        UWORD32 ip[5] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IH264D_CMD_CTL_SET_PROCESSOR;
        ip[3] = static_cast<UWORD32>(arch);
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
        if (!handle_) return;
        UWORD32 ip[7] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IVD_CMD_CTL_SETPARAMS;
        ip[3] = static_cast<UWORD32>(mode);
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void decodeHeader(const uint8_t *data, size_t size) {
        setMode(IVD_DECODE_HEADER);
        decode(data, size, nullptr);
        setMode(IVD_DECODE_FRAME);
    }

    void decodeFrames(const uint8_t *data, size_t size) {
        size_t offset = 0;
        for (size_t calls = 0; calls < kMaxDecodeCalls && offset < size;
             ++calls) {
            size_t consumed = 0;
            decode(data + offset, size - offset, &consumed);
            if (!consumed) consumed = 4;
            offset += std::min(consumed, size - offset);
        }
    }

private:
    void decode(const uint8_t *data, size_t size, size_t *consumed) {
        if (!handle_ || size > UINT32_MAX) return;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ivd_video_decode_ip_t &base_ip = ip.s_ivd_video_decode_ip_t;
        ivd_video_decode_op_t &base_op = op.s_ivd_video_decode_op_t;

        base_ip.u4_size = sizeof(ip);
        base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        base_ip.u4_ts = 0;
        base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
        base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
        base_ip.s_out_buffer = out_;
        base_op.u4_size = sizeof(op);

        isvcd_api_function(handle_, &ip, &op);
        if ((base_op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
            reset();
            base_op.u4_size = sizeof(op);
            isvcd_api_function(handle_, &ip, &op);
        }
        if (consumed) *consumed = base_op.u4_num_bytes_consumed;
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    std::unique_ptr<uint8_t[]> y_, u_, v_;
};

/*
 * Make a separate, start-code-delimited enhancement-layer B-slice candidate.
 * The original input is never transformed: it is decoded first, with the
 * reference harness's option bytes and full bitstream intact.
 */
std::vector<uint8_t> makeBSlice(const uint8_t *data, size_t size) {
    std::vector<uint8_t> nal = {
        0, 0, 0, 1, 0x74,  // coded slice extension
        0x80, 0x90, 0x07,  // non-IDR SVC extension, dependency_id 1
        0xa8               // first_mb=0, B slice_type=1, PPS id=0
    };

    // Keep the complete range of these fuzz-controlled syntax bytes.
    for (size_t i = 0; i < 12; ++i)
        nal.push_back(i < size ? data[i] : 0);

    // Feed a bounded CABAC candidate drawn directly from the seed's bytes.
    const size_t n = std::min(size, size_t{4096});
    nal.insert(nal.end(), data, data + n);
    nal.insert(nal.end(), {0, 0, 1, 9, 0x10});
    return nal;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 10 || size > UINT32_MAX) return 0;

    const IV_COLOR_FORMAT_T format =
        kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const IVD_ARCH_T arch =
        kArchitectures[data[8] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

    Codec codec(format);
    if (!codec.create()) return 0;
    codec.setArchitecture(arch);

    // Preserve the seed's mapping: both calls receive the entire original
    // (data, size), without stripping the option bytes or rebuilding NALs.
    codec.decodeHeader(data, size);
    codec.decodeFrames(data, size);

    // Explore a second post-reset enhancement-layer inter-prediction path.
    codec.reset();
    codec.decodeHeader(data, size);
    codec.decodeFrames(data, size);
    std::vector<uint8_t> b_slice = makeBSlice(data, size);
    codec.decodeFrames(b_slice.data(), b_slice.size());
    return 0;
}