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

extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kPayloadOffset = 10;
constexpr size_t kMaxDecodeCalls = 100;

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 bytes)
{
    void *p = nullptr;
    if(bytes <= 0 || posix_memalign(&p, alignment, bytes) != 0)
        return nullptr;
    return p;
}

void iv_aligned_free(void *, void *p)
{
    free(p);
}

class Codec
{
public:
    explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {}
    ~Codec()
    {
        if(handle_)
        {
            UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
            UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
            isvcd_api_function(handle_, ip, op);
        }
        for(void *p : output_)
            free(p);
    }

    bool create()
    {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};

        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if(isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS ||
           !op.s_ivd_create_op_t.pv_handle)
            return false;

        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return true;
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode)
    {
        if(!handle_)
            return;
        UWORD32 ip[6] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IVD_CMD_CTL_SETPARAMS, static_cast<UWORD32>(mode), 0, 0
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setArchitecture(IVD_ARCH_T arch)
    {
        if(!handle_)
            return;
        UWORD32 ip[5] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(arch), 0
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void reset()
    {
        if(!handle_)
            return;
        UWORD32 ip[3] = {
            static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
            IVD_CMD_CTL_RESET
        };
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void decodeHeader(const uint8_t *data, size_t size)
    {
        setMode(IVD_DECODE_HEADER);
        size_t consumed = 0;
        decode(data, size, false, &consumed);
        setMode(IVD_DECODE_FRAME);
    }

    void decode(const uint8_t *data, size_t size, bool direct,
                size_t *consumed)
    {
        *consumed = 4;
        if(!handle_ || !data || size > UINT32_MAX)
            return;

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

        if(direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        if((base_op.u4_error_code & 0xff) == IVD_RES_CHANGED)
        {
            reset();
            base_op.u4_size = sizeof(op);
            if(direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
        }

        if(base_op.u4_num_bytes_consumed)
            *consumed = base_op.u4_num_bytes_consumed;

        if(base_op.u4_pic_wd && base_op.u4_pic_ht &&
           (base_op.u4_pic_wd != width_ || base_op.u4_pic_ht != height_))
            allocateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);
    }

private:
    void allocateOutput(UWORD32 width, UWORD32 height)
    {
        width_ = width;
        height_ = height;

        for(void *p : output_)
            free(p);
        output_.clear();
        memset(&out_, 0, sizeof(out_));

        // Leave unreasonable decoder-reported dimensions to the decoder's
        // error path rather than allocating unbounded memory in the harness.
        if(width > 4096 || height > 4096 ||
           static_cast<size_t>(width) * height > 4 * 1024 * 1024)
            return;

        const size_t bytes = static_cast<size_t>(width) * height * 4 + 4096;
        for(unsigned i = 0; i < 3; ++i)
        {
            void *p = calloc(1, bytes);
            if(!p)
            {
                for(void *old : output_)
                    free(old);
                output_.clear();
                memset(&out_, 0, sizeof(out_));
                return;
            }
            output_.push_back(p);
            out_.pu1_bufs[i] = static_cast<UWORD8 *>(p);
            out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
        }
        out_.u4_num_bufs = 3;
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    std::vector<void *> output_;
    UWORD32 width_ = 0;
    UWORD32 height_ = 0;
};

void decodeStream(Codec &codec, const uint8_t *data, size_t size, bool direct)
{
    size_t offset = 0;
    for(size_t calls = 0; calls < kMaxDecodeCalls && offset < size; ++calls)
    {
        size_t consumed = 0;
        codec.decode(data + offset, size - offset, direct, &consumed);
        offset += std::min(consumed, size - offset);
    }
}

// Keep the supplied Annex-B parameter sets and pictures intact. Add a
// separate SVC extension B-slice candidate whose CABAC body is entirely
// mutation-controlled; it is exercised only after the unchanged seed path.
std::vector<uint8_t> makeBSliceVariant(const uint8_t *payload,
                                       size_t payload_size,
                                       const uint8_t *data, size_t size)
{
    std::vector<uint8_t> result(payload, payload + payload_size);
    const uint8_t b_slice[] = {
        0, 0, 0, 1, 0x74, 0x80, 0x50, 0x00,
        0xa8 // first_mb_in_slice=0, slice_type=B, pps_id=0
    };
    result.insert(result.end(), b_slice, b_slice + sizeof(b_slice));
    result.insert(result.end(), data, data + size);
    return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size <= kPayloadOffset || size > 1024 * 1024)
        return 0;

    const auto format = kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const auto arch =
        kArchitectures[data[8] % (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
    const uint8_t *payload = data + kPayloadOffset;
    const size_t payload_size = size - kPayloadOffset;

    // Exercise the separate, correctly sized direct decoder entry point
    // before the anchored API path, on an independent decoder. Both receive
    // the original payload without re-encoding or consuming a slice of it.
    {
        Codec direct(format);
        if(direct.create())
        {
            direct.setArchitecture(arch);
            direct.decodeHeader(payload, payload_size);
            decodeStream(direct, payload, payload_size, true);
        }
    }

    Codec anchored(format);
    if(!anchored.create())
        return 0;
    anchored.setArchitecture(arch);
    anchored.decodeHeader(payload, payload_size);
    decodeStream(anchored, payload, payload_size, false);

    if(payload_size <= 256 * 1024)
    {
        std::vector<uint8_t> variant =
            makeBSliceVariant(payload, payload_size, data, size);
        anchored.reset();
        anchored.decodeHeader(variant.data(), variant.size());
        decodeStream(anchored, variant.data(), variant.size(), false);
    }
    return 0;
}