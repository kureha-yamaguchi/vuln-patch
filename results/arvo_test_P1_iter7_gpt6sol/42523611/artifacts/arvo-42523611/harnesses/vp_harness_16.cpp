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

/* Declared in the supplied decoder excerpt. The normal decode path below
 * still enters through the public isvcd_api_function. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kConfigurationBytes = 10;
constexpr unsigned kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 bytes)
{
    if(bytes <= 0) return nullptr;
    size_t align = std::max<size_t>(static_cast<size_t>(alignment), sizeof(void *));
    void *p = nullptr;
    return posix_memalign(&p, align, static_cast<size_t>(bytes)) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p)
{
    free(p);
}

struct OutputBuffers {
    static constexpr size_t kYSize = 16u << 20;
    static constexpr size_t kCSize = 8u << 20;
    std::unique_ptr<uint8_t[]> y{new uint8_t[kYSize]};
    std::unique_ptr<uint8_t[]> u{new uint8_t[kCSize]};
    std::unique_ptr<uint8_t[]> v{new uint8_t[kCSize]};
};

OutputBuffers &Buffers()
{
    static OutputBuffers buffers;
    return buffers;
}

class Decoder {
public:
    explicit Decoder(IV_COLOR_FORMAT_T format) : handle_(nullptr)
    {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
        ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if(isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS)
        {
            handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
            if(handle_)
            {
                handle_->u4_size = sizeof(iv_obj_t);
                handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
            }
        }

        memset(&output_, 0, sizeof(output_));
        OutputBuffers &b = Buffers();
        output_.u4_num_bufs = 3;
        output_.pu1_bufs[0] = b.y.get();
        output_.pu1_bufs[1] = b.u.get();
        output_.pu1_bufs[2] = b.v.get();
        output_.u4_min_out_buf_size[0] = OutputBuffers::kYSize;
        output_.u4_min_out_buf_size[1] = OutputBuffers::kCSize;
        output_.u4_min_out_buf_size[2] = OutputBuffers::kCSize;
    }

    ~Decoder()
    {
        if(!handle_) return;
        UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    bool valid() const { return handle_ != nullptr; }

    void setArchitecture(IVD_ARCH_T arch)
    {
        if(!handle_) return;
        UWORD32 ip[5] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
            static_cast<UWORD32>(arch), 0
        };
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode)
    {
        if(!handle_) return;
        UWORD32 ip[7] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
            static_cast<UWORD32>(mode), 0, 0, 0
        };
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void reset()
    {
        if(!handle_) return;
        UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    /*
     * The reference harness supplies the original pointer and remaining
     * length on every call. Do not strip its configuration bytes here:
     * start-code discovery and bytes-consumed accounting belong to libavc.
     *
     * Back the API output with storage large enough for the SVC decoder's
     * extended output structure, even though its public prefix is IVD.
     */
    size_t decode(const uint8_t *data, size_t size, bool direct)
    {
        if(!handle_ || !data || size > UINT32_MAX) return 0;

        ivd_video_decode_ip_t ip{};
        alignas(16) uint8_t op_storage[2048]{};
        auto *op = reinterpret_cast<ivd_video_decode_op_t *>(op_storage);

        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        ip.u4_ts = 0;
        ip.pv_stream_buffer = const_cast<uint8_t *>(data);
        ip.u4_num_Bytes = static_cast<UWORD32>(size);
        ip.s_out_buffer = output_;
        op->u4_size = sizeof(*op);

        if(direct)
            isvcd_video_decode(handle_, &ip, op);
        else
            isvcd_api_function(handle_, &ip, op);

        if((op->u4_error_code & 0xff) == IVD_RES_CHANGED)
        {
            reset();
            memset(op_storage, 0, sizeof(op_storage));
            op->u4_size = sizeof(*op);
            if(direct)
                isvcd_video_decode(handle_, &ip, op);
            else
                isvcd_api_function(handle_, &ip, op);
        }

        return op->u4_num_bytes_consumed ? op->u4_num_bytes_consumed : 4;
    }

private:
    iv_obj_t *handle_;
    ivd_out_bufdesc_t output_;
};

void DecodeFrames(Decoder &decoder, const uint8_t *data, size_t size,
                  unsigned max_calls)
{
    for(unsigned calls = 0; size && calls < max_calls; ++calls)
    {
        size_t consumed = decoder.decode(data, size, false);
        if(consumed > size) break;
        data += consumed;
        size -= consumed;
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < kConfigurationBytes || size > (1u << 20)) return 0;

    static const IV_COLOR_FORMAT_T formats[] = {
        IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
        IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
    };
    static const IVD_ARCH_T architectures[] = {
        ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
        ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
        ARCH_X86_SSE42
    };

    Decoder decoder(formats[data[6] % (sizeof(formats) / sizeof(formats[0]))]);
    if(!decoder.valid()) return 0;
    decoder.setArchitecture(
        architectures[data[8] % (sizeof(architectures) / sizeof(architectures[0]))]);

    /* Exercise the separately declared decode entry while parsing the same
     * input as headers, before the reference-style frame-decode anchor. */
    decoder.setMode(IVD_DECODE_HEADER);
    decoder.decode(data, size, true);

    decoder.setMode(IVD_DECODE_FRAME);
    DecodeFrames(decoder, data, size, kMaxDecodeCalls);

    /*
     * On a build where the anchored reset/decode survives, try a second
     * lifecycle with an explicitly constructed SVC B-slice extension.
     * Preserve the seed unchanged as the parameter-set/base-picture prefix;
     * fuzz bytes remain available as CABAC and motion syntax.
     */
    decoder.reset();

    std::vector<uint8_t> variant(data, data + size);
    static const uint8_t b_slice_nal[] = {
        0x00, 0x00, 0x00, 0x01, 0x74, // Annex-B SVC slice-extension NAL
        0x80, 0x90, 0x07,             // SVC extension: dependency layer 1
        0xa8                          // first_mb=0, slice_type=B, pps_id=0
    };
    variant.insert(variant.end(), b_slice_nal,
                   b_slice_nal + sizeof(b_slice_nal));
    variant.insert(variant.end(), data, data + std::min<size_t>(size, 4096));

    decoder.setMode(IVD_DECODE_HEADER);
    decoder.decode(variant.data(), variant.size(), false);
    decoder.setMode(IVD_DECODE_FRAME);
    DecodeFrames(decoder, variant.data(), variant.size(), 16);
    return 0;
}