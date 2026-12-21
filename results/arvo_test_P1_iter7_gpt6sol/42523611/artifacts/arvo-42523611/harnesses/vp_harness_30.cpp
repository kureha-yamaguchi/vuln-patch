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

/* This decoder entry point is defined in decoder/svc/isvcd_api.c but is not
 * declared by the public headers used by the fuzz target. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kConfigBytes = 10;
constexpr size_t kMaxDecodeCalls = 100;
constexpr size_t kOutputCapacity = 8 * 1024 * 1024;

void *alignedAlloc(void *, WORD32 alignment, WORD32 size)
{
    void *buffer = nullptr;
    if(size <= 0 || posix_memalign(&buffer, alignment, size) != 0) return nullptr;
    return buffer;
}

void alignedFree(void *, void *buffer)
{
    free(buffer);
}

struct OutputStorage
{
    std::unique_ptr<UWORD8[]> planes[3];

    OutputStorage()
    {
        for(auto &plane : planes) plane.reset(new UWORD8[kOutputCapacity]);
    }
};

OutputStorage &outputStorage()
{
    static OutputStorage storage;
    return storage;
}

class Codec
{
public:
    Codec(IV_COLOR_FORMAT_T format, UWORD32 cores, IVD_ARCH_T architecture,
          UWORD32 targetLayer)
    {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = alignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = alignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if(isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if(!handle_) return;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);

        UWORD32 result[2] = {sizeof(result), 0};

        UWORD32 coreIp[4] = {sizeof(coreIp), IVD_CMD_VIDEO_CTL,
                            IH264D_CMD_CTL_SET_NUM_CORES, cores};
        isvcd_api_function(handle_, coreIp, result);

        UWORD32 architectureIp[5] = {
            sizeof(architectureIp), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(architecture), 0};
        result[0] = sizeof(result);
        isvcd_api_function(handle_, architectureIp, result);

        UWORD32 layerIp[7] = {sizeof(layerIp), IVD_CMD_VIDEO_CTL,
                             ISVCD_CMD_CTL_SET_TGT_LAYER, targetLayer, 0, 0, 0};
        result[0] = sizeof(result);
        isvcd_api_function(handle_, layerIp, result);

        buffers_.u4_num_bufs = 3;
        for(size_t i = 0; i < 3; ++i)
        {
            buffers_.pu1_bufs[i] = outputStorage().planes[i].get();
            buffers_.u4_min_out_buf_size[i] = kOutputCapacity;
        }
    }

    ~Codec()
    {
        if(!handle_) return;
        UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    bool valid() const { return handle_ != nullptr; }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode)
    {
        if(!handle_) return;
        UWORD32 ip[6] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
                         static_cast<UWORD32>(mode), IVD_DISPLAY_FRAME_OUT,
                         IVD_SKIP_NONE};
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

    size_t decode(const uint8_t *data, size_t size, bool direct)
    {
        if(!handle_ || !data || size > UINT32_MAX) return 0;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        auto &baseIp = ip.s_ivd_video_decode_ip_t;
        auto &baseOp = op.s_ivd_video_decode_op_t;

        baseIp.u4_size = sizeof(ivd_video_decode_ip_t);
        baseIp.e_cmd = IVD_CMD_VIDEO_DECODE;
        baseIp.u4_ts = 0;
        baseIp.pv_stream_buffer = const_cast<uint8_t *>(data);
        baseIp.u4_num_Bytes = static_cast<UWORD32>(size);
        baseIp.s_out_buffer = buffers_;
        baseOp.u4_size = sizeof(ivd_video_decode_op_t);

        if(direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        /* Keep the reference target's resolution-change retry: reset and
         * submit exactly the same byte span again. */
        if((baseOp.u4_error_code & 0xff) == IVD_RES_CHANGED)
        {
            reset();
            baseOp.u4_size = sizeof(ivd_video_decode_op_t);
            if(direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
        }

        return baseOp.u4_num_bytes_consumed
                   ? baseOp.u4_num_bytes_consumed
                   : 4;
    }

private:
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t buffers_{};
};

/* Read just enough Exp-Golomb syntax to locate the slice_type field. This
 * constructs a test bitstream; decoding remains entirely in the library. */
bool readUe(const uint8_t *bytes, size_t bitCount, size_t &position)
{
    size_t zeros = 0;
    while(position < bitCount &&
          !(bytes[position / 8] & (0x80u >> (position % 8))))
    {
        ++zeros;
        ++position;
        if(zeros > 31) return false;
    }
    if(position >= bitCount || bitCount - position < zeros + 1) return false;
    position += zeros + 1 + zeros;
    return true;
}

void putBit(std::vector<uint8_t> &out, size_t &position, bool bit)
{
    if(position / 8 == out.size()) out.push_back(0);
    if(bit) out[position / 8] |= static_cast<uint8_t>(0x80u >> (position % 8));
    ++position;
}

bool getBit(const uint8_t *bytes, size_t position)
{
    return (bytes[position / 8] & (0x80u >> (position % 8))) != 0;
}

/* Preserve the input's parameter sets, base picture and SVC NAL header.
 * Re-emit its first enhancement slice with slice_type = B (ue(v) 1), then
 * expose CABAC/ref-motion bytes to mutations of the seed's control bytes. */
std::vector<uint8_t> makeBSlice(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> result;
    size_t nal = size;
    for(size_t i = 0; i + 9 < size; ++i)
    {
        if(data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 &&
           data[i + 3] == 1 && (data[i + 4] & 31) == 20)
        {
            nal = i;
            break;
        }
    }
    if(nal == size) return result;

    const size_t body = nal + 8; /* start code, NAL byte, three SVC bytes */
    size_t end = size;
    for(size_t i = body; i + 4 < size; ++i)
    {
        if(data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 &&
           data[i + 3] == 1)
        {
            end = i;
            break;
        }
    }
    if(body >= end) return result;

    const uint8_t *slice = data + body;
    const size_t bits = (end - body) * 8;
    size_t position = 0;
    if(!readUe(slice, bits, position)) return result; /* first_mb */
    const size_t typeStart = position;
    if(!readUe(slice, bits, position)) return result; /* old slice_type */
    const size_t typeEnd = position;

    result.assign(data, data + body);
    std::vector<uint8_t> rewritten;
    size_t written = 0;
    for(size_t i = 0; i < typeStart; ++i)
        putBit(rewritten, written, getBit(slice, i));
    putBit(rewritten, written, false);
    putBit(rewritten, written, true);
    putBit(rewritten, written, false); /* ue(v) 1: B slice */
    for(size_t i = typeEnd; i < bits; ++i)
        putBit(rewritten, written, getBit(slice, i));

    /* These are unconstrained input bytes, not reduced to a "safe" reference
     * index or motion-vector range. Keep the original CABAC payload as well. */
    for(size_t i = 0; i < 6 && i < size; ++i)
        putBit(rewritten, written, (data[i] & 0x80) != 0);
    result.insert(result.end(), rewritten.begin(), rewritten.end());
    return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < kConfigBytes || size > 1024 * 1024) return 0;

    const IV_COLOR_FORMAT_T formats[] = {
        IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
        IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
    const IVD_ARCH_T architectures[] = {
        ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
        ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
        ARCH_X86_SSE42};

    const IV_COLOR_FORMAT_T format = formats[data[6] % 6];
    const UWORD32 cores = 1 + data[7] % 4;
    const IVD_ARCH_T architecture = architectures[data[8] % 7];
    const UWORD32 targetLayer = data[9] % 2;

    /* Exercise the distinct direct decoder entry point and B-slice parser
     * before the anchored call. Its output object is the full SVC structure:
     * isvcd_video_decode clears that full structure, not merely its IVD base. */
    std::vector<uint8_t> bSlice = makeBSlice(data, size);
    if(!bSlice.empty())
    {
        Codec variant(format, cores, architecture, targetLayer);
        if(variant.valid())
        {
            variant.setMode(IVD_DECODE_HEADER);
            variant.decode(bSlice.data(), bSlice.size(), true);
            variant.setMode(IVD_DECODE_FRAME);
            variant.decode(bSlice.data(), bSlice.size(), true);
            variant.reset();
            variant.decode(bSlice.data(), bSlice.size(), true);
        }
    }

    /* Anchor: feed the recorded input's original, unmodified byte span to
     * the API, including its leading bytes. No prefix is consumed or encoded. */
    Codec codec(format, cores, architecture, targetLayer);
    if(!codec.valid()) return 0;
    codec.setMode(IVD_DECODE_HEADER);
    codec.decode(data, size, false);
    codec.setMode(IVD_DECODE_FRAME);

    size_t offset = 0;
    for(size_t calls = 0; calls < kMaxDecodeCalls && size - offset > 16; ++calls)
    {
        const size_t consumed = codec.decode(data + offset, size - offset, false);
        offset += std::min(consumed, size - offset);
    }
    return 0;
}