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

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
    void *p = nullptr;
    return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) {
    free(p);
}

class Codec {
public:
    explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
        memset(&out_, 0, sizeof(out_));
    }

    ~Codec() {
        if (handle_) {
            UWORD32 ip[2] = {};
            UWORD32 op[2] = {};
            ip[0] = sizeof(ip);
            ip[1] = IVD_CMD_DELETE;
            op[0] = sizeof(op);
            isvcd_api_function(handle_, ip, op);
        }
        FreeFrame();
    }

    bool Create() {
        if (handle_) return true;

        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
        ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
            return false;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if (!handle_) return false;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return true;
    }

    void Reset() {
        if (!handle_) return;
        UWORD32 ip[3] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IVD_CMD_CTL_RESET;
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
        UWORD32 ip[6] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IVD_CMD_CTL_SETPARAMS;
        ip[3] = static_cast<UWORD32>(mode);
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void SetArchitecture(IVD_ARCH_T arch) {
        UWORD32 ip[5] = {};
        UWORD32 op[2] = {};
        ip[0] = sizeof(ip);
        ip[1] = IVD_CMD_VIDEO_CTL;
        ip[2] = IVD_CMD_CTL_SET_PROCESSOR;
        ip[3] = static_cast<UWORD32>(arch);
        op[0] = sizeof(op);
        isvcd_api_function(handle_, ip, op);
    }

    void DecodeHeader(const uint8_t *data, size_t size) {
        Decode(data, size, nullptr);
    }

    void DecodeFrames(const uint8_t *data, size_t size) {
        size_t offset = 0;
        for (size_t calls = 0; offset < size && calls < kMaxDecodeCalls;
             ++calls) {
            size_t consumed = 0;
            Decode(data + offset, size - offset, &consumed);
            offset += std::min(consumed, size - offset);
        }
    }

private:
    void FreeFrame() {
        for (size_t i = 0; i < 3; ++i) {
            free(out_.pu1_bufs[i]);
            out_.pu1_bufs[i] = nullptr;
            out_.u4_min_out_buf_size[i] = 0;
        }
        out_.u4_num_bufs = 0;
    }

    void AllocFrame(UWORD32 width, UWORD32 height) {
        if (width == width_ && height == height_) return;
        FreeFrame();
        width_ = width;
        height_ = height;

        // Reserve enough space for each supported output format.
        const size_t pixels = static_cast<size_t>(width) * height;
        if (!pixels || pixels > 4096U * 4096U) return;
        const size_t bytes = pixels * 4;
        for (size_t i = 0; i < 3; ++i) {
            out_.pu1_bufs[i] = static_cast<UWORD8 *>(malloc(bytes));
            if (!out_.pu1_bufs[i]) {
                FreeFrame();
                return;
            }
            out_.u4_min_out_buf_size[i] = bytes;
        }
        out_.u4_num_bufs = 3;
    }

    void Decode(const uint8_t *data, size_t size, size_t *bytes_consumed) {
        if (bytes_consumed) *bytes_consumed = 4;
        if (!handle_ || size > UINT32_MAX) return;

        // The SVC API writes the complete extended output structure, even
        // though its decode fields begin with the ordinary IVD structure.
        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        auto *base_ip = reinterpret_cast<ivd_video_decode_ip_t *>(&ip);
        auto *base_op = reinterpret_cast<ivd_video_decode_op_t *>(&op);

        base_ip->u4_size = sizeof(ip);
        base_ip->e_cmd = IVD_CMD_VIDEO_DECODE;
        base_ip->u4_ts = 0;
        base_ip->pv_stream_buffer = const_cast<uint8_t *>(data);
        base_ip->u4_num_Bytes = static_cast<UWORD32>(size);
        base_ip->s_out_buffer = out_;
        base_op->u4_size = sizeof(op);

        isvcd_api_function(handle_, &ip, &op);
        if (IVD_RES_CHANGED == (base_op->u4_error_code & 0xff)) {
            Reset();
            base_op->u4_size = sizeof(op);
            isvcd_api_function(handle_, &ip, &op);
        }

        if (bytes_consumed && base_op->u4_num_bytes_consumed)
            *bytes_consumed = base_op->u4_num_bytes_consumed;

        if (base_op->u4_pic_wd && base_op->u4_pic_ht)
            AllocFrame(std::min(base_op->u4_pic_wd, UWORD32(10240)),
                       std::min(base_op->u4_pic_ht, UWORD32(10240)));
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    UWORD32 width_ = 0;
    UWORD32 height_ = 0;
};

struct BitWriter {
    std::vector<uint8_t> bytes;
    unsigned bits = 0;

    void Put(unsigned bit) {
        if (bits == 0) bytes.push_back(0);
        bytes.back() |= static_cast<uint8_t>((bit & 1U) << (7 - bits));
        bits = (bits + 1) & 7;
    }

    void Bits(uint32_t value, unsigned count) {
        for (unsigned i = count; i != 0; --i)
            Put(value >> (i - 1));
    }

    void UE(uint32_t value) {
        const uint64_t code = uint64_t(value) + 1;
        unsigned width = 0;
        for (uint64_t n = code; n; n >>= 1) ++width;
        for (unsigned i = 1; i < width; ++i) Put(0);
        for (unsigned i = width; i != 0; --i)
            Put(static_cast<unsigned>(code >> (i - 1)));
    }

    void Align() {
        if (bits) {
            Put(1);
            while (bits) Put(0);
        }
    }
};

size_t StartCode(const uint8_t *data, size_t size, size_t from) {
    for (size_t i = from; i + 3 < size; ++i) {
        if (data[i] == 0 && data[i + 1] == 0 &&
            (data[i + 2] == 1 ||
             (data[i + 2] == 0 && data[i + 3] == 1)))
            return i;
    }
    return size;
}

// Assemble a separate CABAC B-slice experiment. The original input is never
// rewritten: its SPS, PPS and base-picture NALs supply decoder state here.
std::vector<uint8_t> BSliceExperiment(const uint8_t *data, size_t size) {
    std::vector<uint8_t> packet;
    unsigned base_pictures = 0;
    size_t pos = StartCode(data, size, 0);
    while (pos < size && packet.size() < 32768) {
        const size_t prefix = data[pos + 2] == 1 ? 3 : 4;
        const size_t nal = pos + prefix;
        const size_t next = StartCode(data, size, nal + 1);
        if (nal < size) {
            const unsigned type = data[nal] & 31;
            if (type == 7 || type == 8 || type == 15 ||
                ((type == 1 || type == 5) && base_pictures++ < 3)) {
                if (next - pos <= 16384)
                    packet.insert(packet.end(), data + pos, data + next);
            }
        }
        pos = next;
    }

    // Annex-B coded-slice-extension NAL, SVC dependency_id 1. A non-reference
    // B picture can use references retained from the base-picture scaffold.
    const uint8_t header[] = {0, 0, 0, 1, 0x14, 0x80, 0x90, 0x07};
    packet.insert(packet.end(), header, header + sizeof(header));

    BitWriter slice;
    slice.UE(0);                 // first_mb_in_slice
    slice.UE(1);                 // B slice
    slice.UE(0);                 // pic_parameter_set_id
    slice.Bits(data[0], 4);     // frame_num
    slice.Bits(data[1], 4);     // pic_order_cnt_lsb
    slice.Put(1);               // direct_spatial_mv_pred_flag
    slice.Put(1);               // reference-count override
    slice.UE(data[2]);          // list-0 reference count, un-clamped
    slice.UE(data[3]);          // list-1 reference count, un-clamped
    slice.Put(0);               // list-0 reordering
    slice.Put(0);               // list-1 reordering
    slice.UE(0);                // cabac_init_idc
    slice.UE(data[4]);          // slice QP syntax
    slice.UE(1);                // disable_deblocking_filter_idc
    slice.Align();
    packet.insert(packet.end(), slice.bytes.begin(), slice.bytes.end());

    // Feed the CABAC partition, reference-selection and motion-vector
    // machinery bytes from the seed without reducing their range.
    const size_t payload = std::min(size, size_t(4096));
    packet.insert(packet.end(), data, data + payload);
    packet.push_back(0x80);
    return packet;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 17) return 0;

    // These are the reference target's option offsets. Crucially, none of
    // their bytes are removed from the bitstream supplied to DecodeHeader
    // or DecodeFrames.
    static Codec codec(kFormats[data[6] % (sizeof(kFormats) /
                                           sizeof(kFormats[0]))]);
    static bool previous_input = false;
    if (!codec.Create()) return 0;
    if (previous_input) codec.Reset();
    previous_input = true;

    codec.SetArchitecture(
        kArchitectures[data[8] % (sizeof(kArchitectures) /
                                  sizeof(kArchitectures[0]))]);
    codec.SetMode(IVD_DECODE_HEADER);
    codec.DecodeHeader(data, size);
    codec.SetMode(IVD_DECODE_FRAME);
    codec.DecodeFrames(data, size);

    // Probe the distinct B-slice, bidirectional-prediction route after the
    // same public reset that frees dynamic reference-picture storage.
    codec.Reset();
    codec.SetMode(IVD_DECODE_FRAME);
    const std::vector<uint8_t> variant = BSliceExperiment(data, size);
    if (variant.size() > 16)
        codec.DecodeFrames(variant.data(), variant.size());
    return 0;
}