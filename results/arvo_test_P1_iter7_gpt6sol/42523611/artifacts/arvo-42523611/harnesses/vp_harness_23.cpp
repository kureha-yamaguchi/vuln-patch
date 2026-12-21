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

/* Declared in the supplied decoder source; unlike the API dispatcher, this
 * entry point requires the SVC-sized output structure. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};
constexpr IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *AlignedAlloc(void *, WORD32 alignment, WORD32 bytes) {
    void *p = nullptr;
    if (bytes <= 0 || posix_memalign(&p, alignment, bytes) != 0) return nullptr;
    return p;
}

void AlignedFree(void *, void *p) {
    free(p);
}

class Decoder {
public:
    Decoder(IV_COLOR_FORMAT_T format, unsigned cores, IVD_ARCH_T arch,
            unsigned target)
        : format_(format), handle_(nullptr), width_(0), height_(0) {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if (!handle_) return;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);

        UWORD32 arch_ip[5] = {
            sizeof(arch_ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
            static_cast<UWORD32>(arch), 0
        };
        UWORD32 arch_op[2] = {sizeof(arch_op), 0};
        isvcd_api_function(handle_, arch_ip, arch_op);

        UWORD32 cores_ip[4] = {
            sizeof(cores_ip), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_NUM_CORES, cores
        };
        UWORD32 cores_op[2] = {sizeof(cores_op), 0};
        isvcd_api_function(handle_, cores_ip, cores_op);

        /* The target dependency ID occupies the low byte of the final word.
         * Retain the seed's target-layer choice; the other IDs select all
         * temporal, quality and priority levels. */
        UWORD32 layer_ip[4] = {
            sizeof(layer_ip), IVD_CMD_VIDEO_CTL,
            ISVCD_CMD_CTL_SET_TGT_LAYER, 0xffffff00U | target
        };
        UWORD32 layer_op[2] = {sizeof(layer_op), 0};
        isvcd_api_function(handle_, layer_ip, layer_op);
    }

    ~Decoder() {
        if (handle_) {
            UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
            UWORD32 op[2] = {sizeof(op), 0};
            isvcd_api_function(handle_, ip, op);
        }
        for (void *p : planes_) free(p);
    }

    bool valid() const { return handle_ != nullptr; }

    void mode(IVD_VIDEO_DECODE_MODE_T value) {
        if (!handle_) return;
        UWORD32 ip[7] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
            static_cast<UWORD32>(value),
            static_cast<UWORD32>(IVD_DISPLAY_FRAME_OUT),
            static_cast<UWORD32>(IVD_SKIP_NONE), 0
        };
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void reset() {
        if (!handle_) return;
        UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void header(const uint8_t *data, size_t size) {
        mode(IVD_DECODE_HEADER);
        size_t consumed = 0;
        decode(data, size, &consumed, false);
        mode(IVD_DECODE_FRAME);
    }

    void decode(const uint8_t *data, size_t size, size_t *consumed,
                bool direct) {
        if (!handle_) return;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        auto &in = ip.s_ivd_video_decode_ip_t;
        auto &out = op.s_ivd_video_decode_op_t;
        in.u4_size = sizeof(ip);
        in.e_cmd = IVD_CMD_VIDEO_DECODE;
        in.u4_ts = 0;
        in.pv_stream_buffer = const_cast<uint8_t *>(data);
        in.u4_num_Bytes = size;
        in.s_out_buffer = buffers_;
        out.u4_size = sizeof(op);

        if (direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        if (IVD_RES_CHANGED == (out.u4_error_code & 0xff)) {
            reset();
            out.u4_size = sizeof(op);
            if (direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
        }

        *consumed = out.u4_num_bytes_consumed;
        if (!*consumed) *consumed = 4;

        if (out.u4_pic_wd && out.u4_pic_ht &&
            (width_ != out.u4_pic_wd || height_ != out.u4_pic_ht)) {
            width_ = std::min(out.u4_pic_wd, static_cast<UWORD32>(10240));
            height_ = std::min(out.u4_pic_ht, static_cast<UWORD32>(10240));
            allocateFrame();
        }
    }

private:
    void allocateFrame() {
        for (void *p : planes_) free(p);
        planes_.clear();
        memset(&buffers_, 0, sizeof(buffers_));

        const size_t pixels = static_cast<size_t>(width_) * height_;
        size_t lengths[3] = {};
        if (format_ == IV_YUV_420P) {
            lengths[0] = pixels;
            lengths[1] = lengths[2] = (pixels + 3) / 4;
            buffers_.u4_num_bufs = 3;
        } else if (format_ == IV_YUV_420SP_UV ||
                   format_ == IV_YUV_420SP_VU) {
            lengths[0] = pixels;
            lengths[1] = (pixels + 1) / 2;
            buffers_.u4_num_bufs = 2;
        } else {
            lengths[0] = pixels * (format_ == IV_RGBA_8888 ? 4 : 2);
            buffers_.u4_num_bufs = 1;
        }

        for (UWORD32 i = 0; i < buffers_.u4_num_bufs; ++i) {
            /* Do not let a corrupted SPS make the harness allocate gigabytes. */
            if (!lengths[i] || lengths[i] > 64U * 1024U * 1024U) {
                for (void *p : planes_) free(p);
                planes_.clear();
                memset(&buffers_, 0, sizeof(buffers_));
                return;
            }
            void *p = malloc(lengths[i]);
            if (!p) {
                for (void *old : planes_) free(old);
                planes_.clear();
                memset(&buffers_, 0, sizeof(buffers_));
                return;
            }
            planes_.push_back(p);
            buffers_.pu1_bufs[i] = static_cast<UWORD8 *>(p);
            buffers_.u4_min_out_buf_size[i] = lengths[i];
        }
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_;
    ivd_out_bufdesc_t buffers_{};
    std::vector<void *> planes_;
    UWORD32 width_, height_;
};

/* Preserve the seed's parameter sets and base pictures. Change only the
 * Exp-Golomb slice_type in its first SVC extension NAL to B; the remaining
 * slice and CABAC bytes still come from the fuzz input. */
std::vector<uint8_t> MakeBSlice(const uint8_t *data, size_t size) {
    std::vector<uint8_t> result(data, data + size);
    if (size > 1024 * 1024) return result;

    for (size_t i = 0; i + 8 < size; ++i) {
        if (data[i] || data[i + 1] || data[i + 2] != 1 ||
            (data[i + 3] & 31) != 20)
            continue;

        const size_t start = i + 7;  // NAL header and three SVC extension bytes
        size_t end = size;
        for (size_t j = start; j + 3 < size; ++j) {
            if (!data[j] && !data[j + 1] && data[j + 2] == 1) {
                end = j;
                break;
            }
        }

        size_t bit = 0;
        auto readBit = [&](size_t pos) -> unsigned {
            return (data[start + pos / 8] >> (7 - pos % 8)) & 1;
        };
        auto readUE = [&](unsigned *value) -> bool {
            unsigned zeros = 0;
            while (start + bit / 8 < end && !readBit(bit)) {
                ++bit;
                if (++zeros > 16) return false;
            }
            if (start + (bit + zeros) / 8 >= end) return false;
            ++bit;
            unsigned v = 1;
            for (unsigned n = 0; n < zeros; ++n) v = (v << 1) | readBit(bit++);
            *value = v - 1;
            return true;
        };

        unsigned first_mb = 0, old_type = 0;
        if (!readUE(&first_mb)) continue;
        const size_t type_begin = bit;
        if (!readUE(&old_type) || old_type > 9) continue;
        const size_t type_end = bit;

        std::vector<uint8_t> payload;
        size_t written = 0;
        auto putBit = [&](unsigned value) {
            if (!(written % 8)) payload.push_back(0);
            payload.back() |= static_cast<uint8_t>(value << (7 - written % 8));
            ++written;
        };
        for (size_t n = 0; n < type_begin; ++n) putBit(readBit(n));
        putBit(0);
        putBit(1);
        putBit(0);  // ue(v) = 1: B slice
        for (size_t n = type_end; n < (end - start) * 8; ++n)
            putBit(readBit(n));

        result.erase(result.begin() + start, result.begin() + end);
        result.insert(result.begin() + start, payload.begin(), payload.end());
        return result;
    }

    /* If mutations removed the SVC NAL, retain the original input as the
     * parameter-set scaffold and append an explicit B-slice extension NAL. */
    static const uint8_t kBExtension[] = {
        0, 0, 0, 1, 0x34, 0x40, 0, 0, 0xa8
    };
    result.insert(result.end(), kBExtension,
                  kBExtension + sizeof(kBExtension));
    result.insert(result.end(), data, data + size);
    return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 10) return 0;

    const IV_COLOR_FORMAT_T format =
        kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const unsigned cores = data[7] % 4 + 1;
    const IVD_ARCH_T arch =
        kArchitectures[data[8] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
    const unsigned target = data[9] % 2;

    /* Exercise the distinct B-slice decode entry before the anchored path.
     * Its decoder owns separate state, so it cannot change how the original
     * PoC bytes are subsequently presented to the reference API path. */
    {
        Decoder variant(format, cores, arch, target);
        if (variant.valid()) {
            variant.header(data, size);
            std::vector<uint8_t> b = MakeBSlice(data, size);
            size_t consumed = 0;
            variant.reset();
            variant.decode(b.data(), b.size(), &consumed, true);
        }
    }

    Decoder anchored(format, cores, arch, target);
    if (!anchored.valid()) return 0;
    anchored.header(data, size);

    size_t offset = 0;
    for (unsigned calls = 0; offset < size && calls < 100; ++calls) {
        size_t consumed = 0;
        anchored.decode(data + offset, size - offset, &consumed, false);
        offset += std::min(consumed, size - offset);
    }
    return 0;
}