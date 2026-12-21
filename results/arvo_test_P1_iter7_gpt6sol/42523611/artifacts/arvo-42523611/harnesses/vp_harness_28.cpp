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

/* Defined in the decoder; the public API remains the anchored decode path. */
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

constexpr size_t kColorOffset = 6;
constexpr size_t kCoresOffset = 7;
constexpr size_t kArchOffset = 8;
constexpr size_t kLayerOffset = 9;
constexpr size_t kMinimumInput = 17;
constexpr size_t kMaxInput = 1 << 20;

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
    void *p = nullptr;
    if (posix_memalign(&p, alignment, size) != 0) return nullptr;
    return p;
}

void iv_aligned_free(void *, void *p) {
    free(p);
}

class Codec {
public:
    explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
        memset(&out_, 0, sizeof(out_));
    }

    ~Codec() { destroy(); }

    bool create() {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};

        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
            return false;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if (!handle_) return false;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return true;
    }

    void setArchitecture(IVD_ARCH_T arch) {
        if (!handle_) return;
        UWORD32 ip[5] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
            static_cast<UWORD32>(arch), 0
        };
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
        if (!handle_) return;
        UWORD32 ip[6] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
            static_cast<UWORD32>(mode), 0, 0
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

    void decodeHeader(const uint8_t *data, size_t size) {
        if (!handle_) return;
        setMode(IVD_DECODE_HEADER);
        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        prepareInput(ip, data, size);
        op.s_ivd_video_decode_op_t.u4_size = sizeof(ivd_video_decode_op_t);
        isvcd_api_function(handle_, &ip, &op);
        updateOutput(op.s_ivd_video_decode_op_t);
    }

    /* The reference harness's direct decodeFrame mapping: no bytes are
       removed, prefixed, translated, or NUL-terminated. */
    size_t decodeFrame(const uint8_t *data, size_t size) {
        if (!handle_ || size <= 16) return 4;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        prepareInput(ip, data, size);
        op.s_ivd_video_decode_op_t.u4_size = sizeof(ivd_video_decode_op_t);

        isvcd_api_function(handle_, &ip, &op);
        if (IVD_RES_CHANGED ==
            (op.s_ivd_video_decode_op_t.u4_error_code & 0xff)) {
            reset();
            op.s_ivd_video_decode_op_t.u4_size =
                sizeof(ivd_video_decode_op_t);
            isvcd_api_function(handle_, &ip, &op);
        }

        size_t consumed =
            op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        updateOutput(op.s_ivd_video_decode_op_t);
        return consumed ? consumed : 4;
    }

    /* Independently exercise the decoder entry path on a CABAC B-slice
       variant before the anchored decodeFrame sequence. Both arguments are
       full-sized SVC objects, even though the public base-API size is
       advertised in their embedded headers. */
    void decodeVariantDirect(const uint8_t *data, size_t size) {
        if (!handle_ || size <= 16) return;
        decodeHeader(data, size);
        setMode(IVD_DECODE_FRAME);

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        prepareInput(ip, data, size);
        op.s_ivd_video_decode_op_t.u4_size = sizeof(ivd_video_decode_op_t);
        isvcd_video_decode(handle_, &ip, &op);
    }

private:
    void prepareInput(isvcd_video_decode_ip_t &ip,
                      const uint8_t *data, size_t size) {
        auto &base = ip.s_ivd_video_decode_ip_t;
        base.u4_size = sizeof(ivd_video_decode_ip_t);
        base.e_cmd = IVD_CMD_VIDEO_DECODE;
        base.u4_ts = 0;
        base.pv_stream_buffer = const_cast<uint8_t *>(data);
        base.u4_num_Bytes = static_cast<UWORD32>(size);
        base.s_out_buffer = out_;
    }

    void updateOutput(const ivd_video_decode_op_t &op) {
        if (!op.u4_pic_wd || !op.u4_pic_ht) return;
        const UWORD32 width = std::min(op.u4_pic_wd, UWORD32(10240));
        const UWORD32 height = std::min(op.u4_pic_ht, UWORD32(10240));
        if (width == width_ && height == height_) return;
        width_ = width;
        height_ = height;

        /* Do not allocate unbounded output storage for corrupted SPS data. */
        if (width > 2048 || height > 2048) return;
        const size_t planeSize = size_t(width) * height * 4;
        for (size_t i = 0; i < 3; ++i) {
            planes_[i].reset(new uint8_t[planeSize]());
            out_.pu1_bufs[i] = planes_[i].get();
            out_.u4_min_out_buf_size[i] =
                static_cast<UWORD32>(planeSize);
        }
        out_.u4_num_bufs = 3;
    }

    void destroy() {
        if (!handle_) return;
        UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
        handle_ = nullptr;
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    std::unique_ptr<uint8_t[]> planes_[3];
    UWORD32 width_ = 0;
    UWORD32 height_ = 0;
};

struct Nal {
    size_t begin;
    size_t end;
    size_t prefix;
};

std::vector<Nal> findNals(const uint8_t *data, size_t size) {
    std::vector<Nal> nals;
    for (size_t i = 0; i + 3 < size;) {
        if (data[i] || data[i + 1]) {
            ++i;
            continue;
        }
        size_t prefix = 0;
        if (data[i + 2] == 1) prefix = 3;
        else if (i + 3 < size && data[i + 2] == 0 &&
                 data[i + 3] == 1) prefix = 4;
        if (!prefix) {
            ++i;
            continue;
        }
        if (!nals.empty()) nals.back().end = i;
        nals.push_back({i, size, prefix});
        i += prefix;
    }
    return nals;
}

void appendNal(std::vector<uint8_t> &dst, const uint8_t *nal, size_t length) {
    static const uint8_t start[] = {0, 0, 0, 1};
    dst.insert(dst.end(), start, start + sizeof(start));
    dst.insert(dst.end(), nal, nal + length);
}

/* Preserve the seed's SVC extension header and all its other slice fields.
   Replace only slice_type with ue(v)=1 (B), shifting the remaining RBSP
   bits rather than interpreting or constraining the fuzzed CABAC syntax. */
bool appendBSlice(std::vector<uint8_t> &dst,
                  const uint8_t *nal, size_t length) {
    if (length < 6) return false;
    std::vector<uint8_t> rbsp;
    rbsp.reserve(length);
    unsigned zeros = 0;
    for (size_t i = 4; i < length; ++i) {
        const uint8_t b = nal[i];
        if (zeros >= 2 && b == 3) {
            zeros = 0;
            continue;
        }
        rbsp.push_back(b);
        zeros = b == 0 ? std::min(zeros + 1, 2u) : 0;
    }

    const size_t bits = rbsp.size() * 8;
    size_t pos = 0;
    auto bit = [&](size_t p) -> unsigned {
        return (rbsp[p / 8] >> (7 - (p % 8))) & 1;
    };
    auto skipUe = [&]() -> bool {
        size_t leading = 0;
        while (pos < bits && !bit(pos) && leading <= 31) {
            ++pos;
            ++leading;
        }
        if (pos >= bits || leading > 31 ||
            leading > bits - pos - 1) return false;
        pos += leading + 1;
        return true;
    };

    if (!skipUe()) return false;  // first_mb_in_slice
    const size_t sliceStart = pos;
    if (!skipUe()) return false;  // old slice_type
    const size_t sliceEnd = pos;

    std::vector<uint8_t> patched;
    patched.reserve(rbsp.size() + 1);
    size_t outBits = 0;
    auto putBit = [&](unsigned value) {
        if ((outBits & 7) == 0) patched.push_back(0);
        patched.back() |= uint8_t(value << (7 - (outBits & 7)));
        ++outBits;
    };
    for (size_t i = 0; i < sliceStart; ++i) putBit(bit(i));
    putBit(0);
    putBit(1);
    putBit(0);  // ue(v)=1: B slice
    for (size_t i = sliceEnd; i < bits; ++i) putBit(bit(i));

    static const uint8_t start[] = {0, 0, 0, 1};
    dst.insert(dst.end(), start, start + sizeof(start));
    dst.insert(dst.end(), nal, nal + 4);
    zeros = 0;
    for (uint8_t b : patched) {
        if (zeros >= 2 && b <= 3) {
            dst.push_back(3);
            zeros = 0;
        }
        dst.push_back(b);
        zeros = b == 0 ? std::min(zeros + 1, 2u) : 0;
    }
    return true;
}

std::vector<uint8_t> makeBSliceVariant(const uint8_t *data, size_t size) {
    std::vector<uint8_t> result;
    const auto nals = findNals(data, size);
    const Nal *extension = nullptr;

    for (const Nal &n : nals) {
        const size_t begin = n.begin + n.prefix;
        if (begin >= n.end) continue;
        const unsigned type = data[begin] & 31;
        if (type == 20) {
            if (!extension) extension = &n;
            continue;
        }
        /* Carry the seed's actual parameter sets and reference pictures
           into the independently decoded B-slice container. */
        if (type == 7 || type == 8 || type == 15 ||
            type == 5 || type == 1) {
            appendNal(result, data + begin, n.end - begin);
        }
    }

    if (extension) {
        const size_t begin = extension->begin + extension->prefix;
        if (!appendBSlice(result, data + begin, extension->end - begin))
            result.clear();
    } else {
        static const uint8_t header[] = {
            0, 0, 0, 1, 0x74, 0x80, 0, 0, 0xa8
        };
        result.insert(result.end(), header, header + sizeof(header));
        result.insert(result.end(), data, data + size);
    }
    return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < kMinimumInput || size > kMaxInput) return 0;

    const IV_COLOR_FORMAT_T format =
        kFormats[data[kColorOffset] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const IVD_ARCH_T arch =
        kArchitectures[data[kArchOffset] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

    /* Exercise the separate direct decoder route first, so the anchored
       crash cannot prevent it from running on the vulnerable checkout. */
    std::vector<uint8_t> bSlice = makeBSliceVariant(data, size);
    if (!bSlice.empty()) {
        Codec variant(format);
        if (variant.create()) {
            variant.setArchitecture(arch);
            variant.decodeVariantDirect(bSlice.data(), bSlice.size());
        }
    }

    /* Anchor: give the original input, including its first ten bytes, to
       the API unchanged. Refeed the same buffer after resolution-change
       reset, and advance only by the decoder's reported consumption. */
    Codec codec(format);
    if (!codec.create()) return 0;
    codec.setArchitecture(arch);
    codec.decodeHeader(data, size);
    codec.setMode(IVD_DECODE_FRAME);

    size_t offset = 0;
    for (int calls = 0; calls < 100 && offset < size; ++calls) {
        const size_t consumed = codec.decodeFrame(data + offset, size - offset);
        offset += std::min(consumed, size - offset);
    }
    (void)data[kCoresOffset];
    (void)data[kLayerOffset];
    return 0;
}