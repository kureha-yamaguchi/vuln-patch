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

/* This entry point is defined in decoder/svc/isvcd_api.c. Its output is an
 * isvcd_video_decode_op_t, even when the embedded API size is the IVD size. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kMaxDecodeCalls = 100;
constexpr size_t kMaxInput = 2 * 1024 * 1024;

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *AlignedMalloc(void *, WORD32 alignment, WORD32 size) {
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
        if (!handle_) return;
        UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
        UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
        isvcd_api_function(handle_, ip, op);
        /* The output allocations remain live until after decoder deletion. */
    }

    bool Create() {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};

        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedMalloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
            return false;
        handle_ =
            reinterpret_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if (!handle_) return false;
        handle_->u4_size = sizeof(iv_obj_t);
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        return EnsureOutput(1024 * 1024);
    }

    void Configure(unsigned cores, IVD_ARCH_T arch) {
        UWORD32 cores_ip[4] = {
            static_cast<UWORD32>(sizeof(cores_ip)), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_NUM_CORES, cores
        };
        UWORD32 cores_op[4] = {8, 0, 0, 0};
        isvcd_api_function(handle_, cores_ip, cores_op);

        UWORD32 arch_ip[5] = {
            static_cast<UWORD32>(sizeof(arch_ip)), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(arch), 0
        };
        UWORD32 arch_op[4] = {8, 0, 0, 0};
        isvcd_api_function(handle_, arch_ip, arch_op);
    }

    void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.e_vid_dec_mode = mode;
        ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.e_frm_skip_mode = IVD_SKIP_NONE;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void Reset() {
        ivd_ctl_reset_ip_t ip{};
        ivd_ctl_reset_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void DecodeHeader(const uint8_t *data, size_t size) {
        SetMode(IVD_DECODE_HEADER);
        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        PrepareDecode(ip, op, data, size);
        isvcd_api_function(handle_, &ip, &op);
        UpdateOutput(op.s_ivd_video_decode_op_t);
    }

    size_t DecodeFrame(const uint8_t *data, size_t size, bool direct) {
        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        PrepareDecode(ip, op, data, size);

        if (direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        if (IVD_RES_CHANGED ==
            (op.s_ivd_video_decode_op_t.u4_error_code & 0xff)) {
            Reset();
            /* The decode call clears the output structure. Restore its size
             * before making the second call. */
            op.s_ivd_video_decode_op_t.u4_size =
                sizeof(ivd_video_decode_op_t);
            if (direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
        }

        size_t consumed =
            op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
        UpdateOutput(op.s_ivd_video_decode_op_t);
        return consumed ? consumed : 4;
    }

private:
    bool EnsureOutput(size_t bytes) {
        if (bytes <= output_size_) return true;
        if (bytes > 32 * 1024 * 1024) return false;

        out_.u4_num_bufs = 3;
        for (unsigned i = 0; i < 3; ++i) {
            std::unique_ptr<uint8_t[]> buffer(new uint8_t[bytes]);
            out_.pu1_bufs[i] = buffer.get();
            out_.u4_min_out_buf_size[i] =
                static_cast<UWORD32>(bytes);
            /* Keep old output storage alive across decoder calls and resets. */
            allocations_.push_back(std::move(buffer));
        }
        output_size_ = bytes;
        return true;
    }

    void UpdateOutput(const ivd_video_decode_op_t &op) {
        if (!op.u4_pic_wd || !op.u4_pic_ht) return;
        const size_t width = std::min<size_t>(op.u4_pic_wd, 10240);
        const size_t height = std::min<size_t>(op.u4_pic_ht, 10240);
        EnsureOutput(width * height * 2 + 4096);
    }

    void PrepareDecode(isvcd_video_decode_ip_t &ip,
                       isvcd_video_decode_op_t &op,
                       const uint8_t *data, size_t size) {
        ivd_video_decode_ip_t &base = ip.s_ivd_video_decode_ip_t;
        base.u4_size = sizeof(ivd_video_decode_ip_t);
        base.e_cmd = IVD_CMD_VIDEO_DECODE;
        base.u4_ts = 0;
        base.pv_stream_buffer = const_cast<uint8_t *>(data);
        base.u4_num_Bytes = static_cast<UWORD32>(size);
        base.s_out_buffer = out_;
        op.s_ivd_video_decode_op_t.u4_size =
            sizeof(ivd_video_decode_op_t);
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    size_t output_size_ = 0;
    std::vector<std::unique_ptr<uint8_t[]>> allocations_;
};

/* Copy the seed's actual SPS, PPS, base picture and SVC NALs. In the first
 * slice-extension NAL, replace the Exp-Golomb slice_type with B (ue(1)).
 * Keeping the remainder of that NAL gives mutations of the seed a direct
 * route into its CABAC reference, motion and macroblock syntax. */
std::vector<uint8_t> MakeBSlice(const uint8_t *data, size_t size) {
    std::vector<uint8_t> result(data, data + size);
    for (size_t i = 0; i + 9 < size; ++i) {
        size_t start = i;
        size_t prefix = 0;
        if (data[i] == 0 && data[i + 1] == 0) {
            if (data[i + 2] == 1) prefix = 3;
            else if (i + 3 < size && data[i + 2] == 0 &&
                     data[i + 3] == 1) prefix = 4;
        }
        if (!prefix || (data[start + prefix] & 31) != 20) continue;

        const size_t payload = start + prefix + 4; // NAL and SVC headers
        if (payload >= size) break;
        size_t end = payload;
        while (end + 3 < size &&
               !(data[end] == 0 && data[end + 1] == 0 &&
                 (data[end + 2] == 1 ||
                  (data[end + 2] == 0 && data[end + 3] == 1))))
            ++end;
        if (end + 3 >= size) end = size;
        if (end <= payload + 2) break;

        const size_t bits = (end - payload) * 8;
        auto bit = [&](size_t n) -> unsigned {
            return (data[payload + n / 8] >> (7 - n % 8)) & 1;
        };
        size_t pos = 0;
        auto skipUE = [&]() -> bool {
            size_t zeroes = 0;
            while (pos < bits && !bit(pos)) {
                ++zeroes;
                ++pos;
                if (zeroes > 30) return false;
            }
            if (pos >= bits || bits - pos < zeroes + 1) return false;
            pos += zeroes + 1;
            return true;
        };
        if (!skipUE() || !skipUE()) break;
        const size_t after_slice_type = pos;

        std::vector<uint8_t> rbsp;
        auto putBit = [&](unsigned v) {
            if (rbsp.empty() || (rbsp.size() * 8) <=
                                     bit_count_placeholder) {}
        };
        (void)putBit;
        /* Bit-by-bit packing avoids changing first_mb_in_slice when its
         * Exp-Golomb representation has a variable length. */
        size_t written = 0;
        auto append = [&](unsigned v) {
            if (!(written & 7)) rbsp.push_back(0);
            rbsp.back() |= static_cast<uint8_t>((v & 1) >>
                                                0) << (7 - (written & 7));
            ++written;
        };
        size_t first_end = 0;
        while (first_end < bits && !bit(first_end)) ++first_end;
        first_end = first_end * 2 + 1;
        if (first_end > after_slice_type) break;
        for (size_t n = 0; n < first_end; ++n) append(bit(n));
        append(0);
        append(1);
        append(0); // ue(1): B slice
        for (size_t n = after_slice_type; n < bits; ++n)
            append(bit(n));

        result.clear();
        result.insert(result.end(), data, data + payload);
        unsigned zero_run = 0;
        for (uint8_t byte : rbsp) {
            if (zero_run >= 2 && byte <= 3) {
                result.push_back(3);
                zero_run = 0;
            }
            result.push_back(byte);
            zero_run = byte == 0 ? zero_run + 1 : 0;
        }
        result.insert(result.end(), data + end, data + size);
        break;
    }
    return result;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 17 || size > kMaxInput) return 0;

    /* These option offsets and the unmodified (data, size) decode mapping
     * are the reference SVC fuzzer's. In particular, no option-byte prefix
     * is removed from the recorded stream. */
    const IV_COLOR_FORMAT_T format =
        kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const unsigned cores = 1 + data[7] % 4;
    const IVD_ARCH_T arch =
        kArchitectures[data[8] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

    /* Exercise the B-slice form through the decoder's direct entry point
     * before the anchored, unmodified reference-style decode. Separate
     * handles prevent this experiment from replacing the anchor's state. */
    std::vector<uint8_t> b_slice = MakeBSlice(data, size);
    {
        Codec variant(format);
        if (variant.Create()) {
            variant.Configure(cores, arch);
            variant.DecodeHeader(b_slice.data(), b_slice.size());
            variant.SetMode(IVD_DECODE_FRAME);
            variant.DecodeFrame(b_slice.data(), b_slice.size(), true);
        }
    }

    Codec anchor(format);
    if (!anchor.Create()) return 0;
    anchor.Configure(cores, arch);
    anchor.DecodeHeader(data, size);
    anchor.SetMode(IVD_DECODE_FRAME);

    const uint8_t *cursor = data;
    size_t remaining = size;
    for (size_t call = 0; call < kMaxDecodeCalls && remaining; ++call) {
        const size_t consumed = anchor.DecodeFrame(cursor, remaining, false);
        const size_t advance = std::min(consumed, remaining);
        cursor += advance;
        remaining -= advance;
    }
    return 0;
}