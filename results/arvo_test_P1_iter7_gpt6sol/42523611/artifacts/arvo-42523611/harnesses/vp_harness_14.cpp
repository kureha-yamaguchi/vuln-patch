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

/* Declared in the decoder source shown in the crash report. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

static void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size)
{
    void *p = nullptr;
    return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

static void iv_aligned_free(void *, void *p)
{
    free(p);
}

static const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

static const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

class Decoder {
public:
    explicit Decoder(IV_COLOR_FORMAT_T format) : handle_(nullptr)
    {
        memset(&output_, 0, sizeof(output_));

        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = format;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS)
            handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    }

    bool valid() const { return handle_ != nullptr; }

    void reset()
    {
        if (!handle_) return;
        UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void mode(IVD_VIDEO_DECODE_MODE_T decode_mode)
    {
        if (!handle_) return;
        UWORD32 ip[5] = {
            sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
            static_cast<UWORD32>(decode_mode), 0
        };
        UWORD32 op[2] = {sizeof(op), 0};
        isvcd_api_function(handle_, ip, op);
    }

    void configure(UWORD32 cores, IVD_ARCH_T architecture, UWORD32 layer)
    {
        if (!handle_) return;

        UWORD32 op[4] = {2 * sizeof(UWORD32), 0, 0, 0};
        UWORD32 core_ip[4] = {
            sizeof(core_ip), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_NUM_CORES, cores
        };
        isvcd_api_function(handle_, core_ip, op);

        UWORD32 arch_ip[5] = {
            sizeof(arch_ip), IVD_CMD_VIDEO_CTL,
            IH264D_CMD_CTL_SET_PROCESSOR,
            static_cast<UWORD32>(architecture), 0
        };
        op[0] = 2 * sizeof(UWORD32);
        isvcd_api_function(handle_, arch_ip, op);

        /* Keep backing storage large enough for each accepted control size.
         * Try the public control's plausible versioned sizes rather than
         * supplying an object smaller than the size advertised to the API. */
        UWORD32 layer_ip[8] = {
            0, IVD_CMD_VIDEO_CTL, ISVCD_CMD_CTL_SET_TGT_LAYER,
            layer, 0, 0, 0, 0
        };
        const UWORD32 sizes[] = {16, 20, 24, 28, 32};
        for (UWORD32 n : sizes) {
            layer_ip[0] = n;
            op[0] = 2 * sizeof(UWORD32);
            if (isvcd_api_function(handle_, layer_ip, op) == IV_SUCCESS)
                break;
        }
    }

    void decode(const uint8_t *data, size_t size, bool direct)
    {
        if (!handle_ || !data || size <= 16 || size > UINT32_MAX) return;

        /* The reference target passes the complete original byte buffer as
         * one decode input. Do not strip configuration bytes or NAL prefixes. */
        ivd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_DECODE;
        ip.u4_ts = 0;
        ip.pv_stream_buffer = const_cast<uint8_t *>(data);
        ip.u4_num_Bytes = static_cast<UWORD32>(size);
        ip.s_out_buffer = output_;
        op.s_ivd_video_decode_op_t.u4_size = sizeof(ivd_video_decode_op_t);

        if (direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        const ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
        if (result.u4_pic_wd && result.u4_pic_ht)
            allocateOutput(result.u4_pic_wd, result.u4_pic_ht);

        /* Preserve decodeFrame's resolution-change reset-and-retry path. */
        if (IVD_RES_CHANGED == (result.u4_error_code & 0xff)) {
            reset();
            ip.s_out_buffer = output_;
            memset(&op, 0, sizeof(op));
            op.s_ivd_video_decode_op_t.u4_size =
                sizeof(ivd_video_decode_op_t);
            if (direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
            if (op.s_ivd_video_decode_op_t.u4_pic_wd &&
                op.s_ivd_video_decode_op_t.u4_pic_ht)
                allocateOutput(op.s_ivd_video_decode_op_t.u4_pic_wd,
                               op.s_ivd_video_decode_op_t.u4_pic_ht);
        }
    }

    void ensureOutput()
    {
        if (!output_.u4_num_bufs) allocateOutput(1024, 1024);
    }

private:
    void allocateOutput(UWORD32 width, UWORD32 height)
    {
        width = std::min(width, static_cast<UWORD32>(10240));
        height = std::min(height, static_cast<UWORD32>(10240));
        if (!width || !height) return;

        /* Retain old buffers: the decoder may still hold a display pointer. */
        const size_t plane_size = static_cast<size_t>(width) * height * 4;
        if (plane_size > 64 * 1024 * 1024) return;
        for (unsigned i = 0; i < 3; ++i) {
            std::unique_ptr<uint8_t[]> block(new uint8_t[plane_size]);
            output_.pu1_bufs[i] = block.get();
            output_.u4_min_out_buf_size[i] =
                static_cast<UWORD32>(plane_size);
            buffers_.push_back(std::move(block));
        }
        output_.u4_num_bufs = 3;
    }

    iv_obj_t *handle_;
    ivd_out_bufdesc_t output_;
    std::vector<std::unique_ptr<uint8_t[]>> buffers_;
};

static std::vector<uint8_t> makeCabacBSlice(const uint8_t *data, size_t size)
{
    /* Keep the seed's parameter sets and reference-picture history, but
     * replace the first SVC extension slice header with first_mb_in_slice=0,
     * slice_type=B, and pic_parameter_set_id=0. Its remaining bytes, including
     * reference and CABAC motion syntax, remain fuzzer-controlled. */
    std::vector<uint8_t> stream(data, data + size);
    bool replaced = false;
    for (size_t i = 0; i + 8 < stream.size(); ++i) {
        if (stream[i] != 0 || stream[i + 1] != 0 ||
            stream[i + 2] != 1 ||
            (stream[i + 3] & 0x1f) != 20)
            continue;
        stream[i + 7] = 0xa8; /* ue(0), ue(1): B, ue(0) */
        replaced = true;
        break;
    }

    if (!replaced) {
        /* Annex-B SVC extension NAL, followed by the same fuzz-controlled
         * CABAC payload when the seed has no replaceable extension NAL. */
        static const uint8_t prefix[] = {
            0, 0, 1, 0x74, 0x00, 0x20, 0x07, 0xa8
        };
        stream.insert(stream.end(), prefix, prefix + sizeof(prefix));
        stream.insert(stream.end(), data, data + size);
    }
    return stream;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 17 || size > 1 << 20) return 0;

    const IV_COLOR_FORMAT_T format =
        kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
    const UWORD32 cores = 1 + data[7] % 4;
    const IVD_ARCH_T architecture =
        kArchitectures[data[8] %
                       (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
    const UWORD32 layer = data[9] % 2;

    static Decoder variant(format);
    static Decoder anchor(format);
    static bool first = true;
    if (!variant.valid() || !anchor.valid()) return 0;

    if (!first) {
        variant.reset();
        anchor.reset();
    }
    first = false;

    /* Establish the original stream's SPS/PPS and picture history first. */
    variant.configure(cores, architecture, layer);
    variant.mode(IVD_DECODE_HEADER);
    variant.decode(data, size, false);
    variant.ensureOutput();
    variant.mode(IVD_DECODE_FRAME);

    /* This is a separate, direct public-decoder route before the anchored
     * call. The substituted B header selects the enhancement-layer CABAC
     * B-slice setup while mutations control the remaining slice syntax. */
    const std::vector<uint8_t> b_slice = makeCabacBSlice(data, size);
    variant.decode(b_slice.data(), b_slice.size(), true);
    variant.reset();
    variant.mode(IVD_DECODE_FRAME);
    variant.decode(b_slice.data(), b_slice.size(), true);

    /* Preserve the reference harness's raw (data, size) decodeFrame route. */
    anchor.configure(cores, architecture, layer);
    anchor.mode(IVD_DECODE_HEADER);
    anchor.decode(data, size, false);
    anchor.ensureOutput();
    anchor.mode(IVD_DECODE_FRAME);
    for (unsigned i = 0; i < 4; ++i)
        anchor.decode(data, size, false);

    return 0;
}