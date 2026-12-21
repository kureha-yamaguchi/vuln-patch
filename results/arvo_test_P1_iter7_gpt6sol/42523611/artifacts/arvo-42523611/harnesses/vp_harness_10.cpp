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

#include <new>
#include <vector>

/* The decoder implementation declares this entry point, but the public
 * headers used by the existing fuzz target do not. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *alignedAlloc(void *, WORD32 alignment, WORD32 size) {
    if(size <= 0) return nullptr;
    if(alignment < static_cast<WORD32>(sizeof(void *)))
        alignment = sizeof(void *);
    void *p = nullptr;
    return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void alignedFree(void *, void *p) {
    free(p);
}

class Bits {
  public:
    void bit(unsigned value) {
        if((count_ & 7) == 0) bytes_.push_back(0);
        bytes_.back() |= (value & 1u) << (7 - (count_ & 7));
        ++count_;
    }

    void bits(unsigned value, unsigned width) {
        while(width) bit(value >> --width);
    }

    void ue(unsigned value) {
        unsigned code = value + 1;
        unsigned width = 0;
        for(unsigned n = code; n; n >>= 1) ++width;
        for(unsigned i = 1; i < width; ++i) bit(0);
        bits(code, width);
    }

    void se(int value) {
        ue(value <= 0 ? static_cast<unsigned>(-2 * value)
                      : static_cast<unsigned>(2 * value - 1));
    }

    void trailing() {
        bit(1);
        while(count_ & 7) bit(0);
    }

    void byteAlign() {
        while(count_ & 7) bit(0);
    }

    const std::vector<uint8_t> &bytes() const { return bytes_; }

  private:
    std::vector<uint8_t> bytes_;
    unsigned count_ = 0;
};

void nal(std::vector<uint8_t> &stream, uint8_t header,
         const std::vector<uint8_t> &extension,
         const std::vector<uint8_t> &rbsp) {
    stream.insert(stream.end(), {0, 0, 0, 1, header});
    stream.insert(stream.end(), extension.begin(), extension.end());

    unsigned zeros = 0;
    for(uint8_t byte : rbsp) {
        if(zeros >= 2 && byte <= 3) {
            stream.push_back(3);
            zeros = 0;
        }
        stream.push_back(byte);
        zeros = byte == 0 ? zeros + 1 : 0;
    }
}

/* A small Annex-B SVC stream. Its CABAC slice header selects a B slice;
 * bytes from the original input supply the reference-count syntax and the
 * CABAC payload rather than replacing the original input's API path. */
std::vector<uint8_t> makeBSliceStream(const uint8_t *data, size_t size) {
    std::vector<uint8_t> stream;

    Bits sps;
    sps.bits(100, 8);              // High profile, base SPS
    sps.bits(0, 8);
    sps.bits(30, 8);
    sps.ue(0);                     // SPS id
    sps.ue(1);                     // 4:2:0
    sps.ue(0);
    sps.ue(0);
    sps.bit(0);
    sps.bit(0);
    sps.ue(0);                     // four-bit frame_num
    sps.ue(0);                     // POC type zero
    sps.ue(0);                     // four-bit POC
    sps.ue(2);                     // reference pictures
    sps.bit(0);
    sps.ue(0);                     // one macroblock wide
    sps.ue(0);                     // one macroblock high
    sps.bit(1);                    // frame_mbs_only_flag
    sps.bit(1);                    // direct_8x8_inference_flag
    sps.bit(0);
    sps.bit(0);
    sps.trailing();
    nal(stream, 0x67, {}, sps.bytes());

    Bits subset;
    subset.bits(86, 8);            // Scalable High profile
    subset.bits(0, 8);
    subset.bits(30, 8);
    subset.ue(0);
    subset.ue(1);
    subset.ue(0);
    subset.ue(0);
    subset.bit(0);
    subset.bit(0);
    subset.ue(0);
    subset.ue(0);
    subset.ue(0);
    subset.ue(2);
    subset.bit(0);
    subset.ue(0);
    subset.ue(0);
    subset.bit(1);
    subset.bit(1);
    subset.bit(0);
    subset.bit(0);
    subset.bit(0);                 // inter-layer deblocking control
    subset.bits(0, 2);             // extended spatial scalability
    subset.bit(0);
    subset.bits(0, 2);
    subset.bit(0);
    subset.bits(0, 2);
    for(int i = 0; i < 4; ++i) subset.se(0);
    subset.bit(0);                 // tcoeff level prediction
    subset.bit(1);                 // slice header restriction
    subset.bit(0);                 // SVC VUI absent
    subset.bit(0);                 // no further extension
    subset.trailing();
    nal(stream, 0x6f, {}, subset.bytes());

    for(unsigned id = 0; id != 2; ++id) {
        Bits pps;
        pps.ue(id);
        pps.ue(0);
        pps.bit(id == 0);          // PPS 0: CABAC; PPS 1: base CAVLC
        pps.bit(0);
        pps.ue(0);
        pps.ue(0);
        pps.ue(0);
        pps.bit(0);
        pps.bits(0, 2);
        pps.se(0);
        pps.se(0);
        pps.se(0);
        pps.bit(0);
        pps.bit(0);
        pps.bit(0);
        pps.trailing();
        nal(stream, 0x68, {}, pps.bytes());
    }

    /* One complete 16x16 base-layer I_PCM picture supplies picture storage
     * without requiring fuzz bytes to encode a valid intra macroblock. */
    Bits base;
    base.ue(0);
    base.ue(2);                    // I slice
    base.ue(1);                    // CAVLC PPS
    base.bits(0, 4);
    base.ue(0);                    // IDR pic id
    base.bits(0, 4);
    base.bit(0);
    base.bit(0);
    base.se(0);
    base.ue(25);                   // I_PCM macroblock
    base.byteAlign();
    std::vector<uint8_t> baseRbsp = base.bytes();
    baseRbsp.insert(baseRbsp.end(), 384, 128);
    baseRbsp.push_back(0x80);
    nal(stream, 0x65, {}, baseRbsp);

    Bits b;
    b.ue(0);                       // first_mb_in_slice
    b.ue(1);                       // B slice, not the PoC's P-slice path
    b.ue(0);                       // CABAC PPS
    b.bits(1, 4);
    b.bits(1, 4);
    b.bit(1);                      // direct_spatial_mv_pred_flag
    const bool overrideRefs = size > 11 && (data[11] & 1);
    b.bit(overrideRefs);
    if(overrideRefs) {
        b.ue(size > 12 ? data[12] : 0);
        b.ue(size > 13 ? data[13] : 0);
    }
    b.bit(0);                      // L0 reordering
    b.bit(0);                      // L1 reordering
    b.ue(0);                       // cabac_init_idc
    b.se(0);                       // slice_qp_delta
    b.bit(1);                      // CABAC alignment
    b.byteAlign();

    std::vector<uint8_t> bRbsp = b.bytes();
    const size_t payload = std::min(size, static_cast<size_t>(8192));
    bRbsp.insert(bRbsp.end(), data, data + payload);
    bRbsp.insert(bRbsp.end(), 32, 0xff);

    /* type 20, SVC extension, dependency_id 1, quality_id 0 */
    nal(stream, 0x14, {0x80, 0x90, 0x07}, bRbsp);
    return stream;
}

class Decoder {
  public:
    explicit Decoder(IV_COLOR_FORMAT_T format) : format_(format) {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.e_output_format = format_;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = alignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = alignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if(isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if(!handle_) return;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
        allocateOutput(256, 256);
    }

    ~Decoder() {
        if(!handle_) return;
        ivd_delete_ip_t ip{};
        ivd_delete_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_DELETE;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    bool valid() const { return handle_ && output_; }

    void mode(IVD_VIDEO_DECODE_MODE_T decodeMode) {
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.e_vid_dec_mode = decodeMode;
        ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        ip.e_frm_skip_mode = IVD_SKIP_NONE;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void reset() {
        ivd_ctl_reset_ip_t ip{};
        ivd_ctl_reset_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void decode(const uint8_t *data, size_t size, bool direct) {
        if(!valid() || size > UINT32_MAX) return;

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

        if(direct)
            isvcd_video_decode(handle_, &ip, &op);
        else
            isvcd_api_function(handle_, &ip, &op);

        const ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
        if(result.u4_pic_wd && result.u4_pic_ht)
            allocateOutput(result.u4_pic_wd, result.u4_pic_ht);

        if((result.u4_error_code & 0xff) == IVD_RES_CHANGED) {
            reset();
            base.s_out_buffer = out_;
            op.s_ivd_video_decode_op_t.u4_size = sizeof(op);
            if(direct)
                isvcd_video_decode(handle_, &ip, &op);
            else
                isvcd_api_function(handle_, &ip, &op);
        }
    }

  private:
    void allocateOutput(UWORD32 width, UWORD32 height) {
        if(width == width_ && height == height_ && output_) return;
        if(width == 0 || height == 0 || width > 4096 || height > 4096)
            return;

        const size_t plane = std::max<size_t>(
            128 * 128, static_cast<size_t>(width) * height * 2 + 4096);
        const unsigned count =
            format_ == IV_YUV_420P ? 3 :
            (format_ == IV_YUV_420SP_UV || format_ == IV_YUV_420SP_VU) ? 2 : 1;
        std::unique_ptr<uint8_t[]> next(
            new(std::nothrow) uint8_t[plane * count]());
        if(!next) return;

        output_ = std::move(next);
        width_ = width;
        height_ = height;
        memset(&out_, 0, sizeof(out_));
        out_.u4_num_bufs = count;
        for(unsigned i = 0; i < count; ++i) {
            out_.pu1_bufs[i] = output_.get() + plane * i;
            out_.u4_min_out_buf_size[i] = plane;
        }
    }

    IV_COLOR_FORMAT_T format_;
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t out_{};
    std::unique_ptr<uint8_t[]> output_;
    UWORD32 width_ = 0;
    UWORD32 height_ = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if(size < 17 || size > (1u << 20)) return 0;

    static const IV_COLOR_FORMAT_T formats[] = {
        IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
        IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
    };
    Decoder decoder(formats[data[6] % 6]);
    if(!decoder.valid()) return 0;

    /* Preserve the seed's raw (data, size) mapping. Exercise the distinct
     * decoder entry point with those bytes before the ordinary API route. */
    decoder.mode(IVD_DECODE_HEADER);
    decoder.decode(data, size, true);
    decoder.mode(IVD_DECODE_FRAME);
    decoder.decode(data, size, true);

    /* Reset frees dynamic pictures. Then feed an in-memory CABAC
     * enhancement-layer B-slice candidate with fuzz-controlled syntax. */
    decoder.reset();
    decoder.mode(IVD_DECODE_FRAME);
    const std::vector<uint8_t> bStream = makeBSliceStream(data, size);
    decoder.decode(bStream.data(), bStream.size(), true);

    /* Keep the reference harness's unmodified input-to-decode mapping as an
     * additional path; neither call prefixes nor rewrites the PoC bytes. */
    decoder.decode(data, size, false);
    return 0;
}