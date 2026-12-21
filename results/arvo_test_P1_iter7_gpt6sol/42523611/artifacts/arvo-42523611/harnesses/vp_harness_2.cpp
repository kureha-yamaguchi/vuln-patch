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

void *alignedAlloc(void *, WORD32 alignment, WORD32 size)
{
    void *p = nullptr;
    return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void alignedFree(void *, void *p) { free(p); }

class BitWriter
{
public:
    void bit(unsigned value)
    {
        if(bit_count_ == 0) bytes_.push_back(0);
        bytes_.back() |= static_cast<uint8_t>((value & 1U) << (7 - bit_count_));
        bit_count_ = (bit_count_ + 1) & 7;
    }

    void bits(unsigned value, unsigned count)
    {
        while(count) bit((value >> --count) & 1U);
    }

    void ue(unsigned value)
    {
        uint64_t code = static_cast<uint64_t>(value) + 1;
        unsigned width = 0;
        for(uint64_t n = code; n; n >>= 1) ++width;
        for(unsigned i = 1; i < width; ++i) bit(0);
        for(unsigned i = width; i; --i) bit((code >> (i - 1)) & 1U);
    }

    void se(int value)
    {
        ue(value <= 0 ? static_cast<unsigned>(-2 * value)
                      : static_cast<unsigned>(2 * value - 1));
    }

    void alignWithOne()
    {
        bit(1);
        while(bit_count_) bit(0);
    }

    const std::vector<uint8_t> &bytes() const { return bytes_; }

private:
    std::vector<uint8_t> bytes_;
    unsigned bit_count_ = 0;
};

void appendNal(std::vector<uint8_t> &stream, uint8_t header,
               const std::vector<uint8_t> &rbsp)
{
    stream.insert(stream.end(), {0, 0, 1, header});
    unsigned zeros = 0;
    for(uint8_t byte : rbsp)
    {
        if(zeros >= 2 && byte <= 3)
        {
            stream.push_back(3);
            zeros = 0;
        }
        stream.push_back(byte);
        zeros = byte == 0 ? zeros + 1 : 0;
    }
}

// Read only the two initial Exp-Golomb fields of an existing PPS, so that
// the additional CABAC PPS refers to the same SPS as the input stream.
unsigned sourceSpsId(const uint8_t *data, size_t size)
{
    for(size_t i = 0; i + 5 < size; ++i)
    {
        size_t start = 0;
        if(i + 4 < size && data[i] == 0 && data[i + 1] == 0 &&
           data[i + 2] == 1)
            start = i + 3;
        else if(i + 5 < size && data[i] == 0 && data[i + 1] == 0 &&
                data[i + 2] == 0 && data[i + 3] == 1)
            start = i + 4;
        if(!start || (data[start] & 31) != 8) continue;

        size_t bitpos = (start + 1) * 8;
        auto readUE = [&](unsigned &result) -> bool {
            unsigned leading = 0;
            while(bitpos / 8 < size &&
                  !(data[bitpos / 8] & (0x80U >> (bitpos & 7))))
            {
                ++bitpos;
                if(++leading > 16) return false;
            }
            if(bitpos / 8 >= size) return false;
            ++bitpos;
            unsigned suffix = 0;
            for(unsigned j = 0; j < leading; ++j)
            {
                if(bitpos / 8 >= size) return false;
                suffix = (suffix << 1) |
                         !!(data[bitpos / 8] & (0x80U >> (bitpos & 7)));
                ++bitpos;
            }
            result = ((1U << leading) - 1) + suffix;
            return true;
        };
        unsigned pps = 0, sps = 0;
        if(readUE(pps) && readUE(sps) && sps < 32) return sps;
    }
    return 0;
}

std::vector<uint8_t> makeVariant(const uint8_t *data, size_t size)
{
    // Preserve the entire PoC-shaped input, including its existing parameter
    // sets and base pictures. The following NALs exercise a separate CABAC
    // enhancement-layer B-slice decode after the explicit decoder reset.
    std::vector<uint8_t> stream(data, data + size);

    BitWriter pps;
    pps.ue(1);                       // Separate PPS ID.
    pps.ue(sourceSpsId(data, size)); // Existing SPS ID.
    pps.bit(1);                      // entropy_coding_mode_flag: CABAC.
    pps.bit(0);
    pps.ue(0); // num_slice_groups_minus1.
    pps.ue(0); // num_ref_idx_l0_default_active_minus1.
    pps.ue(0); // num_ref_idx_l1_default_active_minus1.
    pps.bit(0);
    pps.bits(0, 2);
    pps.se(0);
    pps.se(0);
    pps.se(0);
    pps.bit(1); // deblocking_filter_control_present_flag.
    pps.bit(0);
    pps.bit(0);
    pps.alignWithOne();
    appendNal(stream, 0x68, pps.bytes());

    // SVC coded-slice extension: non-IDR, dependency_id 1, quality_id 0,
    // no inter-layer prediction. The slice header selects a CABAC B slice.
    BitWriter slice;
    slice.ue(0); // first_mb_in_slice.
    slice.ue(1); // B slice.
    slice.ue(1); // CABAC PPS above.
    slice.bits(size > 4 ? data[4] : 0, 4); // frame_num.
    slice.bits(size > 5 ? data[5] : 0, 4); // pic_order_cnt_lsb.
    slice.bit(size > 1 ? data[1] & 1 : 1); // direct_spatial_mv_pred_flag.
    slice.bit(1); // num_ref_idx_active_override_flag.
    // Do not reduce the fuzzed reference counts to a supposedly safe range.
    slice.ue(size > 2 ? data[2] : 0);
    slice.ue(size > 3 ? data[3] : 0);
    slice.bit(0); // ref_pic_list_reordering_flag_l0.
    slice.bit(0); // ref_pic_list_reordering_flag_l1.
    slice.ue(0);  // cabac_init_idc.
    slice.se(0);  // slice_qp_delta.
    slice.ue(1);  // disable_deblocking_filter_idc.
    slice.alignWithOne(); // CABAC alignment.

    std::vector<uint8_t> rbsp = {0x80, 0x90, 0x07};
    const auto &header = slice.bytes();
    rbsp.insert(rbsp.end(), header.begin(), header.end());

    // Supply unmodified fuzz bytes as CABAC-coded partition, reference and
    // motion-vector syntax, rather than translating their values into a
    // hand-selected set of safe predictions.
    const size_t payload_size = std::min(size, static_cast<size_t>(4096));
    rbsp.insert(rbsp.end(), data, data + payload_size);
    rbsp.insert(rbsp.end(), {0x80, 0, 0, 0});
    appendNal(stream, 0x14, rbsp);
    return stream;
}

class Decoder
{
public:
    Decoder()
    {
        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420P;
        ip.s_ivd_create_ip_t.pf_aligned_alloc = alignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = alignedFree;
        op.s_ivd_create_op_t.u4_size = sizeof(op);

        if(isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
        // pv_handle is declared void *; an explicit conversion is required
        // before storing it as the API's iv_obj_t handle.
        handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
        if(!handle_) return;

        constexpr size_t kPlaneSize = 4U * 1024U * 1024U;
        output_.u4_num_bufs = 3;
        for(unsigned i = 0; i < 3; ++i)
        {
            planes_[i].reset(new uint8_t[kPlaneSize]);
            output_.pu1_bufs[i] = planes_[i].get();
            output_.u4_min_out_buf_size[i] = kPlaneSize;
        }
    }

    bool ready() const { return handle_ != nullptr; }

    void reset()
    {
        if(!ready()) return;
        ivd_ctl_reset_ip_t ip{};
        ivd_ctl_reset_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void setMode(IVD_VIDEO_DECODE_MODE_T mode)
    {
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.e_vid_dec_mode = mode;
        ip.e_frm_skip_mode = IVD_SKIP_NONE;
        ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void decode(const uint8_t *data, size_t size, bool retryResolutionChange)
    {
        if(!ready() || size <= 16) return;

        setMode(IVD_DECODE_HEADER);
        feed(data, size, false, 32);
        setMode(IVD_DECODE_FRAME);
        feed(data, size, retryResolutionChange, 100);
    }

private:
    void feed(const uint8_t *data, size_t size, bool retryResolutionChange,
              unsigned callLimit)
    {
        size_t offset = 0;
        bool retried = false;
        for(unsigned calls = 0; calls < callLimit && offset < size; ++calls)
        {
            ivd_video_decode_ip_t ip{};
            ivd_video_decode_op_t op{};
            ip.u4_size = sizeof(ip);
            ip.e_cmd = IVD_CMD_VIDEO_DECODE;
            ip.pv_stream_buffer = const_cast<uint8_t *>(data + offset);
            ip.u4_num_Bytes = static_cast<UWORD32>(size - offset);
            ip.s_out_buffer = output_;
            op.u4_size = sizeof(op);

            isvcd_api_function(handle_, &ip, &op);
            if(retryResolutionChange && !retried &&
               (op.u4_error_code & 0xff) == IVD_RES_CHANGED)
            {
                retried = true;
                reset();
                // As in the reference decoder, submit the same bytes again.
                isvcd_api_function(handle_, &ip, &op);
            }

            size_t consumed = op.u4_num_bytes_consumed;
            if(consumed == 0) consumed = 4;
            offset += std::min(consumed, size - offset);
        }
    }

    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t output_{};
    std::unique_ptr<uint8_t[]> planes_[3];
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size <= 16 || size > 65536) return 0;

    static Decoder decoder;
    if(!decoder.ready()) return 0;

    // Keep the seed's original byte-for-byte stream-to-API mapping.
    decoder.reset();
    decoder.decode(data, size, false);

    // Exercise reference selection and bidirectional prediction after the
    // picture-buffer lifetime transition, using an additional SVC B NAL.
    decoder.reset();
    std::vector<uint8_t> variant = makeVariant(data, size);
    decoder.decode(variant.data(), variant.size(), true);
    return 0;
}