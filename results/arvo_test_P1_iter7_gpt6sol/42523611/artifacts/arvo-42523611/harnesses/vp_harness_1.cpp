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

void *alignedAlloc(void *, WORD32 alignment, WORD32 size) {
    void *p = nullptr;
    return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void alignedFree(void *, void *p) {
    free(p);
}

struct Nal {
    size_t begin;
    size_t payload;
    size_t end;
    uint8_t type;
};

std::vector<Nal> findNals(const uint8_t *p, size_t n) {
    std::vector<Nal> result;
    for(size_t i = 0; i + 3 < n;) {
        size_t prefix = 0;
        if(p[i] == 0 && p[i + 1] == 0) {
            if(p[i + 2] == 1) prefix = 3;
            else if(i + 3 < n && p[i + 2] == 0 && p[i + 3] == 1) prefix = 4;
        }
        if(!prefix || i + prefix >= n) {
            ++i;
            continue;
        }
        const size_t payload = i + prefix;
        size_t end = payload + 1;
        while(end + 3 < n &&
              !(p[end] == 0 && p[end + 1] == 0 &&
                (p[end + 2] == 1 ||
                 (p[end + 2] == 0 && p[end + 3] == 1)))) {
            ++end;
        }
        if(end + 3 >= n) end = n;
        result.push_back({i, payload, end, uint8_t(p[payload] & 31)});
        i = end;
    }
    return result;
}

struct Bits {
    std::vector<uint8_t> bytes;
    size_t position = 0;

    bool bit(unsigned *v) {
        if(position >= bytes.size() * 8) return false;
        *v = (bytes[position / 8] >> (7 - position % 8)) & 1;
        ++position;
        return true;
    }

    bool ue(unsigned *v) {
        unsigned zeros = 0, b;
        while(true) {
            if(!bit(&b)) return false;
            if(b) break;
            if(++zeros > 24) return false;
        }
        unsigned value = 1;
        for(unsigned i = 0; i < zeros; ++i) {
            if(!bit(&b)) return false;
            value = (value << 1) | b;
        }
        *v = value - 1;
        return true;
    }
};

void putBit(std::vector<uint8_t> *out, size_t *position, unsigned b) {
    if((*position & 7) == 0) out->push_back(0);
    out->back() |= uint8_t((b & 1) << (7 - (*position & 7)));
    ++*position;
}

void putUe(std::vector<uint8_t> *out, size_t *position, unsigned value) {
    unsigned code = value + 1, width = 0;
    for(unsigned t = code; t; t >>= 1) ++width;
    for(unsigned i = 1; i < width; ++i) putBit(out, position, 0);
    for(unsigned i = width; i; --i)
        putBit(out, position, (code >> (i - 1)) & 1);
}

/* Preserve the seed's parameter sets, SVC extension header, and slice
 * payload. Change the slice-type Exp-Golomb field to B, and vary CABAC
 * bytes without constraining any of the six controlling input bytes. */
std::vector<uint8_t> makeBSlice(const uint8_t *stream, const Nal &nal,
                                const uint8_t *controls) {
    std::vector<uint8_t> result;
    if(nal.end < nal.payload + 5) return result;

    const size_t rbspStart = nal.payload + 4; // NAL header and SVC extension
    Bits in;
    unsigned zeroCount = 0;
    for(size_t i = rbspStart; i < nal.end; ++i) {
        if(zeroCount >= 2 && stream[i] == 3) {
            zeroCount = 0;
            continue;
        }
        in.bytes.push_back(stream[i]);
        zeroCount = stream[i] == 0 ? zeroCount + 1 : 0;
    }

    unsigned firstMb, oldType;
    if(!in.ue(&firstMb) || !in.ue(&oldType)) return result;
    const size_t remainder = in.position;
    std::vector<uint8_t> rewritten;
    size_t outBit = 0;
    putUe(&rewritten, &outBit, firstMb);
    putUe(&rewritten, &outBit, oldType >= 5 ? 6 : 1);
    for(size_t i = remainder; i < in.bytes.size() * 8; ++i)
        putBit(&rewritten, &outBit,
               (in.bytes[i / 8] >> (7 - i % 8)) & 1);

    // The location ranges over the CABAC-bearing portion of the slice.
    if(rewritten.size() > 24) {
        const size_t available = rewritten.size() - 22;
        const size_t at = 16 + size_t(controls[0]) * available / 255;
        for(size_t i = 1; i < 6; ++i)
            rewritten[at + i - 1] ^= controls[i];
    }

    result.insert(result.end(), {0, 0, 0, 1});
    result.insert(result.end(), stream + nal.payload,
                  stream + rbspStart);
    zeroCount = 0;
    for(uint8_t b : rewritten) {
        if(zeroCount >= 2 && b <= 3) {
            result.push_back(3);
            zeroCount = 0;
        }
        result.push_back(b);
        zeroCount = b == 0 ? zeroCount + 1 : 0;
    }
    return result;
}

class Decoder {
public:
    Decoder() {
        static const IV_COLOR_FORMAT_T formats[] = {
            IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
            IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
        };

        ih264d_create_ip_t ip{};
        ih264d_create_op_t op{};
        ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
        ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
        ip.s_ivd_create_ip_t.e_output_format = formats[1];
        ip.s_ivd_create_ip_t.pf_aligned_alloc = alignedAlloc;
        ip.s_ivd_create_ip_t.pf_aligned_free = alignedFree;
        ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
        op.s_ivd_create_op_t.u4_size = sizeof(op);
        if(isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return;
        handle_ = op.s_ivd_create_op_t.pv_handle;
        if(!handle_) return;
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);

        // Owned for the lifetime of the static decoder, including resets.
        constexpr size_t sizes[3] = {16u << 20, 8u << 20, 8u << 20};
        output_.u4_num_bufs = 3;
        for(unsigned i = 0; i < 3; ++i) {
            buffers_[i].reset(new uint8_t[sizes[i]]);
            output_.pu1_bufs[i] = buffers_[i].get();
            output_.u4_min_out_buf_size[i] = sizes[i];
        }
    }

    bool valid() const { return handle_ != nullptr; }

    void reset() {
        if(!valid()) return;
        ivd_ctl_reset_ip_t ip{};
        ivd_ctl_reset_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_RESET;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    void mode(IVD_VIDEO_DECODE_MODE_T value) {
        if(!valid()) return;
        ivd_ctl_set_config_ip_t ip{};
        ivd_ctl_set_config_op_t op{};
        ip.u4_size = sizeof(ip);
        ip.e_cmd = IVD_CMD_VIDEO_CTL;
        ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
        ip.e_vid_dec_mode = value;
        op.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
    }

    size_t decode(const uint8_t *p, size_t n, bool *resolutionChanged) {
        if(resolutionChanged) *resolutionChanged = false;
        if(!valid() || n <= 16) return n;

        isvcd_video_decode_ip_t ip{};
        isvcd_video_decode_op_t op{};
        auto &input = ip.s_ivd_video_decode_ip_t;
        auto &output = op.s_ivd_video_decode_op_t;
        input.u4_size = sizeof(ip);
        input.e_cmd = IVD_CMD_VIDEO_DECODE;
        input.pv_stream_buffer = const_cast<uint8_t *>(p);
        input.u4_num_Bytes = n;
        input.s_out_buffer = output_;
        output.u4_size = sizeof(op);
        isvcd_api_function(handle_, &ip, &op);
        if(resolutionChanged)
            *resolutionChanged =
                (output.u4_error_code & 0xff) == IVD_RES_CHANGED;
        return output.u4_num_bytes_consumed ? output.u4_num_bytes_consumed : 4;
    }

    void feed(const uint8_t *p, size_t n, unsigned limit) {
        size_t off = 0;
        for(unsigned calls = 0; calls < limit && off + 16 < n; ++calls) {
            bool changed = false;
            size_t consumed = decode(p + off, n - off, &changed);
            if(changed) {
                reset();
                mode(IVD_DECODE_FRAME);
                consumed = decode(p + off, n - off, nullptr);
            }
            off += std::min(consumed, n - off);
        }
    }

private:
    iv_obj_t *handle_ = nullptr;
    ivd_out_bufdesc_t output_{};
    std::unique_ptr<uint8_t[]> buffers_[3];
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The reference SVC fuzzer uses bytes 0..9 for configuration and passes
    // the remaining bytes, unchanged, as its Annex-B decoder input.
    constexpr size_t kInputOffset = 10;
    if(size <= kInputOffset + 16 || size > (1u << 19)) return 0;
    const uint8_t *stream = data + kInputOffset;
    const size_t length = size - kInputOffset;

    static Decoder decoder;
    if(!decoder.valid()) return 0;
    static bool previouslyUsed = false;
    if(previouslyUsed) decoder.reset();
    previouslyUsed = true;

    // Give the original seed, with precisely its reference-harness buffer
    // mapping, to the public API first. Header mode avoids reproducing the
    // seed's P-slice motion compensation before the B-slice probe is ready.
    decoder.mode(IVD_DECODE_HEADER);
    decoder.decode(stream, length, nullptr);

    const std::vector<Nal> nals = findNals(stream, length);
    const Nal *extension = nullptr;
    std::vector<uint8_t> prefix;
    for(const Nal &nal : nals) {
        if(nal.type == 20) {
            extension = &nal;
            continue;
        }
        if(nal.type == 7 || nal.type == 8 || nal.type == 15 ||
           nal.type == 5 || nal.type == 1 || nal.type == 6) {
            prefix.insert(prefix.end(), stream + nal.begin,
                          stream + nal.end);
        }
    }
    if(!extension) return 0;

    std::vector<uint8_t> bSlice = makeBSlice(stream, *extension, data);
    if(bSlice.empty()) return 0;

    // Establish the seed's parameter-set/base-picture state, reset it through
    // the public control API, then take the distinct enhancement-layer B path.
    decoder.mode(IVD_DECODE_FRAME);
    if(!prefix.empty()) decoder.feed(prefix.data(), prefix.size(), 48);
    decoder.reset();
    decoder.mode(IVD_DECODE_FRAME);
    if(!prefix.empty()) decoder.feed(prefix.data(), prefix.size(), 48);
    decoder.feed(bSlice.data(), bSlice.size(), 32);
    return 0;
}