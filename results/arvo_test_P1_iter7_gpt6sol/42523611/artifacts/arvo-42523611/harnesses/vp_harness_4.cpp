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

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void iv_aligned_free(void *, void *p) { free(p); }

class Decoder {
 public:
  bool create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};

    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = IV_YUV_420SP_UV;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.pf_aligned_alloc = iv_aligned_malloc;
    ip.pf_aligned_free = iv_aligned_free;
    ip.pv_mem_ctxt = nullptr;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    return handle_ != nullptr;
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    // ivd_ctl_set_config_ip_t: size, command, subcommand, display width,
    // frame-skip mode, frame-output mode, decode mode.
    UWORD32 ip[] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
                    0, 0, 0, static_cast<UWORD32>(mode)};
    UWORD32 op[] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void decode(const uint8_t *data, size_t size, size_t *consumed = nullptr) {
    if (!handle_ || !data || size <= 16 || size > UINT32_MAX) return;

    ivd_video_decode_ip_t ip{};
    ivd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = output_;
    op.u4_size = sizeof(op);

    isvcd_api_function(handle_, &ip, &op);
    if ((op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }

    if (consumed) {
      *consumed = op.u4_num_bytes_consumed;
      if (!*consumed) *consumed = 4;
    }
  }

  bool allocateOutput() {
    constexpr size_t kBufferSize = 4 * 1024 * 1024;
    for (unsigned i = 0; i < 3; ++i) {
      buffers_[i].reset(new uint8_t[kBufferSize]);
      output_.pu1_bufs[i] = buffers_[i].get();
      output_.u4_min_out_buf_size[i] = kBufferSize;
    }
    output_.u4_num_bufs = 3;
    return true;
  }

 private:
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  std::unique_ptr<uint8_t[]> buffers_[3];
};

// Keep the original input intact. The reference fuzzer gives the decoder the
// entire byte buffer, then advances by the decoder's reported consumption.
void decodeInput(Decoder &decoder, const uint8_t *data, size_t size) {
  for (unsigned calls = 0; size > 16 && calls < 100; ++calls) {
    size_t consumed = 0;
    decoder.decode(data, size, &consumed);
    consumed = std::min(consumed, size);
    data += consumed;
    size -= consumed;
  }
}

size_t readUE(const uint8_t *p, size_t bits, size_t &at) {
  size_t zeros = 0;
  while (at < bits && !(p[at / 8] & (0x80u >> (at % 8)))) {
    ++zeros;
    ++at;
    if (zeros > 16) return SIZE_MAX;
  }
  if (at == bits || zeros >= sizeof(size_t) * 8) return SIZE_MAX;
  ++at;
  size_t value = 1;
  for (size_t i = 0; i < zeros; ++i) {
    if (at == bits) return SIZE_MAX;
    value = (value << 1) | !!(p[at / 8] & (0x80u >> (at % 8)));
    ++at;
  }
  return value - 1;
}

void putBit(std::vector<uint8_t> &out, size_t &bits, bool bit) {
  if (bits % 8 == 0) out.push_back(0);
  if (bit) out.back() |= static_cast<uint8_t>(0x80u >> (bits % 8));
  ++bits;
}

void putUE(std::vector<uint8_t> &out, size_t &bits, size_t value) {
  ++value;
  size_t n = 0;
  for (size_t t = value; t > 1; t >>= 1) ++n;
  for (size_t i = 0; i < n; ++i) putBit(out, bits, false);
  for (size_t i = n + 1; i > 0; --i)
    putBit(out, bits, (value >> (i - 1)) & 1);
}

// Reuse the seed's SVC NAL header, PPS and slice body rather than inventing
// parameter sets. Only the second Exp-Golomb field (slice_type) is made B.
std::vector<uint8_t> makeBSlice(const uint8_t *data, size_t size) {
  for (size_t i = 0; i + 24 < size; ++i) {
    size_t prefix = 0;
    if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1)
      prefix = 3;
    else if (i + 4 < size && data[i] == 0 && data[i + 1] == 0 &&
             data[i + 2] == 0 && data[i + 3] == 1)
      prefix = 4;
    if (!prefix) continue;

    const size_t nal = i + prefix;
    if ((data[nal] & 31) != 20 || nal + 4 >= size) continue;
    // Prefer a non-IDR coded-slice extension: an IDR B slice is invalid.
    if (data[nal + 1] & 0x40) continue;

    size_t end = nal + 4;
    while (end + 3 < size &&
           !(data[end] == 0 && data[end + 1] == 0 &&
             (data[end + 2] == 1 ||
              (data[end + 2] == 0 && data[end + 3] == 1))))
      ++end;
    if (end <= nal + 12) continue;

    const uint8_t *body = data + nal + 4;
    const size_t bodyBits = (end - nal - 4) * 8;
    size_t bit = 0;
    if (readUE(body, bodyBits, bit) == SIZE_MAX) continue;
    const size_t typeStart = bit;
    if (readUE(body, bodyBits, bit) == SIZE_MAX) continue;

    std::vector<uint8_t> result;
    result.insert(result.end(), data + i, data + nal + 4);

    std::vector<uint8_t> rewritten;
    size_t written = 0;
    for (size_t b = 0; b < typeStart; ++b)
      putBit(rewritten, written, body[b / 8] & (0x80u >> (b % 8)));
    putUE(rewritten, written, 1);  // CABAC enhancement-layer B slice.
    for (size_t b = bit; b < bodyBits; ++b)
      putBit(rewritten, written, body[b / 8] & (0x80u >> (b % 8)));

    result.insert(result.end(), rewritten.begin(), rewritten.end());
    return result;
  }
  return {};
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= 16) return 0;

  static Decoder decoder;
  static const bool ready = decoder.create() && decoder.allocateOutput();
  if (!ready) return 0;

  decoder.reset();
  decoder.setMode(IVD_DECODE_HEADER);
  decoder.decode(data, size);
  decoder.setMode(IVD_DECODE_FRAME);

  // Anchor: no prefix is consumed, no bytes are translated, and the original
  // buffer is passed to the public decode API before constructing a variant.
  decodeInput(decoder, data, size);

  // Exercise the reference-picture lifecycle on the same unmodified input.
  decoder.reset();
  decoder.setMode(IVD_DECODE_FRAME);
  decodeInput(decoder, data, size);

  // Replay the seed's parameter sets and pictures, then submit a B-slice
  // variant. Its CABAC body remains fuzz-controlled; the first bytes are also
  // spliced into the partition/MV syntax region without restricting their
  // values.
  std::vector<uint8_t> bSlice = makeBSlice(data, size);
  if (!bSlice.empty()) {
    decoder.reset();
    decoder.setMode(IVD_DECODE_FRAME);
    decodeInput(decoder, data, size);

    const size_t syntax = 4 + 4 + 32;
    for (size_t j = 0; j < 16 && j < size && syntax + j < bSlice.size(); ++j)
      bSlice[syntax + j] = data[j];
    decoder.decode(bSlice.data(), bSlice.size());
  }

  return 0;
}