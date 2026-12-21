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

/* The public header declares the API dispatcher; this decoder entry point is
 * also defined in the supplied source excerpt. Its output is larger than the
 * ordinary IVD output structure, so calls below provide padded storage. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

static void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (alignment < static_cast<WORD32>(sizeof(void *)))
    alignment = sizeof(void *);
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

static void iv_aligned_free(void *, void *p) { free(p); }

struct DecodeOutput {
  ivd_video_decode_op_t base;
  uint8_t additional_svc_output[512];
};

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) : format_(format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_)
        handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    }
  }

  ~Decoder() {
    if (!handle_) return;
    UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool valid() const { return handle_ != nullptr; }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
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

  void ensureOutput(UWORD32 width, UWORD32 height) {
    if (!width || !height || width > 4096 || height > 4096) return;
    const size_t pixels = static_cast<size_t>(width) * height;
    if (pixels <= capacity_) return;
    for (unsigned i = 0; i < 3; ++i) {
      buffers_[i].reset(new uint8_t[pixels]);
      out_.pu1_bufs[i] = buffers_[i].get();
      out_.u4_min_out_buf_size[i] = pixels;
    }
    out_.u4_num_bufs = 3;
    capacity_ = pixels;
  }

  DecodeOutput decode(const uint8_t *data, size_t size, bool direct) {
    DecodeOutput op{};
    if (!handle_ || size > UINT32_MAX) return op;
    ivd_video_decode_ip_t ip{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = out_;

    /* Keep the API-visible size used by the reference decodeFrame call.
     * The actual backing object accommodates the SVC decoder's larger memset. */
    op.base.u4_size = sizeof(ivd_video_decode_op_t);
    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);
    return op;
  }

 private:
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  std::unique_ptr<uint8_t[]> buffers_[3];
  size_t capacity_ = 0;
};

/* Preserve parameter sets and base pictures from the fuzzed stream, but
 * replace its extension slices with a CABAC B-slice candidate. */
static std::vector<uint8_t> makeBSliceVariant(const uint8_t *data, size_t size) {
  std::vector<uint8_t> result;
  const size_t limit = std::min(size, static_cast<size_t>(65536));
  auto startCode = [&](size_t p) {
    return p + 3 < limit && data[p] == 0 && data[p + 1] == 0 &&
           (data[p + 2] == 1 ||
            (data[p + 2] == 0 && data[p + 3] == 1));
  };

  for (size_t p = 0; p + 4 < limit;) {
    if (!startCode(p)) {
      ++p;
      continue;
    }
    size_t header = p + (data[p + 2] == 1 ? 3 : 4);
    if (header >= limit) break;
    size_t end = header + 1;
    while (end + 3 < limit && !startCode(end)) ++end;
    if (end + 3 >= limit) end = limit;
    const unsigned nal = data[header] & 31;
    if (nal == 7 || nal == 8 || nal == 15 || nal == 5 || nal == 1)
      result.insert(result.end(), data + p, data + end);
    p = end;
  }

  /* Annex-B SVC slice extension, dependency_id 1, followed by a B
   * slice_type Exp-Golomb code. Leave the reference and CABAC syntax to the
   * fuzz input rather than restricting it to a handful of safe values. */
  static const uint8_t prefix[] = {
      0, 0, 0, 1, 0x74, 0x01, 0x20, 0x07
  };
  result.insert(result.end(), prefix, prefix + sizeof(prefix));

  const uint32_t first_mb =
      size >= 2 ? (uint32_t(data[0]) << 8) | data[1] : 0;
  const uint32_t pps_id = size >= 3 ? data[2] : 0;
  uint8_t byte = 0;
  unsigned used = 0;
  auto bit = [&](unsigned v) {
    byte = static_cast<uint8_t>((byte << 1) | (v & 1));
    if (++used == 8) {
      result.push_back(byte);
      byte = 0;
      used = 0;
    }
  };
  auto ue = [&](uint32_t value) {
    uint32_t code = value + 1;
    unsigned bits = 0;
    for (uint32_t n = code; n; n >>= 1) ++bits;
    for (unsigned i = 1; i < bits; ++i) bit(0);
    for (unsigned i = bits; i; --i) bit(code >> (i - 1));
  };
  ue(first_mb);
  ue(1);                 // B slice
  ue(pps_id);
  if (used) result.push_back(static_cast<uint8_t>(byte << (8 - used)));

  if (size) result.insert(result.end(), data, data + limit);
  return result;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > UINT32_MAX) return 0;

  /* Keep the reference harness's configuration-byte positions. Neither the
   * probe nor the anchored decode consumes a prefix from (data, size). */
  static const IV_COLOR_FORMAT_T formats[] = {
      IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
      IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
  };
  const IV_COLOR_FORMAT_T format = formats[data[6] % 6];

  /* Exercise the distinct, direct SVC decode entry before the anchored API
   * path. Use a separate decoder so the probe cannot change anchor state. */
  Decoder probe(format);
  if (probe.valid()) {
    probe.setMode(IVD_DECODE_HEADER);
    auto variant = makeBSliceVariant(data, size);
    if (variant.size() > 16) {
      DecodeOutput header = probe.decode(variant.data(), variant.size(), false);
      probe.ensureOutput(header.base.u4_pic_wd, header.base.u4_pic_ht);
      probe.ensureOutput(1920, 1088);
      probe.setMode(IVD_DECODE_FRAME);
      DecodeOutput frame = probe.decode(variant.data(), variant.size(), true);
      if ((frame.base.u4_error_code & 0xff) == IVD_RES_CHANGED) {
        probe.reset();
        probe.setMode(IVD_DECODE_FRAME);
        probe.decode(variant.data(), variant.size(), true);
      }
    }
  }

  Decoder anchor(format);
  if (!anchor.valid()) return 0;

  /* Reference-style header pass and decodeFrame pass: the original, entire
   * input buffer is supplied unchanged to both calls. */
  anchor.setMode(IVD_DECODE_HEADER);
  DecodeOutput header = anchor.decode(data, size, false);
  anchor.ensureOutput(header.base.u4_pic_wd, header.base.u4_pic_ht);
  anchor.ensureOutput(1920, 1088);
  anchor.setMode(IVD_DECODE_FRAME);

  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < size; ++calls) {
    DecodeOutput frame = anchor.decode(data + offset, size - offset, false);
    if ((frame.base.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      anchor.reset();
      anchor.setMode(IVD_DECODE_FRAME);
      frame = anchor.decode(data + offset, size - offset, false);
    }
    anchor.ensureOutput(frame.base.u4_pic_wd, frame.base.u4_pic_ht);
    size_t consumed = frame.base.u4_num_bytes_consumed;
    offset += std::min(size - offset, consumed ? consumed : size_t{4});
  }
  return 0;
}