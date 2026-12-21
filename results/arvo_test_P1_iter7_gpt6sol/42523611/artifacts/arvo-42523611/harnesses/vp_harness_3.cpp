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

void *AlignedMalloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) {
  free(p);
}

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};

    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedMalloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_) handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    }
  }

  ~Decoder() {
    if (!handle_) return;
    ivd_delete_ip_t ip{};
    ivd_delete_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_DELETE;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  bool valid() const { return handle_ != nullptr; }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.u4_disp_wd = 0;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_vid_dec_mode = mode;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  void reset() {
    if (!handle_) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  void setTargetLayer(uint8_t dependency_id) {
    if (!handle_) return;

    isvcd_ctl_set_tgt_layer_ip_t ip{};
    UWORD32 op[2] = {sizeof(op), 0};

    // The control request begins with size, command and subcommand. Its
    // target identifiers follow those three words.
    UWORD32 header[] = {
        sizeof(ip), IVD_CMD_VIDEO_CTL, ISVCD_CMD_CTL_SET_TGT_LAYER
    };
    memcpy(&ip, header, sizeof(header));
    if (sizeof(ip) > sizeof(header)) {
      reinterpret_cast<uint8_t *>(&ip)[sizeof(header)] = dependency_id;
    }
    isvcd_api_function(handle_, &ip, op);
  }

  void decodeHeader(const uint8_t *data, size_t size) {
    if (!handle_ || size > UINT32_MAX) return;
    ivd_video_decode_ip_t ip{};
    ivd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    op.u4_size = sizeof(op);

    isvcd_api_function(handle_, &ip, &op);
    if ((op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }
    updateBuffers(op.u4_pic_wd, op.u4_pic_ht);
  }

  size_t decodeFrame(const uint8_t *data, size_t size) {
    if (!handle_ || size > UINT32_MAX) return size;

    ivd_video_decode_ip_t ip{};
    ivd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = out_;
    op.u4_size = sizeof(op);

    isvcd_api_function(handle_, &ip, &op);
    if ((op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }

    updateBuffers(op.u4_pic_wd, op.u4_pic_ht);
    return op.u4_num_bytes_consumed ? op.u4_num_bytes_consumed : 4;
  }

  void decodeStream(const uint8_t *data, size_t size) {
    if (!handle_ || !size) return;
    setMode(IVD_DECODE_HEADER);
    decodeHeader(data, size);
    if (!out_.u4_num_bufs) updateBuffers(640, 480);
    setMode(IVD_DECODE_FRAME);

    size_t offset = 0;
    for (size_t calls = 0; calls < kMaxDecodeCalls && offset < size; ++calls) {
      size_t consumed = decodeFrame(data + offset, size - offset);
      offset += std::min(consumed, size - offset);
    }
  }

 private:
  void updateBuffers(UWORD32 width, UWORD32 height) {
    if (!width || !height || width > 4096 || height > 4096) return;
    if (width == width_ && height == height_) return;

    // Give every advertised output plane enough space for any supported
    // output format. The decoder still receives its ordinary output descriptor.
    const size_t plane_size = static_cast<size_t>(width) * height * 4;
    for (auto &plane : planes_) plane.resize(plane_size);
    memset(&out_, 0, sizeof(out_));
    out_.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      out_.pu1_bufs[i] = planes_[i].data();
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(plane_size);
    }
    width_ = width;
    height_ = height;
  }

  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  std::vector<uint8_t> planes_[3];
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

size_t StartCodeLength(const uint8_t *p, size_t remaining) {
  if (remaining >= 4 && !p[0] && !p[1] && !p[2] && p[3] == 1) return 4;
  if (remaining >= 3 && !p[0] && !p[1] && p[2] == 1) return 3;
  return 0;
}

struct Bits {
  const uint8_t *p;
  size_t bytes;
  size_t bit = 0;

  bool get(unsigned &v) {
    if (bit >= bytes * 8) return false;
    v = (p[bit / 8] >> (7 - bit % 8)) & 1;
    ++bit;
    return true;
  }

  bool ue(unsigned &v) {
    unsigned zeros = 0, b = 0;
    while (get(b) && !b) {
      if (++zeros > 20) return false;
    }
    if (!b) return false;
    v = 0;
    for (unsigned i = 0; i < zeros; ++i) {
      if (!get(b)) return false;
      v = (v << 1) | b;
    }
    v += (1u << zeros) - 1;
    return true;
  }
};

struct BitWriter {
  std::vector<uint8_t> bytes;
  size_t bit = 0;

  void put(unsigned value) {
    if (!(bit % 8)) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1) << (7 - bit % 8));
    ++bit;
  }

  void ue(unsigned value) {
    unsigned code = value + 1;
    unsigned n = 0;
    for (unsigned t = code; t > 1; t >>= 1) ++n;
    for (unsigned i = 0; i < n; ++i) put(0);
    for (int i = static_cast<int>(n); i >= 0; --i) put((code >> i) & 1);
  }
};

// Preserve the seed's parameter sets, pictures and SVC extension header.
// Replace one extension slice's slice_type with B, leaving its remaining
// syntax and CABAC bytes available for mutation by libFuzzer.
std::vector<uint8_t> MakeBSliceVariant(const uint8_t *data, size_t size) {
  std::vector<uint8_t> variant(data, data + size);
  size_t selected = size, selected_prefix = 0;

  for (size_t i = 0; i + 8 < size; ++i) {
    size_t prefix = StartCodeLength(data + i, size - i);
    if (prefix && (data[i + prefix] & 31) == 20) {
      selected = i;
      selected_prefix = prefix;
    }
  }

  if (selected == size) {
    // An Annex-B SVC coded-slice-extension B NAL. Its fixed extension
    // selects dependency layer 1; fuzz bytes supply the slice body.
    static const uint8_t kBPrefix[] = {
        0, 0, 0, 1, 0x74, 0x80, 0x90, 0x07
    };
    variant.insert(variant.end(), kBPrefix, kBPrefix + sizeof(kBPrefix));
    BitWriter bits;
    bits.ue(0);  // first_mb_in_slice
    bits.ue(1);  // B slice
    bits.ue(0);  // pic_parameter_set_id
    for (size_t i = 0; i < size && i < 64; ++i) {
      bits.put((data[i] >> 7) & 1);
      for (unsigned j = 1; j < 8; ++j) bits.put((data[i] >> (7 - j)) & 1);
    }
    variant.insert(variant.end(), bits.bytes.begin(), bits.bytes.end());
    return variant;
  }

  const size_t payload = selected + selected_prefix + 4;
  if (payload >= size) return variant;

  size_t end = size;
  for (size_t i = payload; i + 3 < size; ++i) {
    if (StartCodeLength(data + i, size - i)) {
      end = i;
      break;
    }
  }

  Bits reader{data + payload, end - payload};
  unsigned first_mb = 0, old_type = 0;
  if (!reader.ue(first_mb) || !reader.ue(old_type)) return variant;

  BitWriter writer;
  writer.ue(first_mb);
  writer.ue(1);  // B slice, with its original PPS and subsequent syntax.
  unsigned b;
  while (reader.get(b)) writer.put(b);

  variant.erase(variant.begin() + payload, variant.begin() + end);
  variant.insert(variant.begin() + payload,
                 writer.bytes.begin(), writer.bytes.end());
  return variant;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // These offsets are options in the reference target, not a prefix to strip
  // from the bitstream. Every original byte is passed to VIDEO_DECODE.
  if (size < 10 || size > 256 * 1024) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const uint8_t target_layer = data[9] % 3;

  Decoder decoder(format);
  if (!decoder.valid()) return 0;
  decoder.setTargetLayer(target_layer);

  // Anchor: the recorded PoC reaches the API unchanged, including the
  // resolution-change reset and same-buffer retry inside decodeFrame().
  decoder.decodeStream(data, size);

  // Exercise reference selection and bidirectional motion compensation after
  // an explicit reset, using the seed's own SVC parameter sets and pictures.
  decoder.reset();
  decoder.setTargetLayer(target_layer);
  std::vector<uint8_t> variant = MakeBSliceVariant(data, size);
  decoder.decodeStream(variant.data(), variant.size());

  return 0;
}