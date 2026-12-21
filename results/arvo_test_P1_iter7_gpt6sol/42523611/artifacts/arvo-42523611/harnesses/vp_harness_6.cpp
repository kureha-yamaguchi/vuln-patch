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

constexpr size_t kOptionBytes = 10;
constexpr size_t kMaxDecodeCalls = 100;

const IV_COLOR_FORMAT_T kColorFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void iv_aligned_free(void *, void *p) { free(p); }

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS)
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
  }

  ~Decoder() {
    if (!handle_) return;
    UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool valid() const { return handle_ != nullptr; }

  void setArchitecture(IVD_ARCH_T arch) {
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                    IH264D_CMD_CTL_SET_PROCESSOR,
                    static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    // Size, command, subcommand, decode mode, display width, skip mode,
    // frame-output mode: the ivd_ctl_set_config_ip_t wire layout.
    UWORD32 ip[7] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
                     static_cast<UWORD32>(mode), 0, 0, 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  size_t decode(const uint8_t *data, size_t size) {
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &base_ip = ip.s_ivd_video_decode_ip_t;
    auto &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer = output_;
    base_op.u4_size = sizeof(op);

    isvcd_api_function(handle_, &ip, &op);

    // Match the reference decoder's resolution-change retry: reset and feed
    // the same, unmodified byte span again.
    if (IVD_RES_CHANGED == (base_op.u4_error_code & 0xff)) {
      reset();
      base_op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
    }

    if (base_op.u4_pic_wd && base_op.u4_pic_ht)
      allocateOutput(base_op.u4_pic_wd, base_op.u4_pic_ht);

    return base_op.u4_num_bytes_consumed
               ? base_op.u4_num_bytes_consumed
               : 4;
  }

  void feedFrames(const uint8_t *data, size_t size) {
    for (size_t i = 0; i < kMaxDecodeCalls && size; ++i) {
      const size_t consumed = decode(data, size);
      const size_t step = std::min(consumed, size);
      data += step;
      size -= step;
    }
  }

 private:
  void allocateOutput(UWORD32 width, UWORD32 height) {
    if (width > 4096 || height > 4096) return;
    const size_t pixels = static_cast<size_t>(width) * height;
    const size_t wanted = pixels * 2 + 4096;
    if (wanted <= output_size_) return;

    // Retain old application buffers until the decoder is deleted. A decode
    // may still hold a pointer to an earlier output buffer.
    for (size_t i = 0; i < 3; ++i) {
      uint8_t *p = static_cast<uint8_t *>(malloc(wanted));
      if (!p) return;
      buffers_.push_back(p);
      output_.pu1_bufs[i] = p;
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(wanted);
    }
    output_.u4_num_bufs = 3;
    output_size_ = wanted;
  }

  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  size_t output_size_ = 0;
  std::vector<uint8_t *> buffers_;
};

// Preserve complete NAL units needed to re-establish parameter sets and
// reference pictures, but do not replay the PoC's inter slice as the variant.
std::vector<uint8_t> referencePrefix(const uint8_t *data, size_t size) {
  std::vector<uint8_t> result;
  for (size_t pos = 0; pos + 4 < size;) {
    size_t start = pos;
    while (start + 4 < size &&
           !(data[start] == 0 && data[start + 1] == 0 &&
             (data[start + 2] == 1 ||
              (data[start + 2] == 0 && data[start + 3] == 1))))
      ++start;
    if (start + 4 >= size) break;

    const size_t marker =
        data[start + 2] == 1 ? 3 : 4;
    const size_t nal = start + marker;
    size_t end = nal + 1;
    while (end + 3 < size &&
           !(data[end] == 0 && data[end + 1] == 0 &&
             (data[end + 2] == 1 ||
              (data[end + 2] == 0 && data[end + 3] == 1))))
      ++end;
    if (end + 3 >= size) end = size;

    const unsigned type = data[nal] & 31;
    const bool extension_idr =
        type == 20 && nal + 1 < end && (data[nal + 1] & 0x40);
    if (type == 7 || type == 8 || type == 15 || type == 5 ||
        type == 14 || extension_idr)
      result.insert(result.end(), data + start, data + end);
    else if (type == 20)
      break;

    pos = end;
  }
  return result;
}

std::vector<uint8_t> bSlice(const uint8_t *data, size_t size) {
  // Annex-B coded-slice-extension NAL. Its SVC extension selects dependency
  // layer 1; its RBSP begins first_mb_in_slice=0, slice_type=B, pps_id=0.
  // All following reference-list, partition, motion-vector and CABAC bytes
  // come directly from the fuzz input without narrowing their values.
  std::vector<uint8_t> nal = {
      0, 0, 0, 1, 0x14, 0x80, 0x90, 0x07, 0xa8};
  const size_t n = std::min(size, static_cast<size_t>(8192));
  nal.insert(nal.end(), data, data + n);
  nal.push_back(0x80);
  return nal;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < kOptionBytes) return 0;

  const IV_COLOR_FORMAT_T format =
      kColorFormats[data[6] % (sizeof(kColorFormats) / sizeof(kColorFormats[0]))];
  Decoder decoder(format);
  if (!decoder.valid()) return 0;

  decoder.setArchitecture(
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))]);

  // Anchor: give the decoder the original PoC byte span, without repacking
  // NAL units or consuming a length prefix.
  decoder.setMode(IVD_DECODE_HEADER);
  decoder.decode(data, size);
  decoder.setMode(IVD_DECODE_FRAME);
  decoder.feedFrames(data, size);

  // The recorded seed places its fuzzer options before the first Annex-B
  // start code. Also exercise that exact video span if the leading bytes
  // were not consumed as part of a NAL.
  decoder.reset();
  decoder.setMode(IVD_DECODE_HEADER);
  decoder.decode(data + kOptionBytes, size - kOptionBytes);
  decoder.setMode(IVD_DECODE_FRAME);
  decoder.feedFrames(data + kOptionBytes, size - kOptionBytes);

  // H2: reset after the anchored decode, restore the stream's parameter sets
  // and initial pictures, then submit a constructed enhancement-layer B NAL.
  decoder.reset();
  const std::vector<uint8_t> prefix =
      referencePrefix(data + kOptionBytes, size - kOptionBytes);
  if (!prefix.empty()) {
    decoder.setMode(IVD_DECODE_HEADER);
    decoder.decode(prefix.data(), prefix.size());
    decoder.setMode(IVD_DECODE_FRAME);
    decoder.feedFrames(prefix.data(), prefix.size());

    const std::vector<uint8_t> variant = bSlice(data, size);
    decoder.feedFrames(variant.data(), variant.size());
  }
  return 0;
}