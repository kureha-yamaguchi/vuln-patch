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

/* This function is defined in the decoder source shown in the crash report. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

constexpr IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
constexpr IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
    memset(&out_, 0, sizeof(out_));
    memset(buffers_, 0, sizeof(buffers_));
  }

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[2] = {sizeof(op), 0};
      isvcd_api_function(handle_, ip, op);
    }
    for (void *p : buffers_) free(p);
  }

  bool Create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = reinterpret_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return true;
  }

  void SetArchitecture(IVD_ARCH_T arch) {
    if (!handle_) return;
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    UWORD32 ip[6] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_SETPARAMS,
                     static_cast<UWORD32>(mode),
                     IVD_SKIP_NONE, IVD_DISPLAY_FRAME_OUT};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void Reset() {
    if (!handle_) return;
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void AllocateFrame(UWORD32 width, UWORD32 height) {
    /* Output buffers belong to this Codec and remain live until deletion. */
    width = std::max<UWORD32>(width, 64);
    height = std::max<UWORD32>(height, 64);
    width = std::min<UWORD32>(width, 2048);
    height = std::min<UWORD32>(height, 2048);
    const size_t bytes = static_cast<size_t>(width) * height * 4;
    if (bytes <= buffer_size_) return;

    for (unsigned i = 0; i < 3; ++i) {
      void *next = malloc(bytes);
      if (!next) return;
      free(buffers_[i]);
      buffers_[i] = next;
    }
    buffer_size_ = bytes;
    out_.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      out_.pu1_bufs[i] = static_cast<UWORD8 *>(buffers_[i]);
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(buffer_size_);
    }
  }

  void DecodeHeader(const uint8_t *data, size_t size) {
    SetMode(IVD_DECODE_HEADER);
    AllocateFrame(512, 512);
    ivd_video_decode_ip_t ip{};
    alignas(16) UWORD32 storage[256] = {};
    auto *op = reinterpret_cast<ivd_video_decode_op_t *>(storage);
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = out_;
    op->u4_size = sizeof(ivd_video_decode_op_t);
    isvcd_api_function(handle_, &ip, op);
    if (op->u4_pic_wd && op->u4_pic_ht)
      AllocateFrame(op->u4_pic_wd, op->u4_pic_ht);
    SetMode(IVD_DECODE_FRAME);
  }

  size_t DecodeFrame(const uint8_t *data, size_t size, bool direct) {
    ivd_video_decode_ip_t ip{};
    /* The SVC decoder clears an output object larger than the base IVD
       output type. Keep the advertised IVD size, but provide ample storage. */
    alignas(16) UWORD32 storage[256] = {};
    auto *op = reinterpret_cast<ivd_video_decode_op_t *>(storage);
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = out_;
    op->u4_size = sizeof(ivd_video_decode_op_t);

    if (direct)
      isvcd_video_decode(handle_, &ip, op);
    else
      isvcd_api_function(handle_, &ip, op);

    if ((op->u4_error_code & 0xff) == IVD_RES_CHANGED) {
      Reset();
      op->u4_size = sizeof(ivd_video_decode_op_t);
      if (direct)
        isvcd_video_decode(handle_, &ip, op);
      else
        isvcd_api_function(handle_, &ip, op);
    }

    if (op->u4_pic_wd && op->u4_pic_ht)
      AllocateFrame(op->u4_pic_wd, op->u4_pic_ht);
    return op->u4_num_bytes_consumed ? op->u4_num_bytes_consumed : 4;
  }

 private:
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  void *buffers_[3]{};
  size_t buffer_size_ = 0;
};

std::vector<uint8_t> MakeCabacBSlice(const uint8_t *data, size_t size) {
  /* Annex-B parameter sets, a base picture, then an SVC extension NAL.
     Keep slice_type B; leave its CABAC/reference/motion syntax fuzzable. */
  static constexpr uint8_t prefix[] = {
      0, 0, 1, 0x67, 0x42, 0, 0x1e, 0xf4, 0x05, 0x01, 0xec, 0x80,
      0, 0, 1, 0x6f, 0x42, 0, 0x1e, 0xf4, 0x05, 0x01, 0xec, 0x80,
      0, 0, 1, 0x68, 0xee, 0x06, 0xf2,
      0, 0, 1, 0x65, 0xb8, 0x40, 0x80,
      0, 0, 1, 0x74, 0x00, 0x10, 0x03,
      0xa8 /* first_mb_in_slice=0, slice_type=B, PPS=0 */};
  std::vector<uint8_t> bitstream(prefix, prefix + sizeof(prefix));
  /* These bytes are not reduced to a small set of “safe” CABAC values. */
  bitstream.insert(bitstream.end(), data, data + size);
  return bitstream;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > 1 << 20) return 0;

  /* Preserve the reference target's configuration-byte positions. Neither
     this selection nor the variant consumes bytes from the anchored input. */
  const auto format = kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const auto arch =
      kArchitectures[data[8] % (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  /* Exercise the distinct, direct SVC decode entry before the anchored API
     call. Its handle and output buffers cannot disturb the anchor's state. */
  {
    Codec probe(format);
    if (probe.Create()) {
      probe.SetArchitecture(arch);
      probe.DecodeHeader(data, size);
      auto b_slice = MakeCabacBSlice(data, size);
      probe.DecodeFrame(b_slice.data(), b_slice.size(), true);
      probe.Reset();
      probe.DecodeHeader(data, size);
      probe.DecodeFrame(data, size, true);
    }
  }

  Codec anchor(format);
  if (!anchor.Create()) return 0;
  anchor.SetArchitecture(arch);
  anchor.DecodeHeader(data, size);

  /* The first anchored frame call receives exactly (data, size). Subsequent
     calls follow the reference target's bytes-consumed streaming convention. */
  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && size - offset > 16; ++calls) {
    const size_t consumed = anchor.DecodeFrame(data + offset, size - offset, false);
    offset += std::min(consumed, size - offset);
  }
  return 0;
}