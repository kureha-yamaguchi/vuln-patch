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

// This decoder entry point is defined in the SVC decoder but is not declared
// by its public API header. Its signature is the one used by isvcd_api_function.
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

struct OutputStorage {
  static constexpr size_t kPlaneSize = 16u * 1024u * 1024u;
  UWORD8 *planes[3] = {};

  OutputStorage() {
    for (auto &plane : planes)
      plane = static_cast<UWORD8 *>(malloc(kPlaneSize));
  }
  ~OutputStorage() {
    for (auto *plane : planes) free(plane);
  }
  bool ready() const {
    return planes[0] && planes[1] && planes[2];
  }
};

OutputStorage &Storage() {
  static OutputStorage storage;
  return storage;
}

constexpr IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
constexpr IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : handle_(nullptr) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ =
          reinterpret_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_) handle_->pv_fxns = reinterpret_cast<void *>(
          &isvcd_api_function);
    }

    memset(&out_, 0, sizeof(out_));
    if (Storage().ready()) {
      out_.u4_num_bufs = 3;
      for (unsigned i = 0; i != 3; ++i) {
        out_.pu1_bufs[i] = Storage().planes[i];
        out_.u4_min_out_buf_size[i] = OutputStorage::kPlaneSize;
      }
    }
  }

  ~Codec() {
    if (!handle_) return;
    ivd_delete_ip_t ip{};
    ivd_delete_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_DELETE;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  bool ready() const { return handle_ && Storage().ready(); }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!ready()) return;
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

  void setArchitecture(IVD_ARCH_T arch) {
    if (!ready()) return;
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!ready()) return;
    ivd_ctl_reset_ip_t ip{};
    ivd_ctl_reset_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_RESET;
    op.u4_size = sizeof(op);
    isvcd_api_function(handle_, &ip, &op);
  }

  // The input is the original, unsplit (data, size) buffer. Allocate the
  // larger SVC output object even though the reference call advertises the
  // ordinary IVD output size: isvcd_video_decode clears the larger object.
  size_t decodeFrame(const uint8_t *data, size_t size, bool direct) {
    if (!ready() || !data || size > UINT32_MAX) return 4;

    ivd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = out_;
    op.s_ivd_video_decode_op_t.u4_size = sizeof(ivd_video_decode_op_t);

    auto call = [&]() {
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    };
    call();

    ivd_video_decode_op_t &result = op.s_ivd_video_decode_op_t;
    if (IVD_RES_CHANGED == (result.u4_error_code & 0xff)) {
      reset();
      result.u4_size = sizeof(ivd_video_decode_op_t);
      call();
    }
    return result.u4_num_bytes_consumed
               ? result.u4_num_bytes_consumed
               : 4;
  }

 private:
  iv_obj_t *handle_;
  ivd_out_bufdesc_t out_{};
};

// Keep the anchored decode's byte mapping unchanged. This separate,
// deliberately small Annex-B stream gives the direct-entry route a CABAC PPS
// and an enhancement-layer B-slice candidate after reset. Bytes controlling
// its slice header and CABAC payload come from the fuzz input unchanged.
std::vector<uint8_t> MakeBSliceCandidate(const uint8_t *data, size_t size) {
  static const uint8_t prefix[] = {
      0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1e, 0xf6, 0xf2,
      0, 0, 0, 1, 0x6f, 0x42, 0x00, 0x1e, 0xf6, 0xf0, 0x88, 0x80,
      0, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80,
      0, 0, 0, 1, 0x65, 0xb8, 0x40, 0x80,
      0, 0, 0, 1, 0x74, 0x80, 0x00, 0x00};

  std::vector<uint8_t> stream(prefix, prefix + sizeof(prefix));
  // first_mb_in_slice = 0, slice_type = B, pic_parameter_set_id = 0.
  stream.push_back(0xa8);
  const size_t n = std::min(size, size_t{4096});
  stream.insert(stream.end(), data, data + n);
  return stream;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 10 || size > 1024u * 1024u || !Storage().ready()) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const IVD_ARCH_T arch =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  // Exercise the independently callable decoder entry before the anchored
  // API path. In particular, send a candidate enhancement B slice through
  // the same handle after a reset that can release picture storage.
  {
    Codec exploratory(format);
    if (exploratory.ready()) {
      exploratory.setArchitecture(arch);
      exploratory.setMode(IVD_DECODE_HEADER);
      exploratory.decodeFrame(data, size, true);
      exploratory.setMode(IVD_DECODE_FRAME);
      exploratory.decodeFrame(data, size, true);
      exploratory.reset();

      const std::vector<uint8_t> candidate =
          MakeBSliceCandidate(data, size);
      exploratory.decodeFrame(candidate.data(), candidate.size(), true);
    }
  }

  // Preserve the reference harness's principal route: header decode and
  // repeated frame decodes receive the original bytes without a prefix,
  // translation, or reserved configuration-byte split.
  Codec anchored(format);
  if (!anchored.ready()) return 0;
  anchored.setArchitecture(arch);
  anchored.setMode(IVD_DECODE_HEADER);
  anchored.decodeFrame(data, size, false);
  anchored.setMode(IVD_DECODE_FRAME);

  size_t offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < size; ++calls) {
    const size_t consumed =
        anchored.decodeFrame(data + offset, size - offset, false);
    offset += std::min(consumed, size - offset);
  }
  return 0;
}