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

// This decoder entry point is defined in decoder/svc/isvcd_api.c. Unlike the
// generic API dispatcher, it requires the full SVC decode output structure.
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kOutputPlaneSize = 16u * 1024u * 1024u;
constexpr unsigned kMaxDecodeCalls = 100;

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

// Output storage outlives every decoder created by this target.
uint8_t *OutputPlane(unsigned n) {
  static uint8_t *planes[3] = {};
  if (n >= 3) return nullptr;
  if (!planes[n]) planes[n] = static_cast<uint8_t *>(malloc(kOutputPlaneSize));
  return planes[n];
}

class Codec {
 public:
  Codec(IV_COLOR_FORMAT_T format, unsigned cores, IVD_ARCH_T arch,
        unsigned layer)
      : handle_(nullptr), format_(format), cores_(cores), arch_(arch),
        layer_(layer) {}

  ~Codec() {
    if (!handle_) return;
    UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool Create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    ip.s_ivd_create_ip_t.pv_mem_ctxt = nullptr;
    ip.u4_share_disp_buf = 0;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);

    UWORD32 arch_ip[5] = {
        sizeof(arch_ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_PROCESSOR,
        static_cast<UWORD32>(arch_), 0
    };
    UWORD32 ctl_op[2] = {sizeof(ctl_op), 0};
    isvcd_api_function(handle_, arch_ip, ctl_op);

    UWORD32 cores_ip[4] = {
        sizeof(cores_ip), IVD_CMD_VIDEO_CTL, IH264D_CMD_CTL_SET_NUM_CORES,
        cores_
    };
    ctl_op[0] = sizeof(ctl_op);
    isvcd_api_function(handle_, cores_ip, ctl_op);

    // The target-layer control has a fixed command prefix followed by layer
    // selectors. Try the supported structure sizes without inventing a C++
    // declaration for a private control structure.
    const UWORD32 sizes[] = {16, 20, 24, 28, 32};
    for (UWORD32 bytes : sizes) {
      UWORD32 layer_ip[8] = {};
      layer_ip[0] = bytes;
      layer_ip[1] = IVD_CMD_VIDEO_CTL;
      layer_ip[2] = ISVCD_CMD_CTL_SET_TGT_LAYER;
      layer_ip[3] = layer_;
      UWORD32 layer_op[2] = {sizeof(layer_op), 0};
      if (isvcd_api_function(handle_, layer_ip, layer_op) == IV_SUCCESS)
        break;
    }
    return true;
  }

  void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
    UWORD32 ip[6] = {
        sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_SETPARAMS,
        static_cast<UWORD32>(mode), 0, 0
    };
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void Reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  // The stream buffer is always the caller's original (data, size), or a
  // separately constructed Annex-B variant; no prefix is consumed.
  size_t Decode(const uint8_t *data, size_t size, bool direct) {
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ivd_video_decode_ip_t &base_ip = ip.s_ivd_video_decode_ip_t;
    ivd_video_decode_op_t &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      base_ip.s_out_buffer.pu1_bufs[i] = OutputPlane(i);
      base_ip.s_out_buffer.u4_min_out_buf_size[i] = kOutputPlaneSize;
    }
    base_op.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    if (IVD_RES_CHANGED == (base_op.u4_error_code & 0xff)) {
      Reset();
      base_op.u4_size = sizeof(op);
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    }

    size_t consumed = base_op.u4_num_bytes_consumed;
    return consumed ? consumed : 4;
  }

 private:
  iv_obj_t *handle_;
  IV_COLOR_FORMAT_T format_;
  unsigned cores_;
  IVD_ARCH_T arch_;
  unsigned layer_;
};

void DecodeStream(Codec &codec, const uint8_t *data, size_t size,
                  bool direct) {
  size_t offset = 0;
  for (unsigned calls = 0; calls < kMaxDecodeCalls && offset < size;
       ++calls) {
    size_t consumed = codec.Decode(data + offset, size - offset, direct);
    offset += std::min(consumed, size - offset);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > 1024u * 1024u) return 0;
  for (unsigned i = 0; i < 3; ++i)
    if (!OutputPlane(i)) return 0;

  // Preserve the reference target's option offsets and, critically, pass the
  // complete unmodified input to its header and frame decode paths.
  const IV_COLOR_FORMAT_T format = kFormats[data[6] % 6];
  const unsigned cores = 1 + data[7] % 4;
  const IVD_ARCH_T arch = kArchitectures[data[8] % 7];
  const unsigned layer = data[9] % 2;

  // Exercise the SVC decode entry point itself before the dispatcher route.
  // This is a separate decoder so its parsing cannot consume or alter the
  // reference path's first decode of the recorded input.
  {
    Codec direct(format, cores, arch, layer);
    if (direct.Create()) {
      direct.SetMode(IVD_DECODE_HEADER);
      direct.Decode(data, size, true);
      direct.SetMode(IVD_DECODE_FRAME);
      DecodeStream(direct, data, size, true);
    }
  }

  Codec codec(format, cores, arch, layer);
  if (!codec.Create()) return 0;
  codec.SetMode(IVD_DECODE_HEADER);
  codec.Decode(data, size, false);
  codec.SetMode(IVD_DECODE_FRAME);
  DecodeStream(codec, data, size, false);

  // After the anchored path, reset and present the same parameter-set/base
  // picture material followed by a CABAC PPS and an SVC extension B slice.
  // The original bytes remain intact; fuzz bytes also supply the slice's
  // reference/motion and CABAC payload without restricting their values.
  std::vector<uint8_t> variant(data, data + size);
  static const uint8_t kCabacPps[] = {
      0, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80
  };
  static const uint8_t kSvcBSlice[] = {
      0, 0, 0, 1, 0x74, 0x80, 0x90, 0x07, 0xa8
  };
  variant.insert(variant.end(), kCabacPps,
                 kCabacPps + sizeof(kCabacPps));
  variant.insert(variant.end(), kSvcBSlice,
                 kSvcBSlice + sizeof(kSvcBSlice));
  variant.insert(variant.end(), data, data + std::min(size, size_t{4096}));

  codec.Reset();
  codec.SetMode(IVD_DECODE_HEADER);
  codec.Decode(variant.data(), variant.size(), false);
  codec.SetMode(IVD_DECODE_FRAME);
  DecodeStream(codec, variant.data(), variant.size(), false);
  return 0;
}