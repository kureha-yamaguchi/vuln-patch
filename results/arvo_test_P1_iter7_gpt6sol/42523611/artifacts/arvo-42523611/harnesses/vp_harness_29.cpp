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

/* The decoder function is declared here with the signature shown in the
 * decoder source. Its output object must have room for the SVC extension. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kStreamOffset = 10;
constexpr unsigned kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42
};

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) : format_(format) {}

  ~Decoder() {
    if (handle_) {
      UWORD32 ip[2] = {static_cast<UWORD32>(sizeof(ip)), IVD_CMD_DELETE};
      UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
      isvcd_api_function(handle_, ip, op);
    }
  }

  bool Create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS ||
        !op.s_ivd_create_op_t.pv_handle)
      return false;

    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return true;
  }

  void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
    UWORD32 ip[6] = {
        static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
        IVD_CMD_CTL_SETPARAMS, static_cast<UWORD32>(mode), 0, 0
    };
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void SetArchitecture(IVD_ARCH_T arch) {
    UWORD32 ip[5] = {
        static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
        IH264D_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(arch), 0
    };
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void SetTargetLayer(UWORD32 layer) {
    UWORD32 ip[7] = {
        static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
        ISVCD_CMD_CTL_SET_TGT_LAYER, 0, layer, 0, 0
    };
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void Reset() {
    UWORD32 ip[3] = {
        static_cast<UWORD32>(sizeof(ip)), IVD_CMD_VIDEO_CTL,
        IVD_CMD_CTL_RESET
    };
    UWORD32 op[2] = {static_cast<UWORD32>(sizeof(op)), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void Header(const uint8_t *data, size_t size) {
    SetMode(IVD_DECODE_HEADER);
    Decode(data, size, false);
    SetMode(IVD_DECODE_FRAME);
    if (buffers_.empty()) AllocateFrame(1024, 1024);
  }

  size_t Decode(const uint8_t *data, size_t size, bool direct) {
    if (!handle_ || size > UINT32_MAX) return 0;

    ivd_video_decode_ip_t ip{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_out_buffer = output_;

    /*
     * isvcd_video_decode clears an isvcd_video_decode_op_t, which is larger
     * than an ivd_video_decode_op_t. Supply backing storage for the entire
     * SVC output even when using the base output fields.
     */
    alignas(16) uint8_t op_storage[2048] = {};
    auto *op = reinterpret_cast<ivd_video_decode_op_t *>(op_storage);
    op->u4_size = sizeof(ivd_video_decode_op_t);

    auto call = [&]() {
      memset(op_storage, 0, sizeof(op_storage));
      op->u4_size = sizeof(ivd_video_decode_op_t);
      if (direct)
        isvcd_video_decode(handle_, &ip, op_storage);
      else
        isvcd_api_function(handle_, &ip, op_storage);
    };

    call();
    if (IVD_RES_CHANGED == (op->u4_error_code & 0xff)) {
      Reset();
      call();
    }

    if (op->u4_pic_wd && op->u4_pic_ht &&
        (op->u4_pic_wd != width_ || op->u4_pic_ht != height_)) {
      AllocateFrame(op->u4_pic_wd, op->u4_pic_ht);
    }

    return op->u4_num_bytes_consumed
               ? static_cast<size_t>(op->u4_num_bytes_consumed)
               : 4;
  }

 private:
  void AllocateFrame(UWORD32 width, UWORD32 height) {
    width_ = width;
    height_ = height;
    const size_t w = std::min<UWORD32>(width, 2048);
    const size_t h = std::min<UWORD32>(height, 2048);
    const size_t bytes = std::max<size_t>(w * h * 2, 4096);

    buffers_.clear();
    memset(&output_, 0, sizeof(output_));
    output_.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      buffers_.emplace_back(new uint8_t[bytes]());
      output_.pu1_bufs[i] = buffers_.back().get();
      output_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
  }

  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  std::vector<std::unique_ptr<uint8_t[]>> buffers_;
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

void DecodeSequence(Decoder &decoder, const uint8_t *data, size_t size,
                    bool direct) {
  size_t offset = 0;
  for (unsigned calls = 0; calls < kMaxDecodeCalls && offset < size; ++calls) {
    const size_t consumed = decoder.Decode(data + offset, size - offset, direct);
    offset += std::min(consumed, size - offset);
  }
}

/*
 * Keep the seed's Annex-B SPS/PPS and pictures intact. Append a second SVC
 * extension NAL with a B-slice Exp-Golomb prefix; the remaining slice-header
 * and CABAC bytes are taken without restricting their values.
 */
std::vector<uint8_t> MakeBSliceVariant(const uint8_t *stream,
                                       size_t stream_size,
                                       const uint8_t *fuzz,
                                       size_t fuzz_size) {
  std::vector<uint8_t> result(stream, stream + stream_size);
  uint8_t extension[3] = {0xc0, 0x80, 0x00};

  for (size_t i = 0; i + 7 < stream_size; ++i) {
    if (stream[i] == 0 && stream[i + 1] == 0 &&
        stream[i + 2] == 1 && (stream[i + 3] & 0x1f) == 20) {
      memcpy(extension, stream + i + 4, sizeof(extension));
      break;
    }
  }

  const uint8_t nal[] = {
      0, 0, 0, 1, 0x74, extension[0], extension[1], extension[2],
      0xa8  // first_mb_in_slice=0, slice_type=B, pic_parameter_set_id=0
  };
  result.insert(result.end(), nal, nal + sizeof(nal));
  const size_t n = std::min<size_t>(fuzz_size, 4096);
  result.insert(result.end(), fuzz, fuzz + n);
  return result;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= kStreamOffset || size > (1u << 20)) return 0;

  const auto format = kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const auto arch =
      kArchitectures[data[8] % (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
  const UWORD32 layer = data[9] % 2;
  const uint8_t *stream = data + kStreamOffset;
  const size_t stream_size = size - kStreamOffset;

  /*
   * Exercise the B-slice/reset route before the anchored decode. Use a
   * separate handle so this exploration cannot change the seed's decoder
   * state or its original bytes-to-API mapping.
   */
  {
    Decoder exploratory(format);
    if (exploratory.Create()) {
      exploratory.SetArchitecture(arch);
      exploratory.SetTargetLayer(layer);
      exploratory.Header(stream, stream_size);
      auto variant = MakeBSliceVariant(stream, stream_size, data, size);
      exploratory.Reset();
      DecodeSequence(exploratory, variant.data(), variant.size(), true);
    }
  }

  Decoder anchored(format);
  if (!anchored.Create()) return 0;
  anchored.SetArchitecture(arch);
  anchored.SetTargetLayer(layer);
  anchored.Header(stream, stream_size);
  DecodeSequence(anchored, stream, stream_size, false);
  return 0;
}