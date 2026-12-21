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

using ApiFunction = IV_API_CALL_STATUS_T (*)(iv_obj_t *, void *, void *);

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

class Codec {
 public:
  Codec(ApiFunction api, IV_COLOR_FORMAT_T format)
      : api_(api), format_(format) {}

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[2] = {sizeof(op), 0};
      api_(handle_, ip, op);
    }
    for (void *p : allocations_) free(p);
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

    if (api_(nullptr, &ip, &op) != IV_SUCCESS ||
        !op.s_ivd_create_op_t.pv_handle)
      return false;

    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    handle_->pv_fxns = reinterpret_cast<void *>(api_);
    return true;
  }

  void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
    ivd_ctl_set_config_ip_t ip{};
    ivd_ctl_set_config_op_t op{};
    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_CTL;
    ip.e_sub_cmd = IVD_CMD_CTL_SETPARAMS;
    ip.e_vid_dec_mode = mode;
    ip.e_frm_out_mode = IVD_DISPLAY_FRAME_OUT;
    ip.e_frm_skip_mode = IVD_SKIP_NONE;
    op.u4_size = sizeof(op);
    api_(handle_, &ip, &op);
  }

  void Reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    api_(handle_, ip, op);
  }

  void SetArchitecture(IVD_ARCH_T arch) {
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IH264D_CMD_CTL_SET_PROCESSOR,
                     static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    api_(handle_, ip, op);
  }

  void Decode(const uint8_t *data, size_t size, size_t *consumed) {
    ivd_video_decode_ip_t ip{};
    // The SVC decoder clears an isvcd_video_decode_op_t even when the caller
    // supplies the ordinary IVD decode interface. Reserve the full object.
    isvcd_video_decode_op_t op{};
    ivd_video_decode_op_t &base = op.s_ivd_video_decode_op_t;

    ip.u4_size = sizeof(ip);
    ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.u4_ts = 0;
    ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    ip.u4_num_Bytes = static_cast<UWORD32>(
        std::min(size, static_cast<size_t>(UINT32_MAX)));
    ip.s_out_buffer = output_;
    base.u4_size = sizeof(ivd_video_decode_op_t);

    api_(handle_, &ip, &op);
    if ((base.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      Reset();
      base.u4_size = sizeof(ivd_video_decode_op_t);
      api_(handle_, &ip, &op);
    }

    *consumed = base.u4_num_bytes_consumed;
    if (*consumed == 0) *consumed = 4;

    if (base.u4_pic_wd && base.u4_pic_ht &&
        (base.u4_pic_wd != width_ || base.u4_pic_ht != height_)) {
      AllocateFrame(base.u4_pic_wd, base.u4_pic_ht);
    }
  }

  void DecodeHeader(const uint8_t *data, size_t size) {
    SetMode(IVD_DECODE_HEADER);
    size_t consumed = 0;
    Decode(data, size, &consumed);
    SetMode(IVD_DECODE_FRAME);
  }

 private:
  void AllocateFrame(UWORD32 width, UWORD32 height) {
    width_ = width;
    height_ = height;
    if (width > 10240 || height > 10240 ||
        static_cast<size_t>(width) * height > 16 * 1024 * 1024)
      return;

    const size_t pixels = static_cast<size_t>(width) * height;
    UWORD32 count = 1;
    if (format_ == IV_YUV_420P)
      count = 3;
    else if (format_ == IV_YUV_420SP_UV ||
             format_ == IV_YUV_420SP_VU)
      count = 2;

    ivd_out_bufdesc_t next{};
    next.u4_num_bufs = count;
    for (UWORD32 i = 0; i < count; ++i) {
      // Retain earlier output allocations until decoder deletion: a decoded
      // picture may still refer to a buffer from an earlier resolution.
      const size_t capacity = pixels * 4 + 64;
      void *p = malloc(capacity);
      if (!p) return;
      allocations_.push_back(p);
      next.pu1_bufs[i] = static_cast<UWORD8 *>(p);
      next.u4_min_out_buf_size[i] = static_cast<UWORD32>(capacity);
    }
    output_ = next;
  }

  ApiFunction api_;
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
  std::vector<void *> allocations_;
};

struct BitReader {
  const std::vector<uint8_t> &bytes;
  size_t bit = 0;

  bool Get(unsigned *value) {
    if (bit >= bytes.size() * 8) return false;
    *value = (bytes[bit / 8] >> (7 - bit % 8)) & 1;
    ++bit;
    return true;
  }

  bool Ue(unsigned *value) {
    unsigned zeros = 0, b;
    while (true) {
      if (!Get(&b)) return false;
      if (b) break;
      if (++zeros > 24) return false;
    }
    unsigned suffix = 0;
    for (unsigned i = 0; i < zeros; ++i) {
      if (!Get(&b)) return false;
      suffix = (suffix << 1) | b;
    }
    *value = ((1u << zeros) - 1) + suffix;
    return true;
  }
};

void PutBit(std::vector<uint8_t> *out, size_t *bits, unsigned bit) {
  if ((*bits & 7) == 0) out->push_back(0);
  out->back() |= static_cast<uint8_t>((bit & 1) << (7 - (*bits & 7)));
  ++*bits;
}

size_t StartCode(const uint8_t *data, size_t size, size_t from) {
  for (size_t i = from; i + 3 < size; ++i)
    if (data[i] == 0 && data[i + 1] == 0 &&
        (data[i + 2] == 1 ||
         (data[i + 2] == 0 && data[i + 3] == 1)))
      return i;
  return size;
}

// Keep the seed's parameter sets, reference pictures, and CABAC bytes. Make
// one SVC extension slice a B slice on a separate decoder instance; the
// unmodified (data, size) is subsequently decoded on a fresh instance.
std::vector<uint8_t> MakeBSliceVariant(const uint8_t *data, size_t size) {
  if (size > 1024 * 1024) return {};
  for (size_t start = StartCode(data, size, 0); start < size;
       start = StartCode(data, size, start + 3)) {
    const size_t prefix = data[start + 2] == 1 ? 3 : 4;
    const size_t nal = start + prefix;
    if (nal + 4 >= size || (data[nal] & 31) != 20) continue;
    const size_t end = StartCode(data, size, nal + 4);
    std::vector<uint8_t> rbsp;
    for (size_t i = nal + 4; i < end; ++i) {
      if (data[i] == 3 && i >= nal + 6 &&
          data[i - 1] == 0 && data[i - 2] == 0)
        continue;
      rbsp.push_back(data[i]);
    }
    BitReader reader{rbsp};
    unsigned first_mb, slice_type;
    if (!reader.Ue(&first_mb) || !reader.Ue(&slice_type) ||
        slice_type > 9)
      continue;

    BitReader first{rbsp};
    unsigned ignored;
    if (!first.Ue(&ignored)) continue;
    std::vector<uint8_t> rewritten;
    size_t bits = 0;
    for (size_t i = 0; i < first.bit; ++i)
      PutBit(&rewritten, &bits, (rbsp[i / 8] >> (7 - i % 8)) & 1);
    // ue(v) = 1: B slice. Do not constrain the following fuzzed reference,
    // motion-vector, or CABAC macroblock syntax.
    PutBit(&rewritten, &bits, 0);
    PutBit(&rewritten, &bits, 1);
    PutBit(&rewritten, &bits, 0);
    for (size_t i = reader.bit; i < rbsp.size() * 8; ++i)
      PutBit(&rewritten, &bits, (rbsp[i / 8] >> (7 - i % 8)) & 1);

    std::vector<uint8_t> result(data, data + nal + 4);
    unsigned zeros = 0;
    for (uint8_t byte : rewritten) {
      if (zeros >= 2 && byte <= 3) {
        result.push_back(3);
        zeros = 0;
      }
      result.push_back(byte);
      zeros = byte == 0 ? zeros + 1 : 0;
    }
    result.insert(result.end(), data + end, data + size);
    return result;
  }
  return {};
}

void Drive(Codec *codec, const uint8_t *data, size_t size,
           unsigned max_calls) {
  codec->DecodeHeader(data, size);
  for (unsigned calls = 0; size && calls < max_calls; ++calls) {
    size_t consumed = 0;
    codec->Decode(data, size, &consumed);
    if (consumed > size) break;
    data += consumed;
    size -= consumed;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size < 10) return 0;

  const IV_COLOR_FORMAT_T formats[] = {
      IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
      IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
  const IVD_ARCH_T architectures[] = {
      ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
      ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
      ARCH_X86_SSE42};
  const IV_COLOR_FORMAT_T format = formats[data[6] % 6];
  const IVD_ARCH_T arch = architectures[data[8] % 7];

  // Exercise the independent public AVC entry point before the anchored SVC
  // decode. It receives the same unmodified input, including its NAL headers.
  {
    Codec avc(ivd_api_function, format);
    if (avc.Create()) {
      avc.SetArchitecture(arch);
      Drive(&avc, data, size, 1);
    }
  }

  // Explore the CABAC enhancement-layer B-slice route without changing the
  // bytes passed to the anchored decoder below.
  std::vector<uint8_t> b_slice = MakeBSliceVariant(data, size);
  if (!b_slice.empty()) {
    Codec variant(isvcd_api_function, format);
    if (variant.Create()) {
      variant.SetArchitecture(arch);
      Drive(&variant, b_slice.data(), b_slice.size(), 12);
    }
  }

  // Anchor: pass the original pointer and length directly, first for header
  // discovery and then for frame decoding, as in the reference fuzz target.
  Codec anchored(isvcd_api_function, format);
  if (anchored.Create()) {
    anchored.SetArchitecture(arch);
    Drive(&anchored, data, size, 100);
  }
  return 0;
}