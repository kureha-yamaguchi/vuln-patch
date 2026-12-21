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

/* This entry point is defined in isvcd_api.c. Use the SVC-sized input and
 * output objects when calling it directly. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kConfigSize = 10;
constexpr size_t kMaxInput = 1 << 20;
constexpr int kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void AlignedFree(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR, ARCH_ARMV8_GENERIC,
    ARCH_X86_GENERIC, ARCH_X86_SSSE3, ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
    memset(&out_, 0, sizeof(out_));
  }

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[16] = {};
      op[0] = 2 * sizeof(UWORD32);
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

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    return true;
  }

  void Configure(UWORD32 cores, IVD_ARCH_T arch, UWORD32 target_layer) {
    UWORD32 op[16] = {};
    op[0] = 2 * sizeof(UWORD32);

    UWORD32 core_ip[4] = {sizeof(core_ip), IVD_CMD_VIDEO_CTL,
                          IH264D_CMD_CTL_SET_NUM_CORES, cores};
    isvcd_api_function(handle_, core_ip, op);

    UWORD32 arch_ip[5] = {sizeof(arch_ip), IVD_CMD_VIDEO_CTL,
                          IH264D_CMD_CTL_SET_PROCESSOR,
                          static_cast<UWORD32>(arch), 0};
    op[0] = 2 * sizeof(UWORD32);
    isvcd_api_function(handle_, arch_ip, op);

    /* SVC controls are dispatched through the same public control command.
     * Supply correctly sized storage for both the short and extended forms;
     * unrecognised codec subcommands are rejected by the API. */
    for (UWORD32 offset = 2; offset <= 12; ++offset) {
      for (UWORD32 words : {4U, 6U}) {
        UWORD32 layer_ip[6] = {
            words * sizeof(UWORD32), IVD_CMD_VIDEO_CTL,
            static_cast<UWORD32>(IH264D_CMD_CTL_SET_PROCESSOR) + offset,
            target_layer, 0, 0};
        op[0] = 2 * sizeof(UWORD32);
        isvcd_api_function(handle_, layer_ip, op);
      }
    }
  }

  void SetMode(IVD_VIDEO_DECODE_MODE_T mode) {
    UWORD32 ip[6] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                     IVD_CMD_CTL_SETPARAMS, static_cast<UWORD32>(mode), 0, 0};
    UWORD32 op[16] = {};
    op[0] = 2 * sizeof(UWORD32);
    isvcd_api_function(handle_, ip, op);
  }

  void Reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[16] = {};
    op[0] = 2 * sizeof(UWORD32);
    isvcd_api_function(handle_, ip, op);
  }

  void AllocateFrame(UWORD32 width, UWORD32 height) {
    if (!width || !height) return;
    width = std::min(width, static_cast<UWORD32>(10240));
    height = std::min(height, static_cast<UWORD32>(10240));
    if (static_cast<size_t>(width) * height > 4U * 1024U * 1024U) return;
    if (out_.u4_num_bufs && width == width_ && height == height_) return;

    const size_t bytes = std::max<size_t>(
        static_cast<size_t>(width) * height * 4 + 65536, 65536);
    for (unsigned i = 0; i < 3; ++i) {
      std::unique_ptr<UWORD8[]> buffer(new UWORD8[bytes]);
      out_.pu1_bufs[i] = buffer.get();
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
      buffers_.push_back(std::move(buffer));
    }
    out_.u4_num_bufs = 3;
    width_ = width;
    height_ = height;
  }

  struct Result {
    UWORD32 consumed;
    UWORD32 error;
    UWORD32 width;
    UWORD32 height;
  };

  Result Decode(const uint8_t *data, size_t size, bool direct) {
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ivd_video_decode_ip_t &base_ip = ip.s_ivd_video_decode_ip_t;
    ivd_video_decode_op_t &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ivd_video_decode_ip_t);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer = out_;
    base_op.u4_size = sizeof(op);

    if (direct)
      isvcd_video_decode(handle_, &ip, &op);
    else
      isvcd_api_function(handle_, &ip, &op);

    return {base_op.u4_num_bytes_consumed, base_op.u4_error_code,
            base_op.u4_pic_wd, base_op.u4_pic_ht};
  }

  void DecodeHeader(const uint8_t *data, size_t size, bool direct) {
    SetMode(IVD_DECODE_HEADER);
    Result result = Decode(data, size, direct);
    if ((result.error & 0xff) == IVD_RES_CHANGED) {
      Reset();
      result = Decode(data, size, direct);
    }
    AllocateFrame(result.width, result.height);
  }

  void DecodeFrames(const uint8_t *data, size_t size, bool direct,
                    int max_calls) {
    SetMode(IVD_DECODE_FRAME);
    size_t offset = 0;
    for (int i = 0; i < max_calls && offset < size; ++i) {
      Result result = Decode(data + offset, size - offset, direct);
      if ((result.error & 0xff) == IVD_RES_CHANGED) {
        Reset();
        result = Decode(data + offset, size - offset, direct);
      }
      AllocateFrame(result.width, result.height);
      offset += std::min<size_t>(
          result.consumed ? result.consumed : 4, size - offset);
    }
  }

 private:
  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
  /* Keep earlier output allocations alive until the decoder is deleted. */
  std::vector<std::unique_ptr<UWORD8[]>> buffers_;
};

bool StartCode(const uint8_t *data, size_t size, size_t at, size_t *length) {
  if (at + 3 >= size || data[at] || data[at + 1]) return false;
  if (data[at + 2] == 1) {
    *length = 3;
    return true;
  }
  if (at + 4 <= size && data[at + 2] == 0 && data[at + 3] == 1) {
    *length = 4;
    return true;
  }
  return false;
}

void AppendNal(std::vector<uint8_t> &out, const uint8_t *nal, size_t length) {
  static const uint8_t start[] = {0, 0, 0, 1};
  out.insert(out.end(), start, start + sizeof(start));
  out.insert(out.end(), nal, nal + length);
}

/* Preserve the input's parameter sets and pictures, but change the first
 * enhancement-layer P slice to a B slice. Its remaining syntax, including
 * CABAC macroblocks and motion data, still comes from the fuzz input. */
std::vector<uint8_t> BuildBSliceVariant(const uint8_t *data, size_t size) {
  std::vector<uint8_t> out;
  out.reserve(size + 64);
  bool changed = false;

  for (size_t pos = 0; pos + 4 < size;) {
    size_t start_len = 0;
    if (!StartCode(data, size, pos, &start_len)) {
      ++pos;
      continue;
    }
    const size_t begin = pos + start_len;
    size_t end = begin;
    size_t next_len = 0;
    while (end + 3 < size && !StartCode(data, size, end, &next_len)) ++end;
    if (end + 3 >= size) end = size;
    pos = end;
    if (begin >= end) continue;

    const uint8_t *nal = data + begin;
    const size_t length = end - begin;
    const unsigned type = nal[0] & 31;

    if (type == 20 && length > 8 && !changed) {
      std::vector<uint8_t> rbsp;
      rbsp.reserve(length);
      for (size_t j = 4; j < length; ++j) {
        if (j >= 6 && nal[j] == 3 && nal[j - 1] == 0 &&
            nal[j - 2] == 0)
          continue;
        rbsp.push_back(nal[j]);
      }

      const size_t bit_count = rbsp.size() * 8;
      auto bit = [&](size_t n) -> unsigned {
        return (rbsp[n / 8] >> (7 - n % 8)) & 1;
      };
      auto read_ue = [&](size_t &n, unsigned &value) -> bool {
        unsigned zeros = 0;
        while (n < bit_count && !bit(n)) {
          ++n;
          if (++zeros > 20) return false;
        }
        if (n >= bit_count || n + zeros >= bit_count) return false;
        ++n;
        value = 0;
        while (zeros--) value = (value << 1) | bit(n++);
        return true;
      };

      size_t bitpos = 0;
      unsigned first_mb = 0, slice_type = 0;
      if (read_ue(bitpos, first_mb)) {
        const size_t type_start = bitpos;
        if (read_ue(bitpos, slice_type) && (slice_type == 0 || slice_type == 5)) {
          std::vector<uint8_t> bits;
          bits.reserve(bit_count + 3);
          for (size_t i = 0; i < type_start; ++i) bits.push_back(bit(i));
          /* ue(v) for slice_type B (1): 010. */
          bits.push_back(0);
          bits.push_back(1);
          bits.push_back(0);
          for (size_t i = bitpos; i < bit_count; ++i) bits.push_back(bit(i));

          std::vector<uint8_t> rewritten((bits.size() + 7) / 8, 0);
          for (size_t i = 0; i < bits.size(); ++i)
            rewritten[i / 8] |= bits[i] << (7 - i % 8);

          std::vector<uint8_t> new_nal(nal, nal + 4);
          unsigned preceding_zeros = 0;
          for (uint8_t byte : rewritten) {
            if (preceding_zeros >= 2 && byte <= 3) {
              new_nal.push_back(3);
              preceding_zeros = 0;
            }
            new_nal.push_back(byte);
            preceding_zeros = byte == 0 ? preceding_zeros + 1 : 0;
          }
          AppendNal(out, new_nal.data(), new_nal.size());
          changed = true;
          continue;
        }
      }
    }

    AppendNal(out, nal, length);
  }

  return out;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < kConfigSize || size > kMaxInput) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const UWORD32 cores = 1 + data[7] % 4;
  const IVD_ARCH_T arch =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
  const UWORD32 target_layer = data[9] % 2;

  /* Exercise the distinct, direct SVC decode route before the anchored
   * reference-style calls. This decoder has its own state and output buffers. */
  {
    std::vector<uint8_t> variant = BuildBSliceVariant(data, size);
    if (!variant.empty()) {
      Codec probe(format);
      if (probe.Create()) {
        probe.Configure(cores, arch, target_layer);
        probe.DecodeHeader(variant.data(), variant.size(), true);
        probe.DecodeFrames(variant.data(), variant.size(), true, 3);
      }
    }
  }

  /* Anchor: pass the complete original buffer, without removing its
   * configuration bytes or translating the bitstream, on the first decode. */
  Codec codec(format);
  if (!codec.Create()) return 0;
  codec.Configure(cores, arch, target_layer);
  codec.DecodeHeader(data, size, false);
  codec.DecodeFrames(data, size, false, kMaxDecodeCalls);
  return 0;
}