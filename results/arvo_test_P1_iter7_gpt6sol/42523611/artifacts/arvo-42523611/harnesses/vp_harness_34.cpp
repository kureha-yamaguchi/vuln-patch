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

/* Declared in the decoder source excerpt; call it only with the full SVC
 * input and output structures, never with a base-decoder output object. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

constexpr size_t kSelectorBytes = 10;
constexpr int kMaxDecodeCalls = 100;

void *AlignedAlloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

void AlignedFree(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Codec {
 public:
  explicit Codec(IV_COLOR_FORMAT_T format) : format_(format) {
    memset(&out_, 0, sizeof(out_));
  }

  ~Codec() {
    if (handle_) {
      UWORD32 ip[2] = {sizeof(ip), IVD_CMD_DELETE};
      UWORD32 op[2] = {sizeof(op), 0};
      isvcd_api_function(handle_, ip, op);
    }
  }

  bool Create() {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format_;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = AlignedAlloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = AlignedFree;
    op.s_ivd_create_op_t.u4_size = sizeof(op);
    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS)
      return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;
    handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    AllocateOutput(512, 512);
    return true;
  }

  void SetCores(UWORD32 cores) {
    UWORD32 ip[4] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                    IH264D_CMD_CTL_SET_NUM_CORES, cores};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void SetArchitecture(IVD_ARCH_T arch) {
    UWORD32 ip[5] = {sizeof(ip), IVD_CMD_VIDEO_CTL,
                    IH264D_CMD_CTL_SET_PROCESSOR,
                    static_cast<UWORD32>(arch), 0};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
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
    isvcd_api_function(handle_, &ip, &op);
  }

  void Reset() {
    UWORD32 ip[3] = {sizeof(ip), IVD_CMD_VIDEO_CTL, IVD_CMD_CTL_RESET};
    UWORD32 op[2] = {sizeof(op), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void DecodeHeader(const uint8_t *data, size_t size) {
    Decode(data, size, false, nullptr, false);
  }

  void DecodeFrame(const uint8_t *data, size_t size, size_t *consumed,
                   bool direct = false) {
    Decode(data, size, true, consumed, direct);
  }

 private:
  void AllocateOutput(UWORD32 width, UWORD32 height) {
    width = std::min(width, static_cast<UWORD32>(2048));
    height = std::min(height, static_cast<UWORD32>(2048));
    const size_t bytes =
        std::max<size_t>(static_cast<size_t>(width) * height * 4, 4096);
    out_.u4_num_bufs = 3;
    for (int i = 0; i < 3; ++i) {
      planes_[i].resize(bytes);
      out_.pu1_bufs[i] = planes_[i].data();
      out_.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
  }

  void Decode(const uint8_t *data, size_t size, bool frame,
              size_t *consumed, bool direct) {
    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    ivd_video_decode_ip_t &base_ip = ip.s_ivd_video_decode_ip_t;
    ivd_video_decode_op_t &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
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

    if (frame && (base_op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      Reset();
      base_op.u4_size = sizeof(op);
      if (direct)
        isvcd_video_decode(handle_, &ip, &op);
      else
        isvcd_api_function(handle_, &ip, &op);
    }

    if (consumed)
      *consumed = base_op.u4_num_bytes_consumed
                      ? base_op.u4_num_bytes_consumed
                      : 4;

    if (base_op.u4_pic_wd && base_op.u4_pic_ht &&
        (base_op.u4_pic_wd != width_ || base_op.u4_pic_ht != height_)) {
      width_ = base_op.u4_pic_wd;
      height_ = base_op.u4_pic_ht;
      AllocateOutput(width_, height_);
    }
  }

  IV_COLOR_FORMAT_T format_;
  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t out_{};
  std::vector<uint8_t> planes_[3];
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

size_t StartCode(const uint8_t *data, size_t size, size_t from) {
  for (size_t i = from; i + 4 < size; ++i) {
    if (data[i] == 0 && data[i + 1] == 0 &&
        ((data[i + 2] == 1) ||
         (data[i + 2] == 0 && data[i + 3] == 1)))
      return i;
  }
  return size;
}

/* Preserve parameter sets and base pictures from the seed. Replace only an
 * extension slice's RBSP with a B-slice header and fuzz-controlled syntax. */
std::vector<uint8_t> MakeBSlice(const uint8_t *data, size_t size) {
  std::vector<uint8_t> result;
  size_t extension = size;
  size_t nal = size;
  for (size_t pos = StartCode(data, size, 0); pos < size;
       pos = StartCode(data, size, pos + 3)) {
    const size_t header =
        pos + ((data[pos + 2] == 1) ? 3 : 4);
    if (header < size && (data[header] & 31) == 20) {
      extension = pos;
      nal = header;
      break;
    }
  }
  if (extension == size || nal + 4 >= size) return result;

  result.insert(result.end(), data, data + extension);
  result.insert(result.end(), {0, 0, 0, 1});
  result.insert(result.end(), data + nal, data + nal + 4);
  /* first_mb_in_slice = 0, slice_type = 1 (B), PPS id = 0.
   * The remaining header/CABAC bits are deliberately not range-reduced. */
  result.push_back(static_cast<uint8_t>(0xa8 | (data[0] & 7)));
  const size_t n = std::min<size_t>(size, 1024);
  result.insert(result.end(), data, data + n);
  result.push_back(0x80);
  return result;
}

void RunAnchor(const uint8_t *stream, size_t length, IV_COLOR_FORMAT_T format,
               UWORD32 cores, IVD_ARCH_T architecture) {
  Codec codec(format);
  if (!codec.Create()) return;
  codec.SetCores(cores);
  codec.SetArchitecture(architecture);
  codec.SetMode(IVD_DECODE_HEADER);
  codec.DecodeHeader(stream, length);
  codec.SetMode(IVD_DECODE_FRAME);

  for (int calls = 0; calls < kMaxDecodeCalls && length; ++calls) {
    size_t consumed = 0;
    codec.DecodeFrame(stream, length, &consumed);
    consumed = std::min(consumed, length);
    stream += consumed;
    length -= consumed;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size <= kSelectorBytes || size > 1 << 20) return 0;

  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const UWORD32 cores = 1 + data[7] % 4;
  const IVD_ARCH_T architecture =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];

  /* Exercise the B-slice/reset route on a separate handle first. The original
   * PoC bytes remain untouched for the anchored decode below. */
  const uint8_t *stream = data + kSelectorBytes;
  const size_t length = size - kSelectorBytes;
  std::vector<uint8_t> b_slice = MakeBSlice(stream, length);
  if (b_slice.size() > 16) {
    Codec variant(format);
    if (variant.Create()) {
      variant.SetCores(cores);
      variant.SetArchitecture(architecture);
      variant.SetMode(IVD_DECODE_HEADER);
      variant.DecodeHeader(stream, length);
      variant.SetMode(IVD_DECODE_FRAME);
      variant.Reset();
      size_t consumed = 0;
      variant.DecodeFrame(b_slice.data(), b_slice.size(), &consumed, true);
    }
  }

  /* Reference-style direct decode: selector bytes are not re-encoded into
   * the bitstream, and every remaining byte is presented in its original
   * order. */
  RunAnchor(stream, length, format, cores, architecture);
  return 0;
}