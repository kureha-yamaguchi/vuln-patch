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

/* This entry point is defined in decoder/svc/isvcd_api.c. Its output argument
 * must be the full SVC output structure, not ivd_video_decode_op_t. */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

static void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  return posix_memalign(&p, alignment, size) == 0 ? p : nullptr;
}

static void iv_aligned_free(void *, void *p) { free(p); }

static const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888};
static const IVD_ARCH_T kArchitectures[] = {
    ARCH_ARM_NONEON, ARCH_ARM_A9Q, ARCH_ARM_NEONINTR,
    ARCH_ARMV8_GENERIC, ARCH_X86_GENERIC, ARCH_X86_SSSE3,
    ARCH_X86_SSE42};

class Decoder {
 public:
  explicit Decoder(IV_COLOR_FORMAT_T format) : handle_(nullptr) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) == IV_SUCCESS) {
      handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
      if (handle_) handle_->pv_fxns = reinterpret_cast<void *>(&isvcd_api_function);
    }
  }

  ~Decoder() {
    if (!handle_) return;
    UWORD32 ip[] = {sizeof(ip), IVD_CMD_DELETE};
    UWORD32 op[] = {2 * sizeof(UWORD32), 0};
    isvcd_api_function(handle_, ip, op);
  }

  bool valid() const { return handle_ != nullptr; }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    UWORD32 ip[] = {7 * sizeof(UWORD32), IVD_CMD_VIDEO_CTL,
                    IVD_CMD_CTL_SETPARAMS, 0, IVD_SKIP_NONE,
                    IVD_DISPLAY_FRAME_OUT, static_cast<UWORD32>(mode)};
    UWORD32 op[] = {2 * sizeof(UWORD32), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void setArchitecture(IVD_ARCH_T arch) {
    if (!handle_) return;
    UWORD32 ip[] = {5 * sizeof(UWORD32), IVD_CMD_VIDEO_CTL,
                    IVD_CMD_CTL_SET_PROCESSOR, static_cast<UWORD32>(arch), 0};
    UWORD32 op[] = {2 * sizeof(UWORD32), 0};
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[] = {3 * sizeof(UWORD32), IVD_CMD_VIDEO_CTL,
                    IVD_CMD_CTL_RESET};
    UWORD32 op[] = {2 * sizeof(UWORD32), 0};
    isvcd_api_function(handle_, ip, op);
  }

  size_t decode(const uint8_t *data, size_t size, bool direct) {
    if (!handle_ || size <= 16) return 0;

    isvcd_video_decode_ip_t ip{};
    isvcd_video_decode_op_t op{};
    auto &base_ip = ip.s_ivd_video_decode_ip_t;
    auto &base_op = op.s_ivd_video_decode_op_t;

    base_ip.u4_size = sizeof(ip);
    base_ip.e_cmd = IVD_CMD_VIDEO_DECODE;
    base_ip.u4_ts = 0;
    base_ip.pv_stream_buffer = const_cast<uint8_t *>(data);
    base_ip.u4_num_Bytes = static_cast<UWORD32>(size);
    base_ip.s_out_buffer.u4_num_bufs = 3;

    /* The decoder retains no ownership of these application output buffers.
     * All advertised capacities match their actual allocations. */
    uint8_t *buffers = outputBuffers();
    if (!buffers) return 0;
    for (unsigned i = 0; i != 3; ++i) {
      base_ip.s_out_buffer.pu1_bufs[i] = buffers + i * kBufferSize;
      base_ip.s_out_buffer.u4_min_out_buf_size[i] = kBufferSize;
    }

    base_op.u4_size = sizeof(op);
    call(&ip, &op, direct);

    /* Match decodeFrame's resolution-change retry, including its reset. */
    if ((base_op.u4_error_code & 0xff) == IVD_RES_CHANGED) {
      reset();
      base_op.u4_size = sizeof(op);
      call(&ip, &op, direct);
    }

    size_t consumed = base_op.u4_num_bytes_consumed;
    return consumed ? consumed : 4;
  }

 private:
  static constexpr size_t kBufferSize = 4096u * 4096u;

  static uint8_t *outputBuffers() {
    static std::unique_ptr<uint8_t[]> buffers(
        new uint8_t[3 * kBufferSize]);
    return buffers.get();
  }

  void call(isvcd_video_decode_ip_t *ip, isvcd_video_decode_op_t *op,
            bool direct) {
    if (direct)
      isvcd_video_decode(handle_, ip, op);
    else
      isvcd_api_function(handle_, ip, op);
  }

  iv_obj_t *handle_;
};

/* Work in RBSP bits so changing ue(v) slice_type from P to B does not
 * overwrite the following PPS ID or CABAC slice-header fields. */
static bool readUE(const std::vector<uint8_t> &v, size_t &bit, unsigned &value) {
  const size_t bits = v.size() * 8;
  unsigned zeros = 0;
  while (bit < bits && !(v[bit / 8] & (0x80u >> (bit % 8)))) {
    ++bit;
    if (++zeros > 20) return false;
  }
  if (bit == bits || bits - bit < zeros + 1) return false;
  ++bit;
  value = 1;
  for (unsigned i = 0; i < zeros; ++i) {
    value = (value << 1) | !!(v[bit / 8] & (0x80u >> (bit % 8)));
    ++bit;
  }
  --value;
  return true;
}

static void putBit(std::vector<uint8_t> &v, size_t &bits, bool value) {
  if (!(bits % 8)) v.push_back(0);
  if (value) v.back() |= uint8_t(0x80u >> (bits % 8));
  ++bits;
}

static bool getBit(const std::vector<uint8_t> &v, size_t bit) {
  return !!(v[bit / 8] & (0x80u >> (bit % 8)));
}

static size_t startCode(const uint8_t *p, size_t n, size_t from) {
  for (size_t i = from; i + 3 < n; ++i)
    if (!p[i] && !p[i + 1] && p[i + 2] == 1) return i;
  return n;
}

/* Preserve the fuzzed SPS, CABAC PPS, base picture, and extension header.
 * Change a non-IDR enhancement P slice into a B slice; the remaining fuzzed
 * slice header, reference selection, and CABAC macroblocks stay in place. */
static std::vector<uint8_t> makeBSlice(const uint8_t *p, size_t n,
                                       const uint8_t *control) {
  std::vector<uint8_t> original(p, p + n);
  if (n > 1u << 20) return original;

  for (size_t sc = startCode(p, n, 0); sc < n;) {
    const size_t nal = sc + 3;
    const size_t next = startCode(p, n, nal);
    if (nal + 4 < next && (p[nal] & 31) == 20 &&
        (p[nal + 1] & 0x80) && !(p[nal + 1] & 0x40)) {
      std::vector<uint8_t> rbsp;
      unsigned zero_run = 0;
      for (size_t i = nal + 4; i < next; ++i) {
        if (zero_run >= 2 && p[i] == 3) {
          zero_run = 0;
          continue;
        }
        rbsp.push_back(p[i]);
        zero_run = p[i] ? 0 : std::min(zero_run + 1, 2u);
      }

      size_t bit = 0;
      unsigned first_mb = 0, slice_type = 0;
      if (!readUE(rbsp, bit, first_mb)) {
        sc = next;
        continue;
      }
      const size_t type_begin = bit;
      if (!readUE(rbsp, bit, slice_type) || slice_type > 9) {
        sc = next;
        continue;
      }

      std::vector<uint8_t> changed;
      size_t written = 0;
      for (size_t i = 0; i < type_begin; ++i)
        putBit(changed, written, getBit(rbsp, i));
      /* ue(v) 1: B slice. This fixed dialect selector is followed by the
       * original, fully fuzz-controlled reference and motion syntax. */
      putBit(changed, written, 0);
      putBit(changed, written, 1);
      putBit(changed, written, 0);
      for (size_t i = bit; i < rbsp.size() * 8; ++i)
        putBit(changed, written, getBit(rbsp, i));

      /* Expose the full byte range of CABAC payload mutations without
       * restricting the reference indices or motion-coded bitstream. */
      if (changed.size() > 48)
        for (size_t i = 0; i != 6; ++i)
          changed[changed.size() - 32 + i] ^= control[i];

      std::vector<uint8_t> result(p, p + nal + 4);
      zero_run = 0;
      for (uint8_t byte : changed) {
        if (zero_run >= 2 && byte <= 3) {
          result.push_back(3);
          zero_run = 0;
        }
        result.push_back(byte);
        zero_run = byte ? 0 : std::min(zero_run + 1, 2u);
      }
      result.insert(result.end(), p + next, p + n);
      return result;
    }
    sc = next;
  }
  return original;
}

static void feed(Decoder &decoder, const uint8_t *p, size_t n, bool direct) {
  decoder.setMode(IVD_DECODE_HEADER);
  /* Header parsing may consume several NAL units before finding the PPS and
   * subset SPS. Keep the same unmodified input-buffer/consumed-byte mapping
   * for both the direct entry point and the reference API path. */
  size_t offset = 0;
  for (unsigned calls = 0; calls < 32 && offset < n; ++calls) {
    const size_t consumed = decoder.decode(p + offset, n - offset, direct);
    if (!consumed) break;
    offset += std::min(consumed, n - offset);
  }

  decoder.setMode(IVD_DECODE_FRAME);
  offset = 0;
  for (unsigned calls = 0; calls < 100 && offset < n; ++calls) {
    const size_t consumed = decoder.decode(p + offset, n - offset, direct);
    if (!consumed) break;
    offset += std::min(consumed, n - offset);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* These are the reference SVC fuzzer's four option bytes. No option byte,
   * length prefix, or B-slice construction is applied to the anchored path. */
  if (size <= 10) return 0;
  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const IVD_ARCH_T arch =
      kArchitectures[data[8] %
                     (sizeof(kArchitectures) / sizeof(kArchitectures[0]))];
  const uint8_t *stream = data + 10;
  const size_t stream_size = size - 10;

  /* Exercise the separate decoder entry point first, with a CABAC
   * enhancement B-slice variant. Its handle is destroyed before the original
   * bytes enter a fresh handle, so probe state cannot alter the PoC mapping. */
  {
    Decoder probe(format);
    if (probe.valid()) {
      probe.setArchitecture(arch);
      std::vector<uint8_t> b_slice =
          makeBSlice(stream, stream_size, data);
      feed(probe, b_slice.data(), b_slice.size(), true);
    }
  }

  /* Anchor: the original bytes, at the reference harness's stream offset,
   * passed unchanged to isvcd_api_function's video-decode command. */
  Decoder anchored(format);
  if (anchored.valid()) {
    anchored.setArchitecture(arch);
    feed(anchored, stream, stream_size, false);
  }
  return 0;
}