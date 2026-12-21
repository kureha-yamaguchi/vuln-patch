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

/* Defined in decoder/svc/isvcd_api.c. Use the SVC-sized output object: this
 * function clears the entire isvcd_video_decode_op_t, not merely its IVD base.
 */
extern "C" WORD32 isvcd_video_decode(iv_obj_t *, void *, void *);

namespace {

void *iv_aligned_malloc(void *, WORD32 alignment, WORD32 size) {
  void *p = nullptr;
  if (size <= 0 || posix_memalign(&p, alignment, size) != 0) return nullptr;
  return p;
}

void iv_aligned_free(void *, void *p) { free(p); }

const IV_COLOR_FORMAT_T kFormats[] = {
    IV_YUV_420P, IV_YUV_420SP_UV, IV_YUV_420SP_VU,
    IV_YUV_422ILE, IV_RGB_565, IV_RGBA_8888
};

class Decoder {
 public:
  Decoder() = default;
  ~Decoder() { close(); }

  bool open(IV_COLOR_FORMAT_T format, UWORD8 target_layer) {
    ih264d_create_ip_t ip{};
    ih264d_create_op_t op{};
    ip.s_ivd_create_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_create_ip_t.e_cmd = IVD_CMD_CREATE;
    ip.s_ivd_create_ip_t.e_output_format = format;
    ip.s_ivd_create_ip_t.u4_share_disp_buf = 0;
    ip.s_ivd_create_ip_t.pf_aligned_alloc = iv_aligned_malloc;
    ip.s_ivd_create_ip_t.pf_aligned_free = iv_aligned_free;
    op.s_ivd_create_op_t.u4_size = sizeof(op);

    if (isvcd_api_function(nullptr, &ip, &op) != IV_SUCCESS) return false;
    handle_ = static_cast<iv_obj_t *>(op.s_ivd_create_op_t.pv_handle);
    if (!handle_) return false;

    /* The control request uses its public ABI layout. In particular, the
     * target is a dependency-layer ID, not a prefix removed from the stream.
     */
    UWORD32 layer_ip[(sizeof(isvcd_ctl_set_tgt_layer_ip_t) + 3) / 4] = {};
    UWORD32 layer_op[(sizeof(isvcd_ctl_set_tgt_layer_op_t) + 3) / 4] = {};
    layer_ip[0] = sizeof(isvcd_ctl_set_tgt_layer_ip_t);
    layer_ip[1] = IVD_CMD_VIDEO_CTL;
    layer_ip[2] = ISVCD_CMD_CTL_SET_TGT_LAYER;
    layer_ip[3] = target_layer;
    layer_op[0] = sizeof(isvcd_ctl_set_tgt_layer_op_t);
    isvcd_api_function(handle_, layer_ip, layer_op);

    return allocateFrame(256, 256);
  }

  void close() {
    if (handle_) {
      ivd_delete_ip_t ip{};
      ivd_delete_op_t op{};
      ip.u4_size = sizeof(ip);
      ip.e_cmd = IVD_CMD_DELETE;
      op.u4_size = sizeof(op);
      isvcd_api_function(handle_, &ip, &op);
      handle_ = nullptr;
    }
    for (void *p : allocations_) free(p);
    allocations_.clear();
  }

  void setMode(IVD_VIDEO_DECODE_MODE_T mode) {
    if (!handle_) return;
    UWORD32 ip[(sizeof(ivd_ctl_set_config_ip_t) + 3) / 4] = {};
    UWORD32 op[(sizeof(ivd_ctl_set_config_op_t) + 3) / 4] = {};
    ip[0] = sizeof(ivd_ctl_set_config_ip_t);
    ip[1] = IVD_CMD_VIDEO_CTL;
    ip[2] = IVD_CMD_CTL_SETPARAMS;
    ip[3] = static_cast<UWORD32>(mode);
    op[0] = sizeof(ivd_ctl_set_config_op_t);
    isvcd_api_function(handle_, ip, op);
  }

  void reset() {
    if (!handle_) return;
    UWORD32 ip[(sizeof(ivd_ctl_reset_ip_t) + 3) / 4] = {};
    UWORD32 op[(sizeof(ivd_ctl_reset_op_t) + 3) / 4] = {};
    ip[0] = sizeof(ivd_ctl_reset_ip_t);
    ip[1] = IVD_CMD_VIDEO_CTL;
    ip[2] = IVD_CMD_CTL_RESET;
    op[0] = sizeof(ivd_ctl_reset_op_t);
    isvcd_api_function(handle_, ip, op);
  }

  void header(const uint8_t *data, size_t size) {
    setMode(IVD_DECODE_HEADER);
    isvcd_video_decode_op_t op{};
    decode(data, size, false, &op);
    updateFrameSize(op);
    setMode(IVD_DECODE_FRAME);
  }

  size_t frame(const uint8_t *data, size_t size, bool direct) {
    isvcd_video_decode_op_t op{};
    decode(data, size, direct, &op);

    /* Preserve the reference harness's resolution-change lifecycle: reset
     * and submit the *same*, unmodified bytes once more. */
    if ((op.s_ivd_video_decode_op_t.u4_error_code & 0xff) ==
        IVD_RES_CHANGED) {
      reset();
      decode(data, size, direct, &op);
    }

    updateFrameSize(op);
    size_t consumed = op.s_ivd_video_decode_op_t.u4_num_bytes_consumed;
    return consumed ? consumed : 4;
  }

 private:
  bool allocateFrame(UWORD32 width, UWORD32 height) {
    width = std::min(width, static_cast<UWORD32>(2048));
    height = std::min(height, static_cast<UWORD32>(2048));
    if (!width || !height) return false;

    const size_t bytes = static_cast<size_t>(width) * height * 4;
    ivd_out_bufdesc_t next{};
    next.u4_num_bufs = 3;
    for (unsigned i = 0; i < 3; ++i) {
      void *p = malloc(bytes);
      if (!p) return false;
      allocations_.push_back(p);
      next.pu1_bufs[i] = static_cast<UWORD8 *>(p);
      next.u4_min_out_buf_size[i] = static_cast<UWORD32>(bytes);
    }
    output_ = next;
    width_ = width;
    height_ = height;
    return true;
  }

  void updateFrameSize(const isvcd_video_decode_op_t &op) {
    UWORD32 width = op.s_ivd_video_decode_op_t.u4_pic_wd;
    UWORD32 height = op.s_ivd_video_decode_op_t.u4_pic_ht;
    if (width && height && (width != width_ || height != height_))
      allocateFrame(width, height);
  }

  void decode(const uint8_t *data, size_t size, bool direct,
              isvcd_video_decode_op_t *op) {
    if (!handle_ || size > UINT32_MAX) return;
    isvcd_video_decode_ip_t ip{};
    ip.s_ivd_video_decode_ip_t.u4_size = sizeof(ip);
    ip.s_ivd_video_decode_ip_t.e_cmd = IVD_CMD_VIDEO_DECODE;
    ip.s_ivd_video_decode_ip_t.u4_ts = 0;
    ip.s_ivd_video_decode_ip_t.pv_stream_buffer =
        const_cast<uint8_t *>(data);
    ip.s_ivd_video_decode_ip_t.u4_num_Bytes = static_cast<UWORD32>(size);
    ip.s_ivd_video_decode_ip_t.s_out_buffer = output_;
    *op = {};
    op->s_ivd_video_decode_op_t.u4_size = sizeof(*op);

    if (direct)
      isvcd_video_decode(handle_, &ip, op);
    else
      isvcd_api_function(handle_, &ip, op);
  }

  iv_obj_t *handle_ = nullptr;
  ivd_out_bufdesc_t output_{};
  std::vector<void *> allocations_;
  UWORD32 width_ = 0;
  UWORD32 height_ = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > (1u << 20)) return 0;

  /* These bytes select options, but remain part of the bitstream. In
   * particular, neither decode path consumes a ten-byte fuzzing prefix. */
  const IV_COLOR_FORMAT_T format =
      kFormats[data[6] % (sizeof(kFormats) / sizeof(kFormats[0]))];
  const UWORD8 layer = static_cast<UWORD8>(data[9] % 2);

  /* A separate decoder exercises the direct SVC decode entry point before
   * the anchored API path. Keep its complete output structure alive through
   * the call. */
  {
    Decoder probe;
    if (probe.open(format, layer)) {
      probe.header(data, size);
      probe.frame(data, size, true);
      probe.reset();

      /* Annex-B SVC extension with first_mb_in_slice=0, slice_type=B and
       * pps_id=0. The original stream supplies parameter sets and pictures;
       * every input byte remains available as unfettered slice/CABAC syntax. */
      std::vector<uint8_t> b_slice;
      b_slice.reserve(size + 10);
      const uint8_t nal[] = {
          0x00, 0x00, 0x00, 0x01, 0x74, 0x80, 0x90, 0x03, 0xa8
      };
      b_slice.insert(b_slice.end(), nal, nal + sizeof(nal));
      b_slice.insert(b_slice.end(), data, data + size);
      probe.frame(b_slice.data(), b_slice.size(), true);
    }
  }

  /* Anchor: give the public API the original, whole PoC buffer, then advance
   * only by byte counts reported by the decoder, as the reference target
   * does. Mutations can change both the reset sequence and the slice syntax. */
  Decoder anchor;
  if (!anchor.open(format, layer)) return 0;
  anchor.header(data, size);

  const uint8_t *cursor = data;
  size_t remaining = size;
  for (unsigned call = 0; call < 100 && remaining > 16; ++call) {
    size_t consumed = anchor.frame(cursor, remaining, false);
    if (consumed > remaining) break;
    cursor += consumed;
    remaining -= consumed;
  }
  return 0;
}