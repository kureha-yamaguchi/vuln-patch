#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

#include <vector>

namespace {

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned used = 0;

  void bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - used));
    used = (used + 1) & 7u;
  }

  void fixed(unsigned value, unsigned count) {
    while (count) bit((value >> --count) & 1u);
  }

  void ue(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    fixed(code, width);
  }

  void finish() {
    bit(1);
    while (used) bit(0);
  }
};

void AppendNal(std::vector<uint8_t>& out, uint8_t header,
               const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void AppendSps(std::vector<uint8_t>& out, uint8_t id, uint8_t refs,
               uint8_t width, uint8_t height) {
  Bits b;
  b.fixed(66, 8);  // Baseline profile.
  b.fixed(0, 8);
  b.fixed(30, 8);
  b.ue(id & 31u);
  b.ue(0);         // log2_max_frame_num_minus4
  b.ue(0);         // pic_order_cnt_type
  b.ue(0);         // log2_max_pic_order_cnt_lsb_minus4
  b.ue(refs);      // Fuzz the full encoded reference-count range.
  b.bit(0);
  b.ue(width & 3u);
  b.ue(height & 3u);
  b.bit(1);        // frame_mbs_only_flag
  b.bit(1);        // direct_8x8_inference_flag
  b.bit(0);        // frame_cropping_flag
  b.bit(0);        // vui_parameters_present_flag
  b.finish();
  AppendNal(out, 0x67, b.bytes);
}

void AppendPps(std::vector<uint8_t>& out, uint8_t pps, uint8_t sps) {
  Bits b;
  b.ue(pps & 31u);
  b.ue(sps & 31u);
  b.bit(0);        // CAVLC
  b.bit(0);
  b.ue(0);         // One slice group.
  b.ue(0);
  b.ue(0);
  b.bit(0);
  b.fixed(0, 2);
  b.ue(0);         // Three signed zero parameters.
  b.ue(0);
  b.ue(0);
  b.bit(1);        // deblocking_filter_control_present_flag
  b.bit(0);
  b.bit(0);
  b.finish();
  AppendNal(out, 0x68, b.bytes);
}

void AppendSlice(std::vector<uint8_t>& out, bool idr, uint8_t pps,
                 uint8_t frame, uint8_t choices,
                 const uint8_t* payload, size_t payload_size) {
  Bits b;
  b.ue(0);                  // first_mb_in_slice
  b.ue(idr ? 2 : 0);       // I or P
  b.ue(pps & 31u);
  b.fixed(frame & 15u, 4);
  if (idr) b.ue(0);        // idr_pic_id
  b.fixed(frame & 15u, 4);
  if (idr) {
    b.bit(0);
    b.bit(0);
  } else {
    b.bit(1);              // num_ref_idx_active_override_flag
    b.ue(choices & 31u);
    b.bit(0);              // ref_pic_list_reordering_flag_l0
    b.bit(0);              // adaptive_ref_pic_marking_mode_flag
  }
  b.ue(0);                 // slice_qp_delta = 0
  b.ue(1);                 // disable_deblocking_filter_idc
  b.finish();

  // Keep slice contents mutable as well as the SPS queue-size controls.
  for (size_t i = 0; i < payload_size && i < 96; ++i)
    b.bytes.push_back(payload[i]);
  AppendNal(out, idr ? 0x65 : 0x41, b.bytes);
}

bool InitDecoder(ISVCDecoder** decoder) {
  *decoder = NULL;
  if (WelsCreateDecoder(decoder) != 0 || !*decoder) return false;

  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if ((*decoder)->Initialize(&param) != 0) {
    WelsDestroyDecoder(*decoder);
    *decoder = NULL;
    return false;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  (*decoder)->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return true;
}

void DestroyDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

// End immediately before the fourth Annex-B NAL: SPS, PPS and the first
// slice can then be completed by an explicit delayed-decode drain.
size_t FirstThreeNals(const uint8_t* data, size_t size) {
  unsigned found = 0;
  for (size_t i = 0; i + 3 < size; ++i) {
    if (data[i] == 0 && data[i + 1] == 0 &&
        (data[i + 2] == 1 ||
         (data[i + 2] == 0 && data[i + 3] == 1))) {
      if (++found == 4) return i;
      if (data[i + 2] == 0) ++i;
    }
  }
  return 0;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 1024 * 1024) return 0;

  // Exercise access-unit completion through the explicit end-of-stream
  // path before the independent, reference-mapped replay below.
  const size_t prefix = FirstThreeNals(data, size);
  if (prefix && prefix <= 4096) {
    ISVCDecoder* delayed;
    if (InitDecoder(&delayed)) {
      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info = {0};
      delayed->DecodeFrame2(data, static_cast<int>(prefix), planes, &info);
      int eos = 1;
      delayed->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
      delayed->DecodeFrame2(NULL, 0, planes, &info);
      DestroyDecoder(delayed);
    }
  }

  // Preserve the reference harness's raw-byte, per-NAL mapping. This is a
  // fresh decoder so the preparatory drain cannot alter the PoC's state.
  ISVCDecoder* decoder;
  if (!InitDecoder(&decoder)) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size) memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, 4);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length < size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1)))
        break;
    }
    if (length < 4) {
      if (length == 0) break;
      pos += length;
      continue;
    }
    decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                static_cast<int>(length), planes, &info);
    pos += length;
  }
  int eos = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
  DestroyDecoder(decoder);

  // On a build that survives the anchor, submit two separately drained
  // sequences. Mutations control both SPS reference counts and slice data.
  if (size >= 12 && InitDecoder(&decoder)) {
    for (unsigned pass = 0; pass != 2; ++pass) {
      const uint8_t sps = data[pass ? 10 : 0];
      const uint8_t pps = data[pass ? 11 : 4];
      std::vector<uint8_t> annex_b;
      AppendSps(annex_b, sps, data[pass ? 9 : 1],
                data[pass ? 6 : 2], data[pass ? 7 : 3]);
      AppendPps(annex_b, pps, sps);
      AppendSlice(annex_b, pass == 0, pps, data[7 + pass],
                  data[8], data + 12, size - 12);
      SBufferInfo output = {0};
      uint8_t* image[3] = {NULL, NULL, NULL};
      decoder->DecodeFrame2(annex_b.data(),
                            static_cast<int>(annex_b.size()), image, &output);
      decoder->DecodeFrame2(NULL, 0, image, &output);
    }
    DestroyDecoder(decoder);
  }

  return 0;
}