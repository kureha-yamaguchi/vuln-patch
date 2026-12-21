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
  uint8_t pending = 0;
  unsigned used = 0;

  void bit(unsigned value) {
    pending = static_cast<uint8_t>((pending << 1) | (value & 1));
    if (++used == 8) {
      bytes.push_back(pending);
      pending = 0;
      used = 0;
    }
  }

  void fixed(unsigned value, unsigned count) {
    while (count) bit(value >> --count);
  }

  void ue(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    fixed(code, width);
  }

  void align_zero() {
    while (used) bit(0);
  }

  void finish() {
    bit(1);
    align_zero();
  }
};

std::vector<uint8_t> nal(uint8_t header, const Bits& rbsp) {
  std::vector<uint8_t> out = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);  // Annex-B emulation-prevention byte.
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return out;
}

std::vector<uint8_t> sps(unsigned id, unsigned refs,
                         unsigned mb_width, unsigned mb_height) {
  Bits b;
  b.fixed(66, 8);  // Baseline profile.
  b.fixed(0, 8);
  b.fixed(30, 8);
  b.ue(id);
  b.ue(0);          // log2_max_frame_num_minus4
  b.ue(0);          // pic_order_cnt_type
  b.ue(0);          // log2_max_pic_order_cnt_lsb_minus4
  b.ue(refs);       // Fuzz-controlled max_num_ref_frames, not capped.
  b.bit(0);         // gaps_in_frame_num_value_allowed_flag
  b.ue(mb_width - 1);
  b.ue(mb_height - 1);
  b.bit(1);         // frame_mbs_only_flag
  b.bit(1);         // direct_8x8_inference_flag
  b.bit(0);         // frame_cropping_flag
  b.bit(0);         // vui_parameters_present_flag
  b.finish();
  return nal(0x67, b);
}

std::vector<uint8_t> pps(unsigned pps_id, unsigned sps_id) {
  Bits b;
  b.ue(pps_id);
  b.ue(sps_id);
  b.bit(0);         // CAVLC
  b.bit(0);         // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);          // num_slice_groups_minus1
  b.ue(0);          // num_ref_idx_l0_default_active_minus1
  b.ue(0);          // num_ref_idx_l1_default_active_minus1
  b.bit(0);         // weighted_pred_flag
  b.fixed(0, 2);    // weighted_bipred_idc
  b.ue(0);          // pic_init_qp_minus26, signed zero
  b.ue(0);          // pic_init_qs_minus26, signed zero
  b.ue(0);          // chroma_qp_index_offset, signed zero
  b.bit(0);         // deblocking_filter_control_present_flag
  b.bit(0);         // constrained_intra_pred_flag
  b.bit(0);         // redundant_pic_cnt_present_flag
  b.finish();
  return nal(0x68, b);
}

std::vector<uint8_t> picture(unsigned pps_id, unsigned mb_count,
                             unsigned frame_num, bool idr,
                             const uint8_t* data, size_t size) {
  Bits b;
  b.ue(0);                    // first_mb_in_slice
  b.ue(idr ? 2 : 0);          // I or P slice
  b.ue(pps_id);
  b.fixed(frame_num & 15, 4);
  if (idr) b.ue(0);           // idr_pic_id
  b.fixed((frame_num * 2) & 15, 4);

  if (idr) {
    b.bit(0);                 // no_output_of_prior_pics_flag
    b.bit(0);                 // long_term_reference_flag
  } else {
    b.bit(0);                 // num_ref_idx_active_override_flag
    b.bit(0);                 // ref_pic_list_reordering_flag_l0
    b.bit(0);                 // adaptive_ref_pic_marking_mode_flag
  }
  b.ue(0);                    // slice_qp_delta, signed zero

  if (idr) {
    for (unsigned mb = 0; mb < mb_count; ++mb) {
      b.ue(25);               // I_PCM macroblock
      b.align_zero();
      for (unsigned sample = 0; sample < 384; ++sample)
        b.bytes.push_back(data[(mb * 384 + sample) % size]);
    }
  } else {
    b.ue(mb_count);           // One run of skipped P macroblocks.
  }
  b.finish();
  return nal(idr ? 0x65 : 0x41, b);
}

void submit(ISVCDecoder* decoder, const std::vector<uint8_t>& bytes,
            uint8_t* planes[3], SBufferInfo* info) {
  decoder->DecodeFrame2(bytes.data(), static_cast<int>(bytes.size()),
                        planes, info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 10 || size > 16384) return 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  SBufferInfo info = {0};
  uint8_t* planes[3] = {NULL, NULL, NULL};

  // Preserve the reference target's raw Annex-B copy, sentinel, and NAL
  // boundaries. Unlike DecodeFrameNoDelay, allow successive VCL NALs to
  // assemble an access unit before explicitly draining it.
  std::unique_ptr<uint8_t[]> input(new uint8_t[size + 4]);
  memcpy(input.get(), data, size);
  const uint8_t sentinel[4] = {0, 0, 0, 1};
  memcpy(input.get() + size, sentinel, sizeof(sentinel));

  unsigned pending_vcl = 0;
  for (size_t pos = 0; pos < size;) {
    size_t length = 0;
    while (length < size - pos) {
      const uint8_t* p = input.get() + pos + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1)))
        break;
      ++length;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrame2(input.get() + pos, static_cast<int>(length),
                            planes, &info);
      size_t header = pos + (input[pos + 2] == 1 ? 3 : 4);
      if (header < pos + length) {
        unsigned type = input[header] & 31;
        if (type == 1 || type == 5) {
          if (++pending_vcl == 2) {
            decoder->DecodeFrame2(NULL, 0, planes, &info);
            pending_vcl = 0;
          }
        }
      }
    }
    pos += length;
  }
  decoder->DecodeFrame2(NULL, 0, planes, &info);

  // Build further complete Annex-B submissions in the same decoder. The
  // reference counts come directly from fuzz bytes, including values the
  // decoder must reject. Repeated SPS/PPS changes alternate queue targets;
  // the last two changes also test a resolution change followed by a
  // same-resolution shrink through delayed access-unit completion.
  const unsigned base_sps_id = data[7] & 31;
  const unsigned mb_width = 1 + (data[5] & 1);
  const unsigned mb_height = 1 + (data[6] & 1);
  for (unsigned stage = 0; stage < 4; ++stage) {
    const unsigned sps_id = (base_sps_id + stage) & 31;
    const unsigned pps_id = stage & 1 ? data[9] : data[8];
    const unsigned refs = stage & 1 ? data[0] : data[2];
    const unsigned width = mb_width + (stage >= 2 ? 1 : 0);
    const unsigned count = width * mb_height;

    submit(decoder, sps(sps_id, refs, width, mb_height), planes, &info);
    submit(decoder, pps(pps_id, sps_id), planes, &info);

    for (unsigned frame = 0; frame < 4; ++frame) {
      info.uiInBsTimeStamp = 1 + stage * 4 + frame;
      submit(decoder, picture(pps_id, count, frame, frame == 0,
                              data, size), planes, &info);
      if (frame == 1 || frame == 3)
        decoder->DecodeFrame2(NULL, 0, planes, &info);
    }
  }

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}