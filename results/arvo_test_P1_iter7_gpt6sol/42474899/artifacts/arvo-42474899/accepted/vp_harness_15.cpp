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

struct BitWriter {
  std::vector<uint8_t> bytes;
  unsigned bits = 0;

  void put(uint32_t value, unsigned count) {
    for (unsigned i = count; i != 0; --i) {
      if (bits == 0) bytes.push_back(0);
      bytes.back() |= static_cast<uint8_t>(((value >> (i - 1)) & 1u)
                                         << (7 - bits));
      bits = (bits + 1) & 7u;
    }
  }

  void ue(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned width = 0;
    for (uint32_t n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) put(0, 1);
    put(code, width);
  }

  void align_zero() {
    if (bits) put(0, 8 - bits);
  }

  void finish() {
    put(1, 1);
    align_zero();
  }
};

void nal(std::vector<uint8_t>& stream, uint8_t header,
         const std::vector<uint8_t>& rbsp) {
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);
  stream.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp) {
    if (zeros >= 2 && byte <= 3) {
      stream.push_back(3);
      zeros = 0;
    }
    stream.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void aud(std::vector<uint8_t>& stream) {
  nal(stream, 0x09, std::vector<uint8_t>{0xf0});
}

void sps(std::vector<uint8_t>& stream, unsigned id, unsigned width_mbs,
         unsigned ref_count) {
  BitWriter b;
  b.put(66, 8);  // Baseline profile.
  b.put(0, 8);
  b.put(30, 8);
  b.ue(id);
  b.ue(0);       // log2_max_frame_num_minus4
  b.ue(0);       // pic_order_cnt_type
  b.ue(0);       // log2_max_pic_order_cnt_lsb_minus4
  b.ue(ref_count);  // Preserve the complete fuzz-byte range.
  b.put(0, 1);   // gaps_in_frame_num_value_allowed_flag
  b.ue(width_mbs - 1);
  b.ue(0);       // One macroblock row.
  b.put(1, 1);   // frame_mbs_only_flag
  b.put(1, 1);   // direct_8x8_inference_flag
  b.put(0, 1);   // frame_cropping_flag
  b.put(0, 1);   // vui_parameters_present_flag
  b.finish();
  nal(stream, 0x67, b.bytes);
}

void pps(std::vector<uint8_t>& stream, unsigned id) {
  BitWriter b;
  b.ue(id);
  b.ue(id);      // seq_parameter_set_id
  b.put(0, 1);   // CAVLC
  b.put(0, 1);   // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);       // num_slice_groups_minus1
  b.ue(0);       // num_ref_idx_l0_default_active_minus1
  b.ue(0);       // num_ref_idx_l1_default_active_minus1
  b.put(0, 1);   // weighted_pred_flag
  b.put(0, 2);   // weighted_bipred_idc
  b.ue(0);       // pic_init_qp_minus26, signed zero
  b.ue(0);       // pic_init_qs_minus26, signed zero
  b.ue(0);       // chroma_qp_index_offset, signed zero
  b.put(1, 1);   // deblocking_filter_control_present_flag
  b.put(0, 1);   // constrained_intra_pred_flag
  b.put(0, 1);   // redundant_pic_cnt_present_flag
  b.finish();
  nal(stream, 0x68, b.bytes);
}

void idr(std::vector<uint8_t>& stream, unsigned id, unsigned width_mbs,
         const uint8_t* data, size_t size) {
  BitWriter b;
  b.ue(0);       // first_mb_in_slice
  b.ue(2);       // I slice
  b.ue(id);
  b.put(0, 4);   // frame_num
  b.ue(id);      // idr_pic_id
  b.put(0, 4);   // pic_order_cnt_lsb
  b.put(0, 1);   // no_output_of_prior_pics_flag
  b.put(0, 1);   // long_term_reference_flag
  b.ue(0);       // slice_qp_delta, signed zero
  b.ue(1);       // disable_deblocking_filter_idc

  for (unsigned mb = 0; mb < width_mbs; ++mb) {
    b.ue(25);    // I_PCM macroblock
    b.align_zero();
    for (unsigned sample = 0; sample < 384; ++sample) {
      const size_t offset = (static_cast<size_t>(id) * 769 +
                             mb * 384 + sample) % size;
      b.put(data[offset], 8);
    }
  }
  b.finish();
  nal(stream, 0x65, b.bytes);
}

void p_slice(std::vector<uint8_t>& stream, unsigned id,
             unsigned width_mbs, unsigned frame) {
  BitWriter b;
  b.ue(0);       // first_mb_in_slice
  b.ue(0);       // P slice
  b.ue(id);
  b.put(frame, 4);
  b.put(frame * 2, 4);  // pic_order_cnt_lsb
  b.put(0, 1);   // num_ref_idx_active_override_flag
  b.put(0, 1);   // ref_pic_list_modification_flag_l0
  b.put(0, 1);   // adaptive_ref_pic_marking_mode_flag
  b.ue(0);       // slice_qp_delta, signed zero
  b.ue(1);       // disable_deblocking_filter_idc
  b.ue(width_mbs);  // Skip every macroblock, using the preceding picture.
  b.finish();
  nal(stream, 0x41, b.bytes);
}

void sequence(std::vector<uint8_t>& stream, unsigned id,
              unsigned width_mbs, unsigned refs, unsigned p_frames,
              const uint8_t* data, size_t size) {
  aud(stream);
  sps(stream, id, width_mbs, refs);
  pps(stream, id);
  aud(stream);
  idr(stream, id, width_mbs, data, size);
  for (unsigned frame = 1; frame <= p_frames; ++frame) {
    aud(stream);
    p_slice(stream, id, width_mbs, frame);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 4096) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  int level = static_cast<int>(WELS_LOG_QUIET);

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  // Exercise DecodeFrameEx before the anchored call. The first sequence
  // allocates a DPB; the second replaces it at a new resolution and builds
  // picture history; the third requests a smaller queue at that resolution.
  // The final SPS's reference count is an unmodified input byte.
  std::vector<uint8_t> stream;
  sequence(stream, 0, 1, 4, 1, data, size);
  const unsigned new_width_mbs = 2 + (data[0] & 1u);
  sequence(stream, 1, new_width_mbs, 6, 3, data, size);
  sequence(stream, 2, new_width_mbs, data[0], 1, data, size);
  aud(stream);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);

  std::vector<uint8_t> output(256 * 64);
  int output_len = static_cast<int>(output.size());
  int width = 0, height = 0, color_format = 0;
  decoder->DecodeFrameEx(stream.data(), static_cast<int>(stream.size()),
                         output.data(), 256, output_len,
                         width, height, color_format);
  output_len = static_cast<int>(output.size());
  decoder->DecodeFrameEx(NULL, 0, output.data(), 256, output_len,
                         width, height, color_format);

  // Reset decoder history so the recorded PoC retains the reference
  // harness's bytes-to-API mapping and its original starting state.
  decoder->Uninitialize();
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t end_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, end_code, sizeof(end_code));

  SBufferInfo info;
  memset(&info, 0, sizeof(info));
  uint8_t* planes[3] = {NULL, NULL, NULL};

  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length < size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1))) {
        break;
      }
    }
    if (length < 4) {
      pos += length ? length : 1;
      continue;
    }
    decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                static_cast<int>(length), planes, &info);
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}