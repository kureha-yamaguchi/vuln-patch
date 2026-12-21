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

class Bits {
 public:
  void Put(uint32_t value, unsigned count) {
    for (unsigned i = count; i != 0; --i) {
      byte_ = static_cast<uint8_t>((byte_ << 1) | ((value >> (i - 1)) & 1));
      if (++used_ == 8) {
        bytes_.push_back(byte_);
        byte_ = 0;
        used_ = 0;
      }
    }
  }

  void UE(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned width = 0;
    for (uint32_t n = code; n != 0; n >>= 1) ++width;
    Put(0, width - 1);
    Put(code, width);
  }

  void ZeroSE() { Put(1, 1); }

  std::vector<uint8_t> Finish() {
    Put(1, 1);  // rbsp_stop_one_bit
    if (used_ != 0) Put(0, 8 - used_);
    return bytes_;
  }

 private:
  std::vector<uint8_t> bytes_;
  uint8_t byte_ = 0;
  unsigned used_ = 0;
};

std::vector<uint8_t> Nal(uint8_t header, const std::vector<uint8_t>& rbsp) {
  std::vector<uint8_t> out = {0, 0, 1, header};
  unsigned zeroes = 0;
  for (uint8_t byte : rbsp) {
    if (zeroes >= 2 && byte <= 3) {
      out.push_back(3);
      zeroes = 0;
    }
    out.push_back(byte);
    zeroes = byte == 0 ? zeroes + 1 : 0;
  }
  return out;
}

std::vector<uint8_t> SPS(uint32_t id, uint32_t references) {
  Bits b;
  b.Put(66, 8);  // Baseline profile
  b.Put(0, 8);
  b.Put(31, 8);
  b.UE(id);
  b.UE(1);       // log2_max_frame_num_minus4: five-bit frame numbers
  b.UE(0);       // pic_order_cnt_type
  b.UE(2);       // six-bit POC LSB
  b.UE(references);
  b.Put(1, 1);   // gaps_in_frame_num_value_allowed_flag
  b.UE(1);       // 32-pixel width
  b.UE(1);       // 32-pixel height
  b.Put(1, 1);   // frame_mbs_only_flag
  b.Put(1, 1);   // direct_8x8_inference_flag
  b.Put(0, 1);   // frame_cropping_flag
  b.Put(0, 1);   // vui_parameters_present_flag
  return Nal(0x67, b.Finish());
}

std::vector<uint8_t> PPS(uint32_t id) {
  Bits b;
  b.UE(id);
  b.UE(id);      // Corresponding SPS ID
  b.Put(0, 1);   // CAVLC
  b.Put(0, 1);   // bottom_field_pic_order_in_frame_present_flag
  b.UE(0);       // One slice group
  b.UE(0);       // One default L0 reference
  b.UE(0);
  b.Put(0, 1);   // weighted_pred_flag
  b.Put(0, 2);   // weighted_bipred_idc
  b.ZeroSE();    // pic_init_qp_minus26
  b.ZeroSE();    // pic_init_qs_minus26
  b.ZeroSE();    // chroma_qp_index_offset
  b.Put(1, 1);   // deblocking_filter_control_present_flag
  b.Put(0, 1);
  b.Put(0, 1);
  return Nal(0x68, b.Finish());
}

std::vector<uint8_t> IDR(uint32_t pps) {
  Bits b;
  b.UE(0);       // first_mb_in_slice
  b.UE(2);       // I slice
  b.UE(pps);
  b.Put(0, 5);   // frame_num
  b.UE(0);       // idr_pic_id
  b.Put(0, 6);   // pic_order_cnt_lsb
  b.Put(0, 1);   // no_output_of_prior_pics_flag
  b.Put(0, 1);   // long_term_reference_flag
  b.ZeroSE();    // slice_qp_delta
  b.UE(1);       // disable_deblocking_filter_idc
  for (int mb = 0; mb < 4; ++mb) {
    b.UE(3);     // I_16x16, DC prediction, no coded blocks
    b.UE(0);     // DC chroma prediction
    b.ZeroSE();  // mb_qp_delta
    b.Put(1, 1); // Zero-coefficient luma DC CAVLC token
  }
  return Nal(0x65, b.Finish());
}

std::vector<uint8_t> Picture(uint32_t pps, unsigned frame,
                             bool choose_second_reference) {
  Bits b;
  b.UE(0);
  b.UE(0);                     // P slice
  b.UE(pps);
  b.Put(frame & 31, 5);
  b.Put((2 * frame) & 63, 6);
  b.Put(choose_second_reference ? 1 : 0, 1);
  if (choose_second_reference) b.UE(1);  // Two active L0 references
  b.Put(0, 1);               // No reference-list reordering
  b.Put(0, 1);               // No adaptive reference marking
  b.ZeroSE();
  b.UE(1);                   // Disable deblocking

  if (choose_second_reference) {
    b.UE(0);                 // No initial skipped MBs
    b.UE(0);                 // P_L0_16x16
    b.UE(1);                 // Select the second reference
    b.ZeroSE();              // Zero motion-vector differences
    b.ZeroSE();
    b.UE(0);                 // No coded residual
    b.UE(3);                 // Skip the other three MBs
  } else {
    b.UE(4);                 // Skip all four MBs
  }
  return Nal(0x41, b.Finish());
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void DeleteDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t** planes, SBufferInfo* info) {
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              planes, info);
}

void ExerciseSameResolutionShrink(ISVCDecoder* decoder,
                                  const uint8_t* data, size_t size) {
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
  const unsigned pictures = 12 + (data[1] & 7);

  Submit(decoder, SPS(0, 8), planes, &info);
  Submit(decoder, PPS(0), planes, &info);
  Submit(decoder, IDR(0), planes, &info);

  // Move the previously decoded picture toward the tail of the larger
  // queue. Mutated bytes also choose reference-list use in later P slices.
  for (unsigned frame = 1; frame <= pictures; ++frame) {
    const bool second = frame >= 3 && (data[(frame + 2) % size] & 1);
    Submit(decoder, Picture(0, frame, second), planes, &info);
  }

  // Keep the dimensions unchanged. Do not mask the fuzz-controlled SPS
  // reference count: invalid values are for the real parser to reject.
  Submit(decoder, SPS(1, data[0]), planes, &info);
  Submit(decoder, PPS(1), planes, &info);
  Submit(decoder, IDR(1), planes, &info);

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->DecodeFrame2(NULL, 0, planes, &info);
}

void ReplayAnchor(ISVCDecoder* decoder, const uint8_t* data, size_t size) {
  // Preserve the reference target's exact bytes-to-DecodeFrameNoDelay
  // mapping, including its appended start-code sentinel.
  std::vector<uint8_t> buffer(data, data + size);
  buffer.push_back(0);
  buffer.push_back(0);
  buffer.push_back(0);
  buffer.push_back(1);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    while (length < size - position) {
      const size_t at = position + length;
      if (length != 0 && buffer[at] == 0 && buffer[at + 1] == 0 &&
          (buffer[at + 2] == 1 ||
           (buffer[at + 2] == 0 && buffer[at + 3] == 1))) {
        break;
      }
      ++length;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrameNoDelay(buffer.data() + position,
                                  static_cast<int>(length), planes, &info);
    }
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > 16384) return 0;

  ISVCDecoder* variant = NewDecoder();
  if (variant != NULL) {
    ExerciseSameResolutionShrink(variant, data, size);
    DeleteDecoder(variant);
  }

  // A fresh decoder keeps the recorded PoC's original initial state intact
  // after the independently exercised same-resolution transition.
  ISVCDecoder* anchor = NewDecoder();
  if (anchor != NULL) {
    ReplayAnchor(anchor, data, size);
    DeleteDecoder(anchor);
  }
  return 0;
}