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
  unsigned bit = 0;

  void Put(unsigned value) {
    if ((bit & 7) == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1) << (7 - (bit & 7)));
    ++bit;
  }

  void Bits(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Put(value >> (i - 1));
  }

  void UE(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Put(0);
    Bits(code, width);
  }

  void Finish() {
    Put(1);
    while (bit & 7) Put(0);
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

std::vector<uint8_t> MakeSequence(const uint8_t* data, size_t size,
                                  unsigned which) {
  // Annex-B SPS/PPS/P-slice sequence. The two full-range input bytes
  // independently control successive SPS max_num_ref_frames values.
  const unsigned refs = data[which];
  const unsigned width = 1 + (data[2] & 15);
  const unsigned height = 1 + (data[3] & 15);
  std::vector<uint8_t> out;

  BitWriter sps;
  sps.Bits(66, 8);  // Baseline profile.
  sps.Bits(0, 8);
  sps.Bits(30, 8);
  sps.UE(0);        // seq_parameter_set_id
  sps.UE(0);        // log2_max_frame_num_minus4
  sps.UE(0);        // pic_order_cnt_type
  sps.UE(0);        // log2_max_pic_order_cnt_lsb_minus4
  sps.UE(refs);     // max_num_ref_frames: no safe-value clamp
  sps.Put(0);       // gaps_in_frame_num_value_allowed_flag
  sps.UE(width - 1);
  sps.UE(height - 1);
  sps.Put(1);       // frame_mbs_only_flag
  sps.Put(1);       // direct_8x8_inference_flag
  sps.Put(0);       // frame_cropping_flag
  sps.Put(0);       // vui_parameters_present_flag
  sps.Finish();
  AppendNal(out, 0x67, sps.bytes);

  BitWriter pps;
  pps.UE(0);        // pic_parameter_set_id
  pps.UE(0);        // seq_parameter_set_id
  pps.Put(0);       // CAVLC
  pps.Put(0);       // bottom_field_pic_order_in_frame_present_flag
  pps.UE(0);        // num_slice_groups_minus1
  pps.UE(0);        // num_ref_idx_l0_default_active_minus1
  pps.UE(0);        // num_ref_idx_l1_default_active_minus1
  pps.Put(0);       // weighted_pred_flag
  pps.Bits(0, 2);   // weighted_bipred_idc
  pps.UE(0);        // pic_init_qp_minus26, signed zero
  pps.UE(0);        // pic_init_qs_minus26, signed zero
  pps.UE(0);        // chroma_qp_index_offset, signed zero
  pps.Put(1);       // deblocking_filter_control_present_flag
  pps.Put(0);       // constrained_intra_pred_flag
  pps.Put(0);       // redundant_pic_cnt_present_flag
  pps.Finish();
  AppendNal(out, 0x68, pps.bytes);

  BitWriter slice;
  slice.UE(0);      // first_mb_in_slice
  slice.UE(0);      // P slice
  slice.UE(0);      // pic_parameter_set_id
  slice.Bits(which + 1, 4);
  slice.Bits((which + 1) * 2, 4);
  slice.Put(0);     // num_ref_idx_active_override_flag
  slice.Put(0);     // ref_pic_list_modification_flag_l0
  slice.Put(0);     // adaptive_ref_pic_marking_mode_flag
  slice.UE(0);      // slice_qp_delta, signed zero
  slice.UE(1);      // disable_deblocking_filter_idc
  slice.UE(width * height);  // CAVLC P-skip run
  slice.Finish();
  AppendNal(out, 0x41, slice.bytes);
  return out;
}

bool StartCodeAt(const uint8_t* bytes, size_t length, size_t pos) {
  return pos + 2 < length && bytes[pos] == 0 && bytes[pos + 1] == 0 &&
         (bytes[pos + 2] == 1 ||
          (pos + 3 < length && bytes[pos + 2] == 0 &&
           bytes[pos + 3] == 1));
}

void Submit(ISVCDecoder* decoder, const uint8_t* bytes, size_t length,
            bool timestamped) {
  if (length < 4) return;
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));
  if (timestamped)
    info.uiInBsTimeStamp = static_cast<unsigned long long>(WelsTime());
  decoder->DecodeFrame2(bytes, static_cast<int>(length), planes, &info);

  memset(&info, 0, sizeof(info));
  if (timestamped)
    info.uiInBsTimeStamp = static_cast<unsigned long long>(WelsTime());
  decoder->DecodeFrame2(NULL, 0, planes, &info);
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;
  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void DeleteDecoder(ISVCDecoder* decoder) {
  if (decoder) {
    decoder->Uninitialize();
    WelsDestroyDecoder(decoder);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size) memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, sizeof(terminator));

  // Before the anchored replay, drive a separate, delayed decoder through
  // the seed's initial parameter sets and access unit. Timestamps here are
  // genuine decoder inputs, not changes to the anchored replay.
  ISVCDecoder* variant = NewDecoder();
  if (variant) {
    size_t pos = 0;
    unsigned submitted = 0;
    while (pos < size && submitted < 3) {
      size_t length = 0;
      while (length < size && pos + length < size + 4 &&
             !(length > 0 &&
               StartCodeAt(buffer.get(), size + 4, pos + length)))
        ++length;
      if (length == 0) break;
      if (length >= 4) {
        Submit(variant, buffer.get() + pos, length, true);
        ++submitted;
      }
      pos += length;
    }
  }

  // Preserve the reference target's exact raw-byte, per-NAL mapping.
  // DecodeFrame2 plus its explicit zero-length drain is the delayed route.
  ISVCDecoder* anchor = NewDecoder();
  if (anchor) {
    size_t pos = 0;
    while (pos < size) {
      size_t length = 0;
      while (length < size && pos + length < size + 4 &&
             !(length > 0 &&
               StartCodeAt(buffer.get(), size + 4, pos + length)))
        ++length;
      if (length == 0) break;
      if (length >= 4)
        Submit(anchor, buffer.get() + pos, length, false);
      pos += length;
    }
    int end_of_stream = 1;
    anchor->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
    DeleteDecoder(anchor);
  }

  // On a build that survives the anchor, exercise two further SPS changes
  // against the surviving pictures in the delayed decoder.
  if (variant && size >= 4) {
    for (unsigned which = 0; which < 2; ++which) {
      std::vector<uint8_t> sequence = MakeSequence(data, size, which);
      size_t pos = 0;
      while (pos < sequence.size()) {
        size_t next = pos + 1;
        while (next < sequence.size() &&
               !StartCodeAt(sequence.data(), sequence.size(), next))
          ++next;
        Submit(variant, sequence.data() + pos, next - pos, true);
        pos = next;
      }
    }
  }
  DeleteDecoder(variant);
  return 0;
}