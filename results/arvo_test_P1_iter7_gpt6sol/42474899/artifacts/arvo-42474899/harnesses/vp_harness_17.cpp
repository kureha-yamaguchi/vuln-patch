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

class BitWriter {
 public:
  void Bit(unsigned value) {
    if (bits_ == 0) bytes_.push_back(0);
    bytes_.back() |= static_cast<uint8_t>((value & 1u) << (7 - bits_));
    bits_ = (bits_ + 1) & 7;
  }

  void Bits(unsigned value, unsigned count) {
    while (count) Bit((value >> --count) & 1u);
  }

  void UE(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Bits(code, width);
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void Finish() {
    Bit(1);  // rbsp_stop_one_bit
    while (bits_) Bit(0);
  }

  const std::vector<uint8_t>& Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned bits_ = 0;
};

std::vector<uint8_t> AnnexB(uint8_t header, const BitWriter& rbsp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeroes = 0;
  for (uint8_t byte : rbsp.Bytes()) {
    if (zeroes >= 2 && byte <= 3) {
      nal.push_back(3);
      zeroes = 0;
    }
    nal.push_back(byte);
    zeroes = byte == 0 ? zeroes + 1 : 0;
  }
  return nal;
}

std::vector<uint8_t> MakeSps(uint8_t id, uint8_t references,
                             unsigned width_minus_one,
                             unsigned height_minus_one) {
  BitWriter b;
  b.Bits(66, 8);  // baseline profile
  b.Bits(0, 8);   // constraint flags
  b.Bits(30, 8);  // level
  b.UE(id);
  b.UE(0);       // log2_max_frame_num_minus4
  b.UE(0);       // pic_order_cnt_type
  b.UE(0);       // log2_max_pic_order_cnt_lsb_minus4
  b.UE(references);
  b.Bit(0);      // gaps_in_frame_num_value_allowed_flag
  b.UE(width_minus_one);
  b.UE(height_minus_one);
  b.Bit(1);      // frame_mbs_only_flag
  b.Bit(1);      // direct_8x8_inference_flag
  b.Bit(0);      // frame_cropping_flag
  b.Bit(0);      // vui_parameters_present_flag
  b.Finish();
  return AnnexB(0x67, b);
}

std::vector<uint8_t> MakePps(uint8_t pps_id, uint8_t sps_id,
                             uint8_t default_references) {
  BitWriter b;
  b.UE(pps_id);
  b.UE(sps_id);
  b.Bit(0);      // CAVLC
  b.Bit(0);      // bottom_field_pic_order_in_frame_present_flag
  b.UE(0);       // num_slice_groups_minus1
  b.UE(default_references);
  b.UE(0);       // num_ref_idx_l1_default_active_minus1
  b.Bit(0);      // weighted_pred_flag
  b.Bits(0, 2);  // weighted_bipred_idc
  b.SE(0);       // pic_init_qp_minus26
  b.SE(0);       // pic_init_qs_minus26
  b.SE(0);       // chroma_qp_index_offset
  b.Bit(1);      // deblocking_filter_control_present_flag
  b.Bit(0);      // constrained_intra_pred_flag
  b.Bit(0);      // redundant_pic_cnt_present_flag
  b.Finish();
  return AnnexB(0x68, b);
}

std::vector<uint8_t> MakeSlice(uint8_t pps_id, bool idr,
                               unsigned frame_number) {
  BitWriter b;
  b.UE(0);                 // first_mb_in_slice
  b.UE(idr ? 2 : 0);       // I or P slice
  b.UE(pps_id);
  b.Bits(frame_number, 4);
  if (idr) b.UE(0);        // idr_pic_id
  b.Bits(frame_number, 4); // pic_order_cnt_lsb
  if (idr) {
    b.Bit(0);              // no_output_of_prior_pics_flag
    b.Bit(0);              // long_term_reference_flag
  } else {
    b.Bit(0);              // num_ref_idx_active_override_flag
    b.Bit(0);              // ref_pic_list_modification_flag_l0
    b.Bit(0);              // adaptive_ref_pic_marking_mode_flag
  }
  b.SE(0);                 // slice_qp_delta
  b.UE(0);                 // disable_deblocking_filter_idc
  b.SE(0);
  b.SE(0);
  b.Finish();
  return AnnexB(idr ? 0x65 : 0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t* output[3], SBufferInfo* info) {
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()), output, info);
}

void Drain(ISVCDecoder* decoder, uint8_t* output[3], SBufferInfo* info) {
  decoder->DecodeFrame2(NULL, 0, output, info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!data || size < 8 || size > 16384) return 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) return 0;

  SDecodingParam params = {};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }

  int trace_level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};

  // Establish real decoded-picture history through a different public
  // entry route before submitting the unchanged Annex-B seed.
  ISVCEncoder* encoder = NULL;
  if (WelsCreateSVCEncoder(&encoder) == 0 && encoder) {
    SEncParamBase enc_params = {};
    enc_params.iUsageType = CAMERA_VIDEO_REAL_TIME;
    enc_params.iPicWidth = 16;
    enc_params.iPicHeight = 16;
    enc_params.iTargetBitrate = 64000;
    enc_params.iRCMode = RC_BITRATE_MODE;
    enc_params.fMaxFrameRate = 30.0f;

    if (encoder->Initialize(&enc_params) == 0) {
      uint8_t pixels[16 * 16 * 3 / 2];
      SSourcePicture picture = {};
      picture.iColorFormat = videoFormatI420;
      picture.iPicWidth = 16;
      picture.iPicHeight = 16;
      picture.iStride[0] = 16;
      picture.iStride[1] = 8;
      picture.iStride[2] = 8;
      picture.pData[0] = pixels;
      picture.pData[1] = pixels + 256;
      picture.pData[2] = pixels + 320;

      for (unsigned frame_index = 0; frame_index < 2; ++frame_index) {
        for (size_t i = 0; i < sizeof(pixels); ++i)
          pixels[i] = data[(i + frame_index * 67) % size];

        SFrameBSInfo encoded = {};
        if (encoder->EncodeFrame(&picture, &encoded) == 0) {
          for (int layer_index = 0; layer_index < encoded.iLayerNum;
               ++layer_index) {
            const auto& layer = encoded.sLayerInfo[layer_index];
            int length = 0;
            if (!layer.pBsBuf || !layer.pNalLengthInByte) continue;
            for (int nal_index = 0; nal_index < layer.iNalCount; ++nal_index) {
              int nal_length = layer.pNalLengthInByte[nal_index];
              if (nal_length <= 0 || nal_length > 65536 - length) {
                length = 0;
                break;
              }
              length += nal_length;
            }
            if (length)
              decoder->DecodeFrame2(layer.pBsBuf, length, output, &info);
          }
          Drain(decoder, output, &info);
        }
      }
      encoder->Uninitialize();
    }
    WelsDestroySVCEncoder(encoder);
  }

  // Preserve the reference target's byte-to-NAL mapping. Only completion
  // timing changes: access units are explicitly drained at SPS boundaries.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t trailing_start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, trailing_start_code, 4);

  size_t position = 0;
  bool pending_slice = false;
  while (position < size) {
    size_t length = 0;
    while (length < size &&
           !((length > 0 && buffer[position + length] == 0 &&
              buffer[position + length + 1] == 0 &&
              buffer[position + length + 2] == 0 &&
              buffer[position + length + 3] == 1) ||
             (length > 0 && buffer[position + length] == 0 &&
              buffer[position + length + 1] == 0 &&
              buffer[position + length + 2] == 1))) {
      ++length;
    }
    if (length == 0) break;

    if (length >= 4) {
      size_t header_offset =
          buffer[position + 2] == 1 ? position + 3 : position + 4;
      if (header_offset < position + length) {
        uint8_t nal_type = buffer[header_offset] & 0x1f;
        if (nal_type == 7 && pending_slice) {
          Drain(decoder, output, &info);
          pending_slice = false;
        }
        decoder->DecodeFrame2(buffer.get() + position,
                              static_cast<int>(length), output, &info);
        if (nal_type == 1 || nal_type == 5) pending_slice = true;
      }
    }
    position += length;
  }
  Drain(decoder, output, &info);

  // Two explicit SPS/PPS transitions retain the full fuzz-byte range for
  // reference counts and IDs. Dimensions alone are bounded for throughput.
  const unsigned width_minus_one = data[6] & 3;
  const unsigned height_minus_one = data[7] & 3;
  for (unsigned stage = 0; stage < 2; ++stage) {
    uint8_t sps_id = static_cast<uint8_t>(data[0] + stage);
    uint8_t pps_id = static_cast<uint8_t>(data[1] + stage);
    uint8_t references = stage == 0 ? data[2] : data[3];
    Submit(decoder, MakeSps(sps_id, references, width_minus_one,
                            height_minus_one), output, &info);
    Submit(decoder, MakePps(pps_id, sps_id, data[4 + stage]),
           output, &info);
    Submit(decoder, MakeSlice(pps_id, stage == 0, stage),
           output, &info);
    Drain(decoder, output, &info);
  }

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}