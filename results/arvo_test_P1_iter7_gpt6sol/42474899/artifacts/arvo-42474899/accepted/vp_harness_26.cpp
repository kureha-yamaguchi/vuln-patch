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

  void PutBit(unsigned value) {
    if ((bits & 7) == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1) << (7 - (bits & 7)));
    ++bits;
  }

  void PutBits(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) PutBit(value >> (i - 1));
  }

  void PutUE(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) PutBit(0);
    PutBits(code, width);
  }
};

std::vector<uint8_t> MakeSps(unsigned references) {
  BitWriter b;
  b.PutBits(66, 8);  // Baseline profile.
  b.PutBits(0, 8);
  b.PutBits(30, 8);
  b.PutUE(0);        // seq_parameter_set_id
  b.PutUE(0);        // log2_max_frame_num_minus4
  b.PutUE(0);        // pic_order_cnt_type
  b.PutUE(0);        // log2_max_pic_order_cnt_lsb_minus4
  b.PutUE(references);
  b.PutBit(0);       // gaps_in_frame_num_value_allowed_flag
  b.PutUE(1);        // 32 pixels wide
  b.PutUE(1);        // 32 pixels high
  b.PutBit(1);       // frame_mbs_only_flag
  b.PutBit(1);       // direct_8x8_inference_flag
  b.PutBit(0);       // frame_cropping_flag
  b.PutBit(0);       // vui_parameters_present_flag
  b.PutBit(1);       // rbsp_stop_one_bit
  while (b.bits & 7) b.PutBit(0);

  std::vector<uint8_t> nal = {0, 0, 0, 1, 0x67};
  unsigned zeros = 0;
  for (uint8_t byte : b.bytes) {
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return nal;
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;

  SDecodingParam param = {};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void DeleteDecoder(ISVCDecoder* decoder) {
  if (decoder != NULL) {
    decoder->Uninitialize();
    WelsDestroyDecoder(decoder);
  }
}

void DecodeNal(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
               uint64_t timestamp) {
  if (nal.empty()) return;
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo output = {};
  output.uiInBsTimeStamp = timestamp;
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              planes, &output);
}

void ExerciseSameResolutionShrink(const uint8_t* data, size_t size) {
  ISVCEncoder* encoder = NULL;
  if (WelsCreateSVCEncoder(&encoder) != 0 || encoder == NULL) return;

  // Keep encoder configuration independent of fuzz bytes: the fuzzed
  // variables here are picture contents and the subsequent SPS ref count.
  SEncParamBase enc_param = {};
  enc_param.iUsageType = CAMERA_VIDEO_REAL_TIME;
  enc_param.iPicWidth = 32;
  enc_param.iPicHeight = 32;
  enc_param.iTargetBitrate = 200000;
  enc_param.fMaxFrameRate = 30.0f;
  if (encoder->Initialize(&enc_param) != 0) {
    WelsDestroySVCEncoder(encoder);
    return;
  }

  ISVCDecoder* decoder = NewDecoder();
  if (decoder != NULL) {
    const unsigned old_frames = 4 + (data[1] & 3);
    const std::vector<uint8_t> initial_sps = MakeSps(4);
    const std::vector<uint8_t> smaller_sps = MakeSps(data[0]);
    DecodeNal(decoder, initial_sps, 0);

    std::vector<uint8_t> pixels(32 * 32 * 3 / 2);
    for (unsigned frame = 0; frame < old_frames + 2; ++frame) {
      if (frame == old_frames) {
        // Same dimensions and SPS id; the entire uint8_t reference-count
        // range remains available to the fuzzer, including invalid counts.
        DecodeNal(decoder, smaller_sps, frame + 1);
        encoder->ForceIntraFrame(true);
      }

      for (size_t i = 0; i < pixels.size(); ++i)
        pixels[i] = data[(i + frame * 97) % size];

      SSourcePicture picture = {};
      picture.iColorFormat = videoFormatI420;
      picture.iPicWidth = 32;
      picture.iPicHeight = 32;
      picture.iStride[0] = 32;
      picture.iStride[1] = 16;
      picture.iStride[2] = 16;
      picture.pData[0] = pixels.data();
      picture.pData[1] = pixels.data() + 32 * 32;
      picture.pData[2] = pixels.data() + 32 * 32 + 16 * 16;

      SFrameBSInfo encoded = {};
      if (encoder->EncodeFrame(&picture, &encoded) != 0) continue;

      std::vector<uint8_t> access_unit;
      for (int layer_index = 0; layer_index < encoded.iLayerNum; ++layer_index) {
        const auto& layer = encoded.sLayerInfo[layer_index];
        const uint8_t* nal = layer.pBsBuf;
        if (nal == NULL || layer.pNalLengthInByte == NULL) continue;

        for (int n = 0; n < layer.iNalCount; ++n) {
          const int length = layer.pNalLengthInByte[n];
          if (length <= 0 || length > 32768) break;

          size_t header = 0;
          if (length >= 4 && nal[0] == 0 && nal[1] == 0 &&
              nal[2] == 0 && nal[3] == 1)
            header = 4;
          else if (length >= 3 && nal[0] == 0 && nal[1] == 0 &&
                   nal[2] == 1)
            header = 3;

          // Use the generated PPS and pictures, but not an encoder SPS
          // that would undo either explicitly supplied reference count.
          if (header < static_cast<size_t>(length) &&
              (nal[header] & 0x1f) != 7)
            access_unit.insert(access_unit.end(), nal, nal + length);
          nal += length;
        }
      }
      DecodeNal(decoder, access_unit, frame + 1);
    }
    DeleteDecoder(decoder);
  }

  encoder->Uninitialize();
  WelsDestroySVCEncoder(encoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (data == NULL || size < 2 || size > 65536) return 0;

  // This route does real encoder-to-decoder work before the anchored call.
  // Only its fixed, small encoder configuration is used; arbitrary fuzz
  // bytes cannot configure encoder layers.
  ExerciseSameResolutionShrink(data, size);

  // Preserve the reference target's bytes-to-API mapping for the recorded
  // Annex-B PoC, including its appended start code and NAL splitting.
  ISVCDecoder* decoder = NewDecoder();
  if (decoder == NULL) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, sizeof(start_code));

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo output = {};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; length < size - position; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(length), planes, &output);
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DeleteDecoder(decoder);
  return 0;
}