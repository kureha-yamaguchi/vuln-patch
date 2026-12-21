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

struct BitReader {
  const std::vector<uint8_t>& bytes;
  size_t bit = 0;

  bool ReadBit(unsigned& value) {
    if (bit >= bytes.size() * 8) return false;
    value = (bytes[bit / 8] >> (7 - bit % 8)) & 1u;
    ++bit;
    return true;
  }

  bool ReadUE(unsigned& value) {
    unsigned zeros = 0;
    unsigned b;
    while (ReadBit(b) && !b) {
      if (++zeros > 24) return false;
    }
    if (bit > bytes.size() * 8 || !b) return false;
    value = 1u << zeros;
    for (unsigned i = 0; i < zeros; ++i) {
      if (!ReadBit(b)) return false;
      value |= b << (zeros - i - 1);
    }
    --value;
    return true;
  }
};

struct BitWriter {
  std::vector<uint8_t> bytes;
  size_t bit = 0;

  void PutBit(unsigned value) {
    if (bit % 8 == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - bit % 8));
    ++bit;
  }

  void PutUE(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) PutBit(0);
    for (unsigned i = width; i; --i) PutBit(code >> (i - 1));
  }
};

// Preserve the encoder's SPS except for max_num_ref_frames. The encoder is
// deliberately configured with fixed, small dimensions; only the decoder's
// requested reference capacity is varied.
std::vector<uint8_t> ChangeSpsRefs(const uint8_t* nal, size_t length,
                                   unsigned refs) {
  std::vector<uint8_t> original(nal, nal + length);
  size_t prefix = 0;
  if (length >= 4 && nal[0] == 0 && nal[1] == 0 &&
      nal[2] == 0 && nal[3] == 1) {
    prefix = 4;
  } else if (length >= 3 && nal[0] == 0 && nal[1] == 0 && nal[2] == 1) {
    prefix = 3;
  }
  if (!prefix || prefix + 4 >= length ||
      (nal[prefix] & 31) != 7) return original;

  std::vector<uint8_t> rbsp;
  unsigned zeros = 0;
  for (size_t i = prefix + 1; i < length; ++i) {
    const uint8_t b = nal[i];
    if (zeros >= 2 && b == 3) {
      zeros = 0;
      continue;
    }
    rbsp.push_back(b);
    zeros = b == 0 ? zeros + 1 : 0;
  }
  if (rbsp.size() < 4 || rbsp[0] != 66 || rbsp.back() == 0)
    return original;

  BitReader reader{rbsp};
  reader.bit = 24;  // profile_idc, constraint flags, level_idc
  unsigned id, log_frame_num, poc_type, ignored;
  if (!reader.ReadUE(id) || !reader.ReadUE(log_frame_num) ||
      !reader.ReadUE(poc_type)) return original;
  if (poc_type == 0) {
    if (!reader.ReadUE(ignored)) return original;
  } else if (poc_type == 1) {
    // The fixed encoder configuration uses POC type 0. Do not reinterpret
    // another SPS syntax as a reference-count field.
    return original;
  } else {
    return original;
  }

  const size_t field_begin = reader.bit;
  if (!reader.ReadUE(ignored)) return original;
  const size_t field_end = reader.bit;

  size_t meaningful_bits = rbsp.size() * 8;
  while (meaningful_bits && !(rbsp[(meaningful_bits - 1) / 8] &
          (1u << (7 - (meaningful_bits - 1) % 8)))) {
    --meaningful_bits;
  }
  if (meaningful_bits < field_end) return original;

  BitWriter writer;
  for (size_t i = 0; i < field_begin; ++i)
    writer.PutBit((rbsp[i / 8] >> (7 - i % 8)) & 1u);
  writer.PutUE(refs);
  for (size_t i = field_end; i < meaningful_bits; ++i)
    writer.PutBit((rbsp[i / 8] >> (7 - i % 8)) & 1u);

  std::vector<uint8_t> result(nal, nal + prefix + 1);
  zeros = 0;
  for (uint8_t b : writer.bytes) {
    if (zeros >= 2 && b <= 3) {
      result.push_back(3);
      zeros = 0;
    }
    result.push_back(b);
    zeros = b == 0 ? zeros + 1 : 0;
  }
  return result;
}

void DecodeEncodedFrame(ISVCDecoder* decoder, const SFrameBSInfo& frame,
                        unsigned refs, SBufferInfo* output,
                        uint8_t* planes[3]) {
  std::vector<uint8_t> annexb;
  for (int layer = 0; layer < frame.iLayerNum && layer < 4; ++layer) {
    const SLayerBSInfo& info = frame.sLayerInfo[layer];
    if (!info.pBsBuf || !info.pNalLengthInByte) continue;

    size_t offset = 0;
    for (int n = 0; n < info.iNalCount && n < 128; ++n) {
      const int length = info.pNalLengthInByte[n];
      if (length <= 0 || length > 65536 ||
          offset + static_cast<size_t>(length) > 262144) break;
      const uint8_t* nal = info.pBsBuf + offset;
      std::vector<uint8_t> selected =
          ChangeSpsRefs(nal, static_cast<size_t>(length), refs);
      annexb.insert(annexb.end(), selected.begin(), selected.end());
      offset += static_cast<size_t>(length);
    }
  }
  if (!annexb.empty())
    decoder->DecodeFrameNoDelay(annexb.data(),
                                static_cast<int>(annexb.size()),
                                planes, output);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!data || size == 0 || size > 4096) return 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) return 0;

  SDecodingParam dec_param = {0};
  dec_param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  dec_param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&dec_param) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }
  int trace_level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);

  SBufferInfo output = {0};
  uint8_t* planes[3] = {NULL, NULL, NULL};

  // Encode only a fixed, single-layer 32x32 I420 stream. Fuzz bytes affect
  // picture contents and the subsequent SPS reference count, never encoder
  // dimensions or layer configuration.
  ISVCEncoder* encoder = NULL;
  if (WelsCreateSVCEncoder(&encoder) == 0 && encoder) {
    SEncParamBase enc_param = {0};
    enc_param.iUsageType = CAMERA_VIDEO_REAL_TIME;
    enc_param.iPicWidth = 32;
    enc_param.iPicHeight = 32;
    enc_param.iTargetBitrate = 96000;
    enc_param.fMaxFrameRate = 30.0f;

    if (encoder->Initialize(&enc_param) == 0) {
      uint8_t pixels[32 * 32 * 3 / 2];
      SSourcePicture source = {0};
      source.iColorFormat = videoFormatI420;
      source.iPicWidth = 32;
      source.iPicHeight = 32;
      source.iStride[0] = 32;
      source.iStride[1] = source.iStride[2] = 16;
      source.pData[0] = pixels;
      source.pData[1] = pixels + 32 * 32;
      source.pData[2] = pixels + 32 * 32 + 16 * 16;

      const unsigned old_refs = 3;
      const unsigned new_refs = data[0];  // Entire encoded byte range.
      const unsigned history = 6 + (size > 1 ? (data[1] & 7u) : 0u);

      for (unsigned frame_number = 0; frame_number <= history; ++frame_number) {
        if (frame_number == history) encoder->ForceIntraFrame(true);
        for (size_t i = 0; i < sizeof(pixels); ++i)
          pixels[i] = static_cast<uint8_t>(
              data[(i + frame_number * 71u) % size] ^
              static_cast<uint8_t>(frame_number * 17u));
        source.uiTimeStamp = frame_number * 34u;

        SFrameBSInfo encoded = {0};
        if (encoder->EncodeFrame(&source, &encoded) != 0) break;
        DecodeEncodedFrame(decoder, encoded,
                           frame_number == history ? new_refs : old_refs,
                           &output, planes);
      }
      encoder->Uninitialize();
    }
    WelsDestroySVCEncoder(encoder);
  }

  // Keep the recorded PoC's original bytes-to-API mapping: Annex-B NAL
  // chunks are passed unchanged to DecodeFrameNoDelay.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, sizeof(terminator));

  for (size_t pos = 0; pos < size;) {
    size_t length = 0;
    for (; length < size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                  static_cast<int>(length),
                                  planes, &output);
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}