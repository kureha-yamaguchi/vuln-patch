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
  unsigned count = 0;

  void Bit(unsigned value) {
    if ((count & 7) == 0) bytes.push_back(0);
    if (value & 1) bytes.back() |= static_cast<uint8_t>(1u << (7 - (count & 7)));
    ++count;
  }

  void Fixed(unsigned value, unsigned width) {
    while (width) Bit((value >> --width) & 1);
  }

  void Ue(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned width = 0;
    for (uint32_t n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Fixed(code, width);
  }

  void Se(int value) {
    Ue(value <= 0 ? static_cast<uint32_t>(-2 * value)
                  : static_cast<uint32_t>(2 * value - 1));
  }

  void AlignZero() {
    while (count & 7) Bit(0);
  }

  void Byte(uint8_t value) {
    Fixed(value, 8);
  }

  void Finish() {
    Bit(1);
    AlignZero();
  }
};

void Nal(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
         uint8_t header, const Bits& rbsp) {
  starts.push_back(stream.size());
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);
  stream.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      stream.push_back(3);
      zeros = 0;
    }
    stream.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void Sps(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
         unsigned id, uint32_t references) {
  Bits b;
  b.Byte(77);                   // Main profile: CAVLC B slices are permitted.
  b.Byte(0);
  b.Byte(30);
  b.Ue(id);
  b.Ue(0);                      // Four-bit frame numbers.
  b.Ue(0);                      // POC type 0.
  b.Ue(0);                      // Four-bit POC LSB.
  b.Ue(references);             // Deliberately not clamped to valid SPS values.
  b.Bit(0);                     // No frame-number gaps.
  b.Ue(0);                      // One macroblock wide.
  b.Ue(0);                      // One macroblock high.
  b.Bit(1);                     // Frame coding.
  b.Bit(1);                     // Direct 8x8 inference.
  b.Bit(0);                     // No cropping.
  b.Bit(0);                     // No VUI.
  b.Finish();
  Nal(stream, starts, 0x67, b);
}

void Pps(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
         unsigned id) {
  Bits b;
  b.Ue(id);
  b.Ue(id);
  b.Bit(0);                     // entropy_coding_mode_flag: CAVLC.
  b.Bit(0);                     // No bottom-field POC.
  b.Ue(0);                      // One slice group.
  b.Ue(0);                      // One default L0 reference.
  b.Ue(0);                      // One default L1 reference.
  b.Bit(0);                     // No weighted P prediction.
  b.Fixed(0, 2);                // No weighted B prediction.
  b.Se(0);
  b.Se(0);
  b.Se(0);
  b.Bit(0);                     // No deblocking-filter header fields.
  b.Bit(0);
  b.Bit(0);                     // No redundant-picture count.
  b.Finish();
  Nal(stream, starts, 0x68, b);
}

void Idr(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
         unsigned pps, const uint8_t* data, size_t size) {
  Bits b;
  b.Ue(0);
  b.Ue(2);                      // I slice.
  b.Ue(pps);
  b.Fixed(0, 4);                // frame_num.
  b.Ue(0);                      // idr_pic_id.
  b.Fixed(0, 4);                // POC LSB.
  b.Bit(0);                     // no_output_of_prior_pics_flag.
  b.Bit(0);                     // long_term_reference_flag.
  b.Se(0);                      // slice_qp_delta.
  b.Ue(25);                     // I_PCM macroblock.
  b.AlignZero();
  for (size_t i = 0; i < 384; ++i) b.Byte(data[i % size]);
  b.Finish();
  Nal(stream, starts, 0x65, b);
}

void PPicture(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
              unsigned pps) {
  Bits b;
  b.Ue(0);
  b.Ue(0);                      // P slice.
  b.Ue(pps);
  b.Fixed(1, 4);                // frame_num.
  b.Fixed(4, 4);                // POC LSB.
  b.Bit(0);                     // Use PPS reference count.
  b.Bit(0);                     // No L0 reordering.
  b.Bit(0);                     // No adaptive reference marking.
  b.Se(0);
  b.Ue(1);                      // Skip the sole macroblock.
  b.Finish();
  Nal(stream, starts, 0x41, b);
}

void BPicture(std::vector<uint8_t>& stream, std::vector<size_t>& starts,
              unsigned pps, const uint8_t* data) {
  Bits b;
  b.Ue(0);
  b.Ue(1);                      // B slice.
  b.Ue(pps);
  b.Fixed(2, 4);                // Nonreference frame number.
  b.Fixed((2u + data[0]) & 15u, 4);
  b.Bit(1 ^ (data[4] & 1));     // direct_spatial_mv_pred_flag.
  b.Bit(1);                     // Explicit active-reference counts.
  b.Ue(data[0]);                // Full byte range for L0 count minus one.
  b.Ue(data[1]);                // Full byte range for L1 count minus one.
  b.Bit(0);                     // No L0 reordering.
  b.Bit(0);                     // No L1 reordering.
  b.Se(0);
  b.Ue(0);                      // No skipped macroblocks.
  b.Ue(1);                      // Inter-coded B_L0_16x16 macroblock.
  if (data[0] == 1) {
    b.Bit(1 ^ (data[2] & 1));   // Truncated Exp-Golomb for two references.
  } else if (data[0] > 1) {
    b.Ue(data[2]);              // Full range of L0 reference indices.
  }
  b.Se(static_cast<int8_t>(data[0]));
  b.Se(static_cast<int8_t>(data[1]));
  b.Ue(0);                      // No residual coefficients.
  b.Finish();
  Nal(stream, starts, 0x01, b);
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&decoder);
  if (!decoder) return NULL;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void DestroyDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void ExerciseBSliceAndDrain(const uint8_t* data, size_t size) {
  std::vector<uint8_t> stream;
  std::vector<size_t> starts;
  stream.reserve(1100);
  starts.reserve(10);

  Sps(stream, starts, 15, 4u + data[1]);
  Pps(stream, starts, 15);
  Idr(stream, starts, 15, data, size);
  PPicture(stream, starts, 15);
  BPicture(stream, starts, 15, data);

  // A same-resolution SPS transition requests a smaller picture queue for
  // the seed, after B-slice references have populated decoder history.
  Sps(stream, starts, 14, 1u + data[2]);
  Pps(stream, starts, 14);
  Idr(stream, starts, 14, data, size);
  PPicture(stream, starts, 14);
  BPicture(stream, starts, 14, data);
  starts.push_back(stream.size());

  ISVCDecoder* decoder = NewDecoder();
  if (!decoder) return;

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  for (size_t i = 0; i + 1 < starts.size(); ++i) {
    info.uiInBsTimeStamp = static_cast<unsigned long long>(i + 1);
    decoder->DecodeFrame2(stream.data() + starts[i],
                          static_cast<int>(starts[i + 1] - starts[i]),
                          planes, &info);
    if (i == 4 || i == 9) {
      // Complete the pending B access unit, then use the separate public
      // display-drain entry point while its decoded picture is available.
      decoder->DecodeFrame2(NULL, 0, planes, &info);
      decoder->FlushFrame(planes, &info);
    }
  }
  DestroyDecoder(decoder);
}

void ReplayOriginalMapping(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = NewDecoder();
  if (!decoder) return;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, 4);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  // Preserve the reference target's Annex-B, per-NAL DecodeFrameNoDelay
  // mapping. The appended start code is a delimiter, not fuzz data.
  for (size_t pos = 0; pos < size;) {
    size_t length = 0;
    while (pos + length < size) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length &&
          p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1))) {
        break;
      }
      ++length;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                  static_cast<int>(length), planes, &info);
    }
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DestroyDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 5 || size > 65536) return 0;

  // The B-slice and FlushFrame route runs before the seeded input can reach
  // the already-known crash in the unchanged reference mapping.
  ExerciseBSliceAndDrain(data, size);
  ReplayOriginalMapping(data, size);
  return 0;
}