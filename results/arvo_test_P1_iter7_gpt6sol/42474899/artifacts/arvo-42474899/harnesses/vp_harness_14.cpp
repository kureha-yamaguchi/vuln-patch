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
  std::vector<uint8_t> bytes;
  unsigned used = 0;

  void bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - used));
    used = (used + 1) & 7u;
  }

  void fixed(unsigned value, unsigned count) {
    while (count) bit(value >> --count);
  }

  void ue(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    fixed(code, width);
  }

  void trailing() {
    bit(1);
    while (used) bit(0);
  }
};

std::vector<uint8_t> AnnexB(uint8_t header, const Bits& rbsp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return nal;
}

std::vector<uint8_t> Sps(unsigned id, unsigned width, unsigned height,
                         unsigned refs) {
  Bits b;
  b.fixed(66, 8);                 // Baseline profile.
  b.fixed(0, 8);
  b.fixed(30, 8);
  b.ue(id);
  b.ue(0);                       // Four-bit frame numbers.
  b.ue(0);                       // POC type 0.
  b.ue(0);                       // Four-bit POC values.
  b.ue(refs);
  b.bit(0);                      // No frame-number gaps.
  b.ue(width - 1);
  b.ue(height - 1);
  b.bit(1);                      // Frame coding.
  b.bit(1);                      // Direct 8x8 inference.
  b.bit(0);                      // No cropping.
  b.bit(0);                      // No VUI.
  b.trailing();
  return AnnexB(0x67, b);
}

std::vector<uint8_t> Pps(unsigned id, unsigned sps_id) {
  Bits b;
  b.ue(id);
  b.ue(sps_id);
  b.bit(0);                      // CAVLC.
  b.bit(0);
  b.ue(0);                       // One slice group.
  b.ue(0);                       // One active L0 reference.
  b.ue(0);
  b.bit(0);
  b.fixed(0, 2);
  b.ue(0);                       // Zero signed QP offsets.
  b.ue(0);
  b.ue(0);
  b.bit(0);
  b.bit(0);
  b.bit(0);
  b.trailing();
  return AnnexB(0x68, b);
}

std::vector<uint8_t> Idr(unsigned pps_id, unsigned idr_id,
                         unsigned macroblocks) {
  Bits b;
  b.ue(0);                       // First macroblock.
  b.ue(2);                       // I slice.
  b.ue(pps_id);
  b.fixed(0, 4);                 // frame_num.
  b.ue(idr_id);
  b.fixed(0, 4);                 // POC.
  b.bit(0);                      // IDR reference marking.
  b.bit(0);
  b.ue(0);                       // slice_qp_delta = 0.
  for (unsigned i = 0; i < macroblocks; ++i) {
    b.ue(3);                     // I_16x16, DC prediction, no AC.
    b.ue(0);                     // Chroma DC prediction.
    b.ue(0);                     // mb_qp_delta = 0.
    b.bit(1);                    // Empty luma-DC CAVLC block.
  }
  b.trailing();
  return AnnexB(0x65, b);
}

std::vector<uint8_t> Pskip(unsigned pps_id, unsigned macroblocks,
                           unsigned frame) {
  Bits b;
  b.ue(0);
  b.ue(0);                       // P slice.
  b.ue(pps_id);
  b.fixed(frame & 15u, 4);
  b.fixed((frame * 2) & 15u, 4);
  b.bit(0);                      // Default active-reference count.
  b.bit(0);                      // No reference-list modification.
  b.bit(0);                      // No adaptive reference marking.
  b.ue(0);                       // slice_qp_delta = 0.
  b.ue(macroblocks);             // Inter-coded skipped macroblocks.
  b.trailing();
  return AnnexB(0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal) {
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              planes, &info);
}

void ExploreResolutionThenShrink(const uint8_t* data, ISVCDecoder* decoder) {
  // These are field widths, not safety clamps: mutations can exercise every
  // encoded dimension and reference-count value in each carved field.
  const unsigned width0 = 1u + (data[8] & 7u);
  const unsigned height0 = 1u + (data[9] & 7u);
  const unsigned width1 = 1u + (data[10] & 7u);
  const unsigned height1 = 1u + (data[11] & 7u);
  const unsigned refs[3] = {
      4u + (data[4] & 15u),
      4u + (data[5] & 15u),
      1u + (data[6] & 15u)
  };

  for (unsigned sequence = 0; sequence < 3; ++sequence) {
    const unsigned width = sequence == 0 ? width0 : width1;
    const unsigned height = sequence == 0 ? height0 : height1;
    const unsigned sps_id = sequence * 8u + (data[16] & 7u);
    const unsigned pps_id = sequence * 8u + (data[15] & 7u);

    Submit(decoder, Sps(sps_id, width, height, refs[sequence]));
    Submit(decoder, Pps(pps_id, sps_id));
    Submit(decoder, Idr(pps_id, sequence, width * height));

    const unsigned pictures = 1u + (data[12 + sequence] & 3u);
    for (unsigned frame = 1; frame <= pictures; ++frame)
      Submit(decoder, Pskip(pps_id, width * height, frame));
  }
}

void ReplayReferenceMapping(const uint8_t* data, size_t size,
                            ISVCDecoder* decoder) {
  std::vector<uint8_t> buffer(data, data + size);
  buffer.insert(buffer.end(), {0, 0, 0, 1});

  size_t position = 0;
  while (position < size) {
    size_t length = 1;
    while (position + length < size) {
      const size_t at = position + length;
      if (buffer[at] == 0 && buffer[at + 1] == 0 &&
          (buffer[at + 2] == 1 ||
           (buffer[at + 2] == 0 && buffer[at + 3] == 1)))
        break;
      ++length;
    }
    if (length >= 4) {
      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info = {};
      decoder->DecodeFrameNoDelay(buffer.data() + position,
                                  static_cast<int>(length), planes, &info);
    }
    position += length;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 24 || size > 8192) return 0;

  // Exercise the resolution replacement followed by a same-resolution DPB
  // shrink before replaying the seed with the reference harness's NAL mapping.
  ISVCDecoder* variant = NULL;
  if (WelsCreateDecoder(&variant) == 0 && variant != NULL) {
    SDecodingParam params = {};
    params.eEcActiveIdc = ERROR_CON_DISABLE;
    params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (variant->Initialize(&params) == 0) {
      int level = static_cast<int>(WELS_LOG_QUIET);
      variant->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
      ExploreResolutionThenShrink(data, variant);
      variant->Uninitialize();
    }
    WelsDestroyDecoder(variant);
  }

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) == 0 && decoder != NULL) {
    SDecodingParam params = {};
    params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (decoder->Initialize(&params) == 0) {
      int level = static_cast<int>(WELS_LOG_QUIET);
      decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
      ReplayReferenceMapping(data, size, decoder);
      int end_of_stream = 1;
      decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
      decoder->Uninitialize();
    }
    WelsDestroyDecoder(decoder);
  }
  return 0;
}