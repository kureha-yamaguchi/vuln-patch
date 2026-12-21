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

  void Bit(unsigned value) {
    if (bits == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - bits));
    bits = (bits + 1) & 7u;
  }

  void Fixed(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i)
      Bit(value >> (i - 1));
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

  void Trailing() {
    Bit(1);
    while (bits) Bit(0);
  }

  void AlignWithZero() {
    while (bits) Bit(0);
  }

  void Byte(uint8_t value) {
    Fixed(value, 8);
  }
};

void Nal(std::vector<uint8_t>& stream, uint8_t header,
         const std::vector<uint8_t>& rbsp) {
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

void Sps(std::vector<uint8_t>& stream, unsigned id, unsigned refs) {
  BitWriter b;
  b.Fixed(66, 8);  // Baseline profile.
  b.Fixed(0, 8);
  b.Fixed(30, 8);
  b.Ue(id);
  b.Ue(4);          // Eight-bit frame_num.
  b.Ue(0);          // POC type 0.
  b.Ue(4);          // Eight-bit POC LSB.
  b.Ue(refs);
  b.Bit(0);         // No frame_num gaps.
  b.Ue(0);          // One macroblock wide.
  b.Ue(0);          // One macroblock high.
  b.Bit(1);         // Frame-only.
  b.Bit(1);         // Direct 8x8 inference.
  b.Bit(0);         // No cropping.
  b.Bit(0);         // No VUI.
  b.Trailing();
  Nal(stream, 0x67, b.bytes);
}

void Pps(std::vector<uint8_t>& stream, unsigned id) {
  BitWriter b;
  b.Ue(id);
  b.Ue(id);
  b.Bit(0);         // CAVLC, not CABAC.
  b.Bit(0);         // No picture-order field in slice header.
  b.Ue(0);          // One slice group.
  b.Ue(0);          // Default L0 reference count: one.
  b.Ue(0);          // Default L1 reference count: one.
  b.Bit(0);         // No weighted prediction.
  b.Fixed(0, 2);
  b.Se(0);
  b.Se(0);
  b.Se(0);
  b.Bit(1);         // Deblocking-filter syntax is present.
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  Nal(stream, 0x68, b.bytes);
}

void Idr(std::vector<uint8_t>& stream, const uint8_t* data, size_t size) {
  BitWriter b;
  b.Ue(0);          // first_mb_in_slice
  b.Ue(2);          // I slice
  b.Ue(0);          // PPS 0
  b.Fixed(0, 8);    // frame_num
  b.Ue(0);          // idr_pic_id
  b.Fixed(0, 8);    // POC LSB
  b.Bit(0);         // no_output_of_prior_pics_flag
  b.Bit(0);         // long_term_reference_flag
  b.Se(0);          // slice_qp_delta
  b.Ue(1);          // Disable deblocking.
  b.Ue(25);         // I_PCM macroblock.
  b.AlignWithZero();
  for (size_t i = 0; i < 384; ++i)
    b.Byte(data[i % size]);
  b.Trailing();
  Nal(stream, 0x65, b.bytes);
}

void PSlice(std::vector<uint8_t>& stream, unsigned pps, uint8_t frame_num,
            uint8_t poc, unsigned active_minus1, uint8_t reference_index,
            int motion_x, int motion_y) {
  BitWriter b;
  b.Ue(0);          // first_mb_in_slice
  b.Ue(0);          // P slice
  b.Ue(pps);
  b.Fixed(frame_num, 8);
  b.Fixed(poc, 8);
  b.Bit(1);         // Override active L0 reference count.
  b.Ue(active_minus1);
  b.Bit(0);         // No L0 list modification.
  b.Bit(0);         // No adaptive reference marking.
  b.Se(0);          // slice_qp_delta
  b.Ue(1);          // Disable deblocking.
  b.Ue(0);          // mb_skip_run: decode the macroblock.
  b.Ue(0);          // P_L0_16x16 inter macroblock.
  if (active_minus1 != 0) b.Ue(reference_index);
  b.Se(motion_x);
  b.Se(motion_y);
  b.Ue(0);          // No coded residual blocks.
  b.Trailing();
  Nal(stream, 0x41, b.bytes);
}

void DecodeReferenceMapping(ISVCDecoder* decoder, const uint8_t* data,
                            size_t size) {
  std::vector<uint8_t> buffer(data, data + size);
  buffer.push_back(0);
  buffer.push_back(0);
  buffer.push_back(0);
  buffer.push_back(1);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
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
      decoder->DecodeFrameNoDelay(buffer.data() + position,
                                  static_cast<int>(length), planes, &info);
    }
    position += length;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 16 || size > 65536) return 0;

  // The seed gives an initial capacity of two references and then one.
  // Both counts remain directly fuzz-controlled; unsupported counts are
  // left for the decoder to reject, rather than clamped by this harness.
  const unsigned initial_refs = static_cast<unsigned>(data[2]) + 1;
  const unsigned reduced_refs = static_cast<unsigned>(data[1]) + 1;
  const unsigned active_minus1 = static_cast<unsigned>(data[1]) + 1;

  std::vector<uint8_t> cavlc;
  Sps(cavlc, 0, initial_refs);
  Pps(cavlc, 0);
  Idr(cavlc, data, size);
  PSlice(cavlc, 0, 1, 2, 1, data[0],
         static_cast<int>(static_cast<int8_t>(data[0])), 0);
  PSlice(cavlc, 0, 2, 4, 1, data[1], 0,
         static_cast<int>(static_cast<int8_t>(data[1])));
  Sps(cavlc, 1, reduced_refs);
  Pps(cavlc, 1);
  PSlice(cavlc, 1, 3, 6, active_minus1, data[0], 0, 0);
  PSlice(cavlc, 1, data[3], data[4], active_minus1, data[1],
         static_cast<int>(static_cast<int8_t>(data[0])),
         static_cast<int>(static_cast<int8_t>(data[1])));
  Nal(cavlc, 0x09, std::vector<uint8_t>(1, 0x10));
  cavlc.insert(cavlc.end(), {0, 0, 0, 1});

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  int trace_level = static_cast<int>(WELS_LOG_QUIET);
  SDecodingParam parameters = {};
  parameters.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  parameters.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  // This is a separate public route through WelsDecodeBs, exercised with
  // fuzz-derived bytes before the original DecodeFrameNoDelay route.
  parameters.bParseOnly = true;
  if (decoder->Initialize(&parameters) == 0) {
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
    SParserBsInfo parsed = {};
    decoder->DecodeParser(cavlc.data(), static_cast<int>(cavlc.size()),
                          &parsed);

    std::vector<uint8_t> original(data, data + size);
    original.insert(original.end(), {0, 0, 0, 1});
    parsed = {};
    decoder->DecodeParser(original.data(), static_cast<int>(original.size()),
                          &parsed);
    decoder->Uninitialize();
  }

  parameters.bParseOnly = false;
  if (decoder->Initialize(&parameters) == 0) {
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info = {};
    decoder->DecodeFrameNoDelay(cavlc.data(), static_cast<int>(cavlc.size()),
                                planes, &info);
    decoder->Uninitialize();
  }

  // Restore fresh decoder history so the recorded PoC retains the reference
  // harness's unchanged per-NAL bytes-to-API mapping.
  if (decoder->Initialize(&parameters) == 0) {
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
    DecodeReferenceMapping(decoder, data, size);
    int end_of_stream = 1;
    decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
    decoder->Uninitialize();
  }

  WelsDestroyDecoder(decoder);
  return 0;
}