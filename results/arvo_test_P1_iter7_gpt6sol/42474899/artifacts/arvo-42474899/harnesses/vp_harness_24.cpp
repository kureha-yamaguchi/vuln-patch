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

  void Put(unsigned bit) {
    if ((count & 7) == 0)
      bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((bit & 1) << (7 - (count & 7)));
    ++count;
  }

  void PutBits(unsigned value, unsigned width) {
    for (unsigned i = width; i != 0; --i)
      Put(value >> (i - 1));
  }

  void Ue(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n != 0; n >>= 1)
      ++width;
    for (unsigned i = 1; i < width; ++i)
      Put(0);
    PutBits(code, width);
  }

  void Trailing() {
    Put(1);
    while (count & 7)
      Put(0);
  }

  void AlignZero() {
    while (count & 7)
      Put(0);
  }
};

void AppendNal(std::vector<uint8_t>& stream, uint8_t header,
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

void AppendSps(std::vector<uint8_t>& stream, unsigned id,
               unsigned max_refs) {
  Bits b;
  b.PutBits(66, 8);  // Baseline profile.
  b.PutBits(0, 8);
  b.PutBits(30, 8);
  b.Ue(id);
  b.Ue(0);           // Four-bit frame numbers.
  b.Ue(0);           // pic_order_cnt_type.
  b.Ue(0);           // Four-bit POC values.
  b.Ue(max_refs);    // Deliberately retain the full fuzz-byte range.
  b.Put(0);          // gaps_in_frame_num_value_allowed_flag.
  b.Ue(0);           // Width: one macroblock.
  b.Ue(0);           // Height: one macroblock.
  b.Put(1);          // frame_mbs_only_flag.
  b.Put(1);          // direct_8x8_inference_flag.
  b.Put(0);          // No cropping.
  b.Put(0);          // No VUI.
  b.Trailing();
  AppendNal(stream, 0x67, b.bytes);
}

void AppendPps(std::vector<uint8_t>& stream, unsigned id) {
  Bits b;
  b.Ue(id);
  b.Ue(id);
  b.Put(0);          // CAVLC.
  b.Put(0);          // No bottom-field POC.
  b.Ue(0);           // One slice group.
  b.Ue(0);           // One default L0 reference.
  b.Ue(0);
  b.Put(0);          // No weighted prediction.
  b.PutBits(0, 2);
  b.Ue(0);           // Three zero signed QP offsets.
  b.Ue(0);
  b.Ue(0);
  b.Put(1);          // Deblocking syntax is present.
  b.Put(0);
  b.Put(0);
  b.Trailing();
  AppendNal(stream, 0x68, b.bytes);
}

void AppendIdr(std::vector<uint8_t>& stream, unsigned pps_id,
               const uint8_t* data, size_t size) {
  Bits b;
  b.Ue(0);           // first_mb_in_slice.
  b.Ue(2);           // I slice.
  b.Ue(pps_id);
  b.PutBits(0, 4);   // frame_num.
  b.Ue(0);           // idr_pic_id.
  b.PutBits(0, 4);   // pic_order_cnt_lsb.
  b.Put(0);          // no_output_of_prior_pics_flag.
  b.Put(0);          // long_term_reference_flag.
  b.Ue(0);           // slice_qp_delta = 0.
  b.Ue(1);           // Disable deblocking.
  b.Ue(25);          // One I_PCM macroblock.
  b.AlignZero();

  // I_PCM supplies a complete 16x16 4:2:0 picture without an encoder.
  for (size_t i = 0; i < 384; ++i)
    b.bytes.push_back(data[(i + 11) % size]);
  b.count += 384 * 8;
  b.Trailing();
  AppendNal(stream, 0x65, b.bytes);
}

void AppendP(std::vector<uint8_t>& stream, unsigned pps_id,
             unsigned frame, bool explicit_ref, unsigned ref_choice) {
  Bits b;
  b.Ue(0);           // first_mb_in_slice.
  b.Ue(0);           // P slice.
  b.Ue(pps_id);
  b.PutBits(frame & 15, 4);
  b.PutBits((frame * 2) & 15, 4);
  b.Put(explicit_ref ? 1 : 0);  // num_ref_idx_active_override_flag.
  if (explicit_ref)
    b.Ue(1);         // Two active L0 references.
  b.Put(0);          // No reference-list modification.
  b.Put(0);          // No adaptive reference marking.
  b.Ue(0);           // slice_qp_delta = 0.
  b.Ue(1);           // Disable deblocking.

  if (explicit_ref) {
    b.Ue(0);         // No skipped macroblocks.
    b.Ue(0);         // P_L0_16x16.
    b.Put(ref_choice & 1);  // Truncated code for the L0 reference.
    b.Ue(0);         // Zero horizontal motion-vector difference.
    b.Ue(0);         // Zero vertical motion-vector difference.
    b.Ue(0);         // No coded residual.
  } else {
    b.Ue(1);         // Skip the sole macroblock using the current L0 ref.
  }
  b.Trailing();
  AppendNal(stream, 0x41, b.bytes);
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL)
    return NULL;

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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  // First exercise the same-dimension shrink through access-unit completion
  // *inside* a multi-NAL DecodeFrame2 submission. In particular, the next
  // NAL makes CheckAndFinishLastPic finish the preceding picture. The seed's
  // bytes select five initial references, then one, with seven intervening
  // pictures; mutations can select the entire byte range for either count.
  const unsigned initial_refs = data[(size > 39) ? 39 : 0];
  const unsigned smaller_refs = data[(size > 2) ? 2 : size - 1];
  const unsigned pictures = 6 + data[(size > 8) ? 8 : 0] % 4;
  const bool explicit_ref = (data[(size > 8) ? 8 : 0] & 2) != 0;

  std::vector<uint8_t> sequence;
  AppendSps(sequence, 0, initial_refs);
  AppendPps(sequence, 0);
  AppendIdr(sequence, 0, data, size);
  for (unsigned i = 1; i <= pictures; ++i)
    AppendP(sequence, 0, i, explicit_ref, data[(i + 4) % size]);
  AppendSps(sequence, 1, smaller_refs);  // Still exactly 16x16.
  AppendPps(sequence, 1);
  AppendIdr(sequence, 1, data, size);
  AppendNal(sequence, 0x09, std::vector<uint8_t>(1, 0xf0));

  if (ISVCDecoder* decoder = NewDecoder()) {
    SBufferInfo info = {0};
    uint8_t* planes[3] = {NULL, NULL, NULL};
    decoder->DecodeFrame2(sequence.data(), static_cast<int>(sequence.size()),
                          planes, &info);
    decoder->DecodeFrame2(NULL, 0, planes, &info);
    DeleteDecoder(decoder);
  }

  // Preserve the reference target's exact PoC-to-API mapping on a fresh
  // decoder: unchanged Annex-B bytes, the same appended start code, and
  // DecodeFrameNoDelay on each start-code-delimited piece.
  ISVCDecoder* decoder = NewDecoder();
  if (decoder == NULL)
    return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, sizeof(terminator));

  SBufferInfo info = {0};
  uint8_t* planes[3] = {NULL, NULL, NULL};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; length < size && position + length + 3 < size + 4; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          ((p[2] == 0 && p[3] == 1) || p[2] == 1))
        break;
    }
    if (length == 0)
      break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(length), planes, &info);
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DeleteDecoder(decoder);
  return 0;
}