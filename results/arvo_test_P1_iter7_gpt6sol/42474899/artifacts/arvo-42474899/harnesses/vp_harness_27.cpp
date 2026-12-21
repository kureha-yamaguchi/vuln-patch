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

namespace {

struct BitWriter {
  uint8_t bytes[64] = {};
  size_t bits = 0;

  void Bit(unsigned value) {
    if (bits < sizeof(bytes) * 8) {
      bytes[bits / 8] |= static_cast<uint8_t>((value & 1u) << (7 - bits % 8));
      ++bits;
    }
  }

  void Bits(unsigned value, unsigned count) {
    while (count != 0) Bit(value >> --count);
  }

  void UE(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Bits(code, width);
  }

  void Finish() {
    Bit(1);
    while (bits % 8) Bit(0);
  }

  size_t Size() const { return bits / 8; }
};

size_t StartCodeLength(const uint8_t* data, size_t size, size_t pos) {
  if (pos + 3 > size || data[pos] || data[pos + 1]) return 0;
  if (data[pos + 2] == 1) return 3;
  if (pos + 4 <= size && data[pos + 2] == 0 && data[pos + 3] == 1)
    return 4;
  return 0;
}

// Append a generated RBSP as an Annex-B NAL, inserting emulation-prevention
// bytes only in the generated payload. The original input is never rewritten.
size_t AppendNal(uint8_t* dst, size_t pos, uint8_t header,
                 const BitWriter& rbsp) {
  dst[pos++] = 0;
  dst[pos++] = 0;
  dst[pos++] = 0;
  dst[pos++] = 1;
  dst[pos++] = header;
  unsigned zeros = 0;
  for (size_t i = 0; i < rbsp.Size(); ++i) {
    const uint8_t b = rbsp.bytes[i];
    if (zeros >= 2 && b <= 3) {
      dst[pos++] = 3;
      zeros = 0;
    }
    dst[pos++] = b;
    zeros = b == 0 ? zeros + 1 : 0;
  }
  return pos;
}

BitWriter MakeSps(unsigned refs, unsigned width_minus_one,
                  unsigned height_minus_one) {
  BitWriter b;
  b.Bits(66, 8);  // Baseline profile.
  b.Bits(0, 8);
  b.Bits(30, 8);
  b.UE(0);        // seq_parameter_set_id
  b.UE(0);        // log2_max_frame_num_minus4
  b.UE(0);        // pic_order_cnt_type
  b.UE(0);        // log2_max_pic_order_cnt_lsb_minus4
  b.UE(refs);     // max_num_ref_frames: retain the carved field's full range.
  b.Bit(0);       // gaps_in_frame_num_value_allowed_flag
  b.UE(width_minus_one);
  b.UE(height_minus_one);
  b.Bit(1);       // frame_mbs_only_flag
  b.Bit(1);       // direct_8x8_inference_flag
  b.Bit(0);       // frame_cropping_flag
  b.Bit(0);       // vui_parameters_present_flag
  b.Finish();
  return b;
}

BitWriter MakePps() {
  BitWriter b;
  b.UE(0); b.UE(0);  // PPS and SPS IDs.
  b.Bit(0); b.Bit(0);
  b.UE(0);           // One slice group.
  b.UE(0); b.UE(0);
  b.Bit(0); b.Bits(0, 2);
  b.UE(0); b.UE(0); b.UE(0);  // Three signed zero offsets.
  b.Bit(1); b.Bit(0); b.Bit(0);
  b.Finish();
  return b;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!data || size < 8 || size > 8192) return 0;

  // Identify complete, unmodified Annex-B NALs. In particular, the prefix
  // stops before the seed's later SPS change and picture-queue shrink.
  size_t first_slice = size;
  size_t slice_end = size;
  size_t prefix_end = size;
  bool saw_slice = false;
  for (size_t i = 0; i + 4 <= size; ++i) {
    const size_t sc = StartCodeLength(data, size, i);
    if (!sc || i + sc >= size) continue;
    const unsigned type = data[i + sc] & 31u;
    if ((type == 1 || type == 5) && first_slice == size)
      first_slice = i;
    if (saw_slice && type == 7 && prefix_end == size)
      prefix_end = i;
    if (type == 1 || type == 5) saw_slice = true;
  }
  if (first_slice < size) {
    for (size_t i = first_slice + StartCodeLength(data, size, first_slice);
         i + 3 <= size; ++i) {
      if (StartCodeLength(data, size, i)) {
        slice_end = i;
        break;
      }
    }
  }

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  // Complete an earlier access unit through DecodeFrame2's explicit-drain
  // path, rather than DecodeFrameNoDelay. Keep the later SPS transition out
  // of this prelude so the complete seed remains the anchored submission.
  if (prefix_end < size && prefix_end > first_slice) {
    decoder->DecodeFrame2(data, static_cast<int>(prefix_end), planes, &info);
    int eos = 1;
    decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
    decoder->DecodeFrame2(NULL, 0, planes, &info);
  }

  // Anchor: pass the original bytes and original length without translation.
  decoder->DecodeFrame2(data, static_cast<int>(size), planes, &info);

  // On builds that survive the anchor, exercise further queue replacements.
  // These are separate Annex-B submissions with fuzz-controlled SPS
  // reference counts and dimensions, followed by a raw slice from the input.
  if (first_slice < size && slice_end > first_slice) {
    const BitWriter pps = MakePps();
    for (unsigned round = 0; round < 2; ++round) {
      const size_t base = (round * 3) % size;
      const unsigned refs = data[base];
      const unsigned width_minus_one = data[(base + 1) % size] & 15u;
      const unsigned height_minus_one = data[(base + 2) % size] & 15u;
      const BitWriter sps =
          MakeSps(refs, width_minus_one, height_minus_one);

      std::unique_ptr<uint8_t[]> chunk(new uint8_t[size + 160]);
      size_t n = 0;
      n = AppendNal(chunk.get(), n, 0x67, sps);
      n = AppendNal(chunk.get(), n, 0x68, pps);
      memcpy(chunk.get() + n, data + first_slice, slice_end - first_slice);
      n += slice_end - first_slice;
      const uint8_t aud[] = {0, 0, 0, 1, 0x09, 0xf0};
      memcpy(chunk.get() + n, aud, sizeof(aud));
      n += sizeof(aud);

      decoder->DecodeFrame2(chunk.get(), static_cast<int>(n), planes, &info);
    }
  }

  decoder->DecodeFrame2(NULL, 0, planes, &info);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}