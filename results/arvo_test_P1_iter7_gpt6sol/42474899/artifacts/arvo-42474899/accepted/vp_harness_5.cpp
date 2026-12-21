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

#include <limits.h>
#include <vector>

namespace {

struct BitWriter {
  uint8_t bytes[64] = {};
  size_t bits = 0;

  void PutBit(unsigned value) {
    if (bits >= sizeof(bytes) * 8) return;
    if (value) bytes[bits / 8] |= static_cast<uint8_t>(0x80u >> (bits % 8));
    ++bits;
  }

  void PutUE(unsigned value) {
    const unsigned code = value + 1;
    unsigned leading = 0;
    for (unsigned n = code; n > 1; n >>= 1) ++leading;
    for (unsigned i = 0; i < leading; ++i) PutBit(0);
    for (int i = static_cast<int>(leading); i >= 0; --i)
      PutBit((code >> i) & 1);
  }

  void Finish() {
    PutBit(1);
    while (bits % 8) PutBit(0);
  }
};

std::vector<uint8_t> MakeNal(uint8_t header, const BitWriter& rbsp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (size_t i = 0; i < rbsp.bits / 8; ++i) {
    const uint8_t byte = rbsp.bytes[i];
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return nal;
}

std::vector<uint8_t> MakeSps(unsigned refs, unsigned width_mbs,
                             unsigned height_mbs) {
  BitWriter bits;
  const uint8_t prefix[] = {0, 0, 0, 1, 0x67, 0x42, 0, 0x1e};
  std::vector<uint8_t> nal(prefix, prefix + sizeof(prefix));

  bits.PutUE(0);                 // seq_parameter_set_id
  bits.PutUE(0);                 // log2_max_frame_num_minus4
  bits.PutUE(0);                 // pic_order_cnt_type
  bits.PutUE(0);                 // log2_max_pic_order_cnt_lsb_minus4
  bits.PutUE(refs);              // max_num_ref_frames: retain the fuzzed value
  bits.PutBit(0);                // gaps_in_frame_num_value_allowed_flag
  bits.PutUE(width_mbs - 1);
  bits.PutUE(height_mbs - 1);
  bits.PutBit(1);                // frame_mbs_only_flag
  bits.PutBit(1);                // direct_8x8_inference_flag
  bits.PutBit(0);                // frame_cropping_flag
  bits.PutBit(0);                // vui_parameters_present_flag
  bits.Finish();

  const std::vector<uint8_t> payload = MakeNal(0x67, bits);
  nal.insert(nal.end(), payload.begin() + 5, payload.end());
  return nal;
}

std::vector<uint8_t> MakePps() {
  BitWriter bits;
  bits.PutUE(0);                 // pic_parameter_set_id
  bits.PutUE(0);                 // seq_parameter_set_id
  bits.PutBit(0);                // entropy_coding_mode_flag
  bits.PutBit(0);                // bottom_field_pic_order_in_frame_present_flag
  bits.PutUE(0);                 // num_slice_groups_minus1
  bits.PutUE(0);                 // num_ref_idx_l0_default_active_minus1
  bits.PutUE(0);                 // num_ref_idx_l1_default_active_minus1
  bits.PutBit(0);                // weighted_pred_flag
  bits.PutBit(0);                // weighted_bipred_idc
  bits.PutBit(0);
  bits.PutUE(0);                 // pic_init_qp_minus26, signed zero
  bits.PutUE(0);                 // pic_init_qs_minus26, signed zero
  bits.PutUE(0);                 // chroma_qp_index_offset, signed zero
  bits.PutBit(1);                // deblocking_filter_control_present_flag
  bits.PutBit(0);                // constrained_intra_pred_flag
  bits.PutBit(0);                // redundant_pic_cnt_present_flag
  bits.Finish();
  return MakeNal(0x68, bits);
}

size_t StartCodeLength(const uint8_t* data, size_t size, size_t pos) {
  if (pos + 3 > size || data[pos] != 0 || data[pos + 1] != 0)
    return 0;
  if (data[pos + 2] == 1) return 3;
  if (pos + 4 <= size && data[pos + 2] == 0 && data[pos + 3] == 1)
    return 4;
  return 0;
}

ISVCDecoder* NewDecoder(SDecodingParam* params, int* log_level) {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;
  decoder->Initialize(params);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, log_level);
  return decoder;
}

void DeleteDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > static_cast<size_t>(INT_MAX) - 4) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  int log_level = static_cast<int>(WELS_LOG_QUIET);

  // Exercise a distinct public entry point on the original bytes before the
  // anchored calls. Keep its decoder separate so it cannot change the PoC's
  // reference-harness decode history.
  ISVCDecoder* probe = NewDecoder(&params, &log_level);
  if (probe != NULL) {
    uint8_t* output[3] = {NULL, NULL, NULL};
    int strides[3] = {0, 0, 0};
    int width = 0, height = 0;
    SBufferInfo info;
    memset(&info, 0, sizeof(info));

    if (size != 0) {
      probe->DecodeFrame(data, static_cast<int>(size), output, strides,
                         width, height);
      probe->DecodeFrame2(data, static_cast<int>(size), output, &info);
    }

    // Supply complete Annex-B parameter-set NALs with independently fuzzed
    // reference capacities. The first two retain the same dimensions, so a
    // capacity decrease can take the same-resolution queue-shrink route.
    if (size >= 14) {
      const unsigned width_mbs = 1u + (data[10] & 7u);
      const unsigned height_mbs = 1u + (data[12] & 7u);
      const unsigned refs[] = {
          static_cast<unsigned>(data[7] & 31u),
          static_cast<unsigned>(data[9] & 31u),
          static_cast<unsigned>(data[8] & 31u)};
      const std::vector<uint8_t> pps = MakePps();

      for (unsigned sequence = 0; sequence < 3; ++sequence) {
        const unsigned sequence_width =
            sequence == 2 ? 1u + (data[13] & 7u) : width_mbs;
        const std::vector<uint8_t> sps =
            MakeSps(refs[sequence], sequence_width, height_mbs);
        probe->DecodeFrame2(sps.data(), static_cast<int>(sps.size()),
                            output, &info);
        probe->DecodeFrame2(pps.data(), static_cast<int>(pps.size()),
                            output, &info);

        // Submit original, un-reencoded slice NALs as separate chunks. Do
        // not drain between submissions or between sequence changes.
        unsigned submitted = 0;
        for (size_t pos = 0; pos < size && submitted < 4;) {
          const size_t prefix = StartCodeLength(data, size, pos);
          if (prefix == 0) {
            ++pos;
            continue;
          }
          size_t end = pos + prefix;
          while (end < size && StartCodeLength(data, size, end) == 0) ++end;
          if (pos + prefix < end && end - pos >= 4 &&
              ((data[pos + prefix] & 31u) == 1 ||
               (data[pos + prefix] & 31u) == 5)) {
            probe->DecodeFrame2(data + pos, static_cast<int>(end - pos),
                                output, &info);
            ++submitted;
          }
          pos = end;
        }
      }
    }

    probe->DecodeFrame2(NULL, 0, output, &info);
    DeleteDecoder(probe);
  }

  // Anchor: preserve the reference harness's padded input and its
  // start-code-delimited DecodeFrameNoDelay submissions.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size != 0) memcpy(buffer.get(), data, size);
  const uint8_t trailing_start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, trailing_start_code, 4);

  ISVCDecoder* decoder = NewDecoder(&params, &log_level);
  if (decoder == NULL) return 0;

  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  size_t position = 0;
  while (position < size) {
    size_t slice_size = 0;
    for (; slice_size < size - position; ++slice_size) {
      const size_t at = position + slice_size;
      if (slice_size > 0 &&
          ((buffer[at] == 0 && buffer[at + 1] == 0 &&
            buffer[at + 2] == 0 && buffer[at + 3] == 1) ||
           (buffer[at] == 0 && buffer[at + 1] == 0 &&
            buffer[at + 2] == 1))) {
        break;
      }
    }
    if (slice_size == 0) break;
    if (slice_size >= 4) {
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(slice_size),
                                  output, &info);
    }
    position += slice_size;
  }

  int32_t end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DeleteDecoder(decoder);
  return 0;
}