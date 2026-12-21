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
  void Bit(unsigned value) {
    if (bits_ == 0) bytes_.push_back(0);
    bytes_.back() |= static_cast<uint8_t>((value & 1u) << (7 - bits_));
    bits_ = (bits_ + 1) & 7;
  }

  void Fixed(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void Ue(uint32_t value) {
    uint64_t code = static_cast<uint64_t>(value) + 1;
    unsigned length = 0;
    for (uint64_t n = code; n; n >>= 1) ++length;
    for (unsigned i = 1; i < length; ++i) Bit(0);
    for (unsigned i = length; i != 0; --i) Bit(code >> (i - 1));
  }

  void SeZero() { Ue(0); }

  void ByteAlignZero() {
    while (bits_ != 0) Bit(0);
  }

  void Byte(uint8_t value) {
    ByteAlignZero();
    bytes_.push_back(value);
  }

  void Trailing() {
    Bit(1);
    ByteAlignZero();
  }

  const std::vector<uint8_t>& Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned bits_ = 0;
};

void AddNal(std::vector<std::vector<uint8_t>>& nals, uint8_t header,
            const Bits& rbsp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.Bytes()) {
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  nals.push_back(nal);
}

void AddSps(std::vector<std::vector<uint8_t>>& nals,
            unsigned id, uint32_t references) {
  Bits b;
  b.Fixed(77, 8);   // Main profile.
  b.Fixed(0, 8);
  b.Fixed(30, 8);
  b.Ue(id);
  b.Ue(0);          // Four-bit frame_num.
  b.Ue(0);          // POC type 0.
  b.Ue(4);          // Eight-bit pic_order_cnt_lsb.
  b.Ue(references); // Preserve the entire fuzzed reference-count value.
  b.Bit(0);         // No frame_num gaps.
  b.Ue(0);          // One macroblock wide.
  b.Ue(0);          // One macroblock high.
  b.Bit(1);         // Frame pictures.
  b.Bit(1);         // direct_8x8_inference_flag.
  b.Bit(0);         // No cropping.
  b.Bit(0);         // No VUI.
  b.Trailing();
  AddNal(nals, 0x67, b);
}

void AddPps(std::vector<std::vector<uint8_t>>& nals, unsigned id) {
  Bits b;
  b.Ue(id);
  b.Ue(id);
  b.Bit(0);         // CAVLC, not CABAC.
  b.Bit(0);
  b.Ue(0);          // One slice group.
  b.Ue(0);          // One default L0 reference.
  b.Ue(0);          // One default L1 reference.
  b.Bit(0);
  b.Fixed(0, 2);
  b.SeZero();
  b.SeZero();
  b.SeZero();
  b.Bit(1);         // Deblocking-filter syntax is present.
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  AddNal(nals, 0x68, b);
}

void SliceHeader(Bits& b, unsigned type, unsigned pps,
                 unsigned frame_num, unsigned poc, bool idr,
                 bool reference, bool override_refs,
                 uint32_t active_l0_minus1, uint32_t active_l1_minus1) {
  b.Ue(0);          // first_mb_in_slice
  b.Ue(type);       // 2: I, 0: P, 1: B.
  b.Ue(pps);
  b.Fixed(frame_num, 4);
  if (idr) b.Ue(0);
  b.Fixed(poc, 8);

  if (type == 1) b.Bit(1); // direct_spatial_mv_pred_flag
  if (type == 0 || type == 1) {
    b.Bit(override_refs);
    if (override_refs) {
      b.Ue(active_l0_minus1);
      if (type == 1) b.Ue(active_l1_minus1);
    }
    b.Bit(0);       // No L0 reference-list reordering.
    if (type == 1) b.Bit(0);
  }

  if (idr) {
    b.Bit(0);       // no_output_of_prior_pics_flag
    b.Bit(0);       // long_term_reference_flag
  } else if (reference) {
    b.Bit(0);       // adaptive_ref_pic_marking_mode_flag
  }

  b.SeZero();       // slice_qp_delta
  b.Ue(1);          // Disable deblocking; no further filter fields.
}

void AddIdr(std::vector<std::vector<uint8_t>>& nals, unsigned pps,
            uint8_t sample) {
  Bits b;
  SliceHeader(b, 2, pps, 0, 0, true, true, false, 0, 0);
  b.Ue(25);         // I_PCM: a complete, independently decodable MB.
  b.ByteAlignZero();
  for (unsigned i = 0; i < 384; ++i) b.Byte(sample);
  b.Trailing();
  AddNal(nals, 0x65, b);
}

void AddP(std::vector<std::vector<uint8_t>>& nals, unsigned pps,
          unsigned frame_num, unsigned poc) {
  Bits b;
  SliceHeader(b, 0, pps, frame_num, poc, false, true, false, 0, 0);
  b.Ue(1);          // P-skip the sole macroblock, using an IDR reference.
  b.Trailing();
  AddNal(nals, 0x41, b);
}

void AddB(std::vector<std::vector<uint8_t>>& nals, unsigned pps,
          unsigned frame_num, unsigned poc, uint32_t mb_type,
          bool override_refs, uint32_t active_l0_minus1,
          uint32_t active_l1_minus1, uint32_t ref_l0, uint32_t ref_l1) {
  Bits b;
  SliceHeader(b, 1, pps, frame_num, poc, false, false, override_refs,
              active_l0_minus1, active_l1_minus1);
  b.Ue(0);          // mb_skip_run: enter the CAVLC B-MB parser.
  b.Ue(mb_type);
  if (mb_type >= 1 && mb_type <= 3) {
    // B_L0_16x16, B_L1_16x16, or B_Bi_16x16.
    if ((mb_type == 1 || mb_type == 3) && active_l0_minus1)
      b.Ue(ref_l0);
    if ((mb_type == 2 || mb_type == 3) && active_l1_minus1)
      b.Ue(ref_l1);
    if (mb_type == 1 || mb_type == 3) {
      b.SeZero();
      b.SeZero();
    }
    if (mb_type == 2 || mb_type == 3) {
      b.SeZero();
      b.SeZero();
    }
    b.Ue(0);        // No coded residual.
  }
  b.Trailing();
  AddNal(nals, 0x01, b);
}

void InitDecoder(ISVCDecoder* decoder) {
  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 8192) return 0;

  auto field = [data, size](size_t index) -> uint8_t {
    return index < size ? data[index] : 0;
  };

  // First exercise an independently constructed Main-profile, CAVLC B-slice
  // route. The first B slice has valid, fixed reference syntax so the recorded
  // PoC also reaches it; the subsequent sequence transition and B slice expose
  // the full fuzzed reference counts, indices, MB type, and POCs.
  std::vector<std::vector<uint8_t>> nals;
  AddSps(nals, 0, 2);
  AddPps(nals, 0);
  AddIdr(nals, 0, field(11));
  AddP(nals, 0, 1, 4);
  AddB(nals, 0, 1, 2, 1, false, 0, 0, 0, 0);

  AddSps(nals, 1, field(0));
  AddPps(nals, 1);
  AddIdr(nals, 1, field(12));
  AddP(nals, 1, 1, field(5));
  AddB(nals, 1, 1, field(6), field(1), true,
       field(2), field(3), field(8), field(9));

  ISVCDecoder* variant = NULL;
  WelsCreateDecoder(&variant);
  if (variant != NULL) {
    InitDecoder(variant);
    uint8_t* pictures[3] = {NULL, NULL, NULL};
    SBufferInfo info = {0};
    for (const auto& nal : nals) {
      variant->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                                  pictures, &info);
    }
    variant->Uninitialize();
    WelsDestroyDecoder(variant);
  }

  // Keep the reference target's exact bytes-to-API mapping on a fresh decoder:
  // original bytes, unchanged NAL boundaries, and its four-byte lookahead.
  // Thus the recorded PoC remains an effective anchor even if the constructed
  // B-slice sequence above is rejected.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size) memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, sizeof(start_code));

  ISVCDecoder* anchored = NULL;
  WelsCreateDecoder(&anchored);
  if (anchored == NULL) return 0;
  InitDecoder(anchored);

  uint8_t* pictures[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; length < size; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4) {
      anchored->DecodeFrameNoDelay(buffer.get() + position,
                                   static_cast<int>(length), pictures, &info);
    }
    position += length;
  }

  int32_t end_of_stream = 1;
  anchored->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  anchored->Uninitialize();
  WelsDestroyDecoder(anchored);
  return 0;
}