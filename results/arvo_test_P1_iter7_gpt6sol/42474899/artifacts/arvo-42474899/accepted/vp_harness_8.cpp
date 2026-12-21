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
    if (used_ == 0) bytes_.push_back(0);
    bytes_.back() |= static_cast<uint8_t>((value & 1u) << (7 - used_));
    used_ = (used_ + 1) & 7;
  }

  void U(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void UE(unsigned value) {
    uint64_t code = static_cast<uint64_t>(value) + 1;
    unsigned width = 0;
    for (uint64_t n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    for (unsigned i = width; i != 0; --i) Bit(static_cast<unsigned>(code >> (i - 1)));
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void Trailing() {
    Bit(1);
    while (used_ != 0) Bit(0);
  }

  // CABAC alignment uses one bits, unlike RBSP trailing bits.
  void CabacAlignment() {
    while (used_ != 0) Bit(1);
  }

  std::vector<uint8_t>& Bytes() { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned used_ = 0;
};

void Nal(std::vector<uint8_t>& out, uint8_t header, const Bits& rbsp) {
  // Emulation prevention is applied to the generated RBSP, not to the
  // unchanged fuzzer input passed through the reference harness route.
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(header);
  unsigned zeros = 0;
  for (uint8_t byte : const_cast<Bits&>(rbsp).Bytes()) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

uint8_t At(const uint8_t* data, size_t size, size_t index) {
  return index < size ? data[index] : 0;
}

void Sps(std::vector<uint8_t>& out, unsigned id, unsigned refs) {
  Bits b;
  b.U(77, 8);  // Main profile: permits CABAC.
  b.U(0, 8);
  b.U(30, 8);
  b.UE(id);
  b.UE(4);     // Eight-bit frame_num.
  b.UE(2);     // No pic_order_cnt_lsb in slice headers.
  b.UE(refs);  // Deliberately not clamped to the decoder's DPB limit.
  b.Bit(0);
  b.UE(0);     // One macroblock wide.
  b.UE(0);     // One macroblock high.
  b.Bit(1);
  b.Bit(1);
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  Nal(out, 0x67, b);
}

void Pps(std::vector<uint8_t>& out, unsigned id) {
  Bits b;
  b.UE(id);
  b.UE(id);
  b.Bit(1);  // entropy_coding_mode_flag: CABAC
  b.Bit(0);
  b.UE(0);
  b.UE(0);
  b.UE(0);
  b.Bit(0);
  b.U(0, 2);
  b.SE(0);
  b.SE(0);
  b.SE(0);
  b.Bit(0);
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  Nal(out, 0x68, b);
}

void Slice(std::vector<uint8_t>& out, const uint8_t* data, size_t size,
           unsigned pps, unsigned frame_num, bool idr, bool varied,
           uint8_t salt) {
  Bits b;
  b.UE(0);
  b.UE(idr ? 2 : 0);  // I slice for IDR; inter-coded P slice otherwise.
  b.UE(pps);
  b.U(frame_num & 255u, 8);

  if (idr) {
    b.UE(0);  // idr_pic_id
    b.Bit(0);
    b.Bit(0);
  } else {
    b.Bit(varied ? 1 : 0);  // num_ref_idx_active_override_flag
    if (varied) b.UE(At(data, size, 6));  // Entire fuzz-byte range.
    const bool reorder = varied && (At(data, size, 9) & 1);
    b.Bit(reorder);
    if (reorder) {
      b.UE(0);
      b.UE(At(data, size, 7));  // Entire fuzz-byte range.
      b.UE(3);
    }
    b.Bit(0);  // adaptive_ref_pic_marking_mode_flag
    b.UE(varied ? At(data, size, 10) : 0);  // cabac_init_idc
  }

  b.SE(0);
  b.CabacAlignment();

  // Keep a CABAC-coded macroblock in every generated slice. The mutable
  // bytes include its arithmetic-coded decisions and, for I_PCM, sample data.
  std::vector<uint8_t>& payload = b.Bytes();
  payload.push_back(static_cast<uint8_t>(0x7f ^ salt));
  for (unsigned i = 0; i < 12; ++i)
    payload.push_back(static_cast<uint8_t>(
        At(data, size, 11 + i) ^ (i & 1 ? 0xff : 0)));
  const size_t payload_size = idr ? 384 : 96;
  for (size_t i = 0; i < payload_size; ++i)
    payload.push_back(At(data, size, 23 + i % 192));
  payload.push_back(0x80);

  Nal(out, idr ? 0x65 : 0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t* planes[3], SBufferInfo& info) {
  if (!nal.empty())
    decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                                planes, &info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > 16384) return 0;

  // Preserve the reference harness's byte-to-API mapping for the PoC:
  // unchanged Annex-B bytes, split at start codes and passed to NoDelay.
  std::unique_ptr<uint8_t[]> input(new uint8_t[size + 4]);
  memcpy(input.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(input.get() + size, terminator, sizeof(terminator));

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  // Query the state produced by the first actual NAL before submitting the
  // rest of the anchor. This public option route runs even when the original
  // PoC crashes during a later queue shrink.
  uint8_t statistics_salt = 0;
  bool queried = false;
  size_t pos = 0;
  while (pos < size) {
    const size_t remaining = size - pos;
    size_t length = 0;
    for (; length < remaining; ++length) {
      const uint8_t* p = input.get() + pos + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrameNoDelay(input.get() + pos,
                                  static_cast<int>(length), planes, &info);
      if (!queried) {
        SDecoderStatistics statistics = {};
        if (decoder->GetOption(DECODER_OPTION_GET_STATISTICS,
                               &statistics) == 0) {
          statistics_salt =
              reinterpret_cast<const uint8_t*>(&statistics)[0];
        }
        queried = true;
      }
    }
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);

  // On a build that survives the anchor, create CABAC-capable sequences on
  // the same decoder. Keep dimensions fixed while changing the raw SPS
  // reference count, so later access units can request a queue shrink.
  std::vector<uint8_t> nal;
  nal.reserve(1024);
  Sps(nal, 1, 4);
  Pps(nal, 1);
  Submit(decoder, nal, planes, info);

  nal.clear();
  Slice(nal, data, size, 1, 0, true, false, statistics_salt);
  Submit(decoder, nal, planes, info);
  for (unsigned frame = 1; frame <= 2; ++frame) {
    nal.clear();
    Slice(nal, data, size, 1, frame, false, frame == 2,
          statistics_salt);
    Submit(decoder, nal, planes, info);
  }

  const unsigned extra_before_shrink = At(data, size, 2) & 3u;
  for (unsigned frame = 0; frame < extra_before_shrink; ++frame) {
    nal.clear();
    Slice(nal, data, size, 1, frame + 3, false, false,
          statistics_salt);
    Submit(decoder, nal, planes, info);
  }

  const unsigned refs[] = {At(data, size, 0), At(data, size, 4)};
  for (unsigned stage = 0; stage < 2; ++stage) {
    const unsigned id = stage + 2;
    nal.clear();
    Sps(nal, id, refs[stage]);  // Full 0..255 range reaches the SPS parser.
    Pps(nal, id);
    Submit(decoder, nal, planes, info);

    nal.clear();
    Slice(nal, data, size, id, 0, true, false, statistics_salt);
    Submit(decoder, nal, planes, info);

    nal.clear();
    Slice(nal, data, size, id, 1, false, false, statistics_salt);
    Submit(decoder, nal, planes, info);

    nal.clear();
    Slice(nal, data, size, id, 2, false, true, statistics_salt);
    Submit(decoder, nal, planes, info);
  }

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}