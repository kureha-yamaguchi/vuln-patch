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

struct DecoderHolder {
  ISVCDecoder* decoder = nullptr;

  DecoderHolder() { WelsCreateDecoder(&decoder); }
  ~DecoderHolder() {
    if (decoder != nullptr) WelsDestroyDecoder(decoder);
  }
};

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned used = 0;

  void Bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7u - used));
    used = (used + 1u) & 7u;
  }

  void Value(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1u));
  }

  void Ue(unsigned value) {
    const unsigned code = value + 1u;
    unsigned width = 0;
    for (unsigned n = code; n != 0; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Value(code, width);
  }

  void AlignZero() {
    while (used != 0) Bit(0);
  }

  void Trailing() {
    Bit(1);
    AlignZero();
  }

  void Byte(uint8_t value) {
    AlignZero();
    bytes.push_back(value);
  }
};

std::vector<uint8_t> Nal(uint8_t header, const Bits& bits) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeroes = 0;
  for (uint8_t byte : bits.bytes) {
    if (zeroes >= 2 && byte <= 3) {
      nal.push_back(3);  // Annex-B emulation-prevention byte.
      zeroes = 0;
    }
    nal.push_back(byte);
    zeroes = byte == 0 ? zeroes + 1 : 0;
  }
  return nal;
}

std::vector<uint8_t> Sps(unsigned id, unsigned refs,
                         unsigned mb_width, unsigned mb_height) {
  Bits b;
  b.Value(0x42, 8);  // Baseline profile.
  b.Value(0, 8);
  b.Value(30, 8);
  b.Ue(id);
  b.Ue(0);           // Four-bit frame_num.
  b.Ue(2);           // No pic_order_cnt_lsb.
  b.Ue(refs);        // Do not clamp the fuzz-controlled reference count.
  b.Bit(0);
  b.Ue(mb_width - 1);
  b.Ue(mb_height - 1);
  b.Bit(1);          // Frame pictures.
  b.Bit(1);
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  return Nal(0x67, b);
}

std::vector<uint8_t> Pps(unsigned id, unsigned sps_id) {
  Bits b;
  b.Ue(id);
  b.Ue(sps_id);
  b.Bit(0);          // CAVLC.
  b.Bit(0);
  b.Ue(0);           // One slice group.
  b.Ue(0);
  b.Ue(0);
  b.Bit(0);
  b.Value(0, 2);
  b.Ue(0);           // pic_init_qp_minus26 = 0.
  b.Ue(0);
  b.Ue(0);
  b.Bit(1);          // Deblocking syntax is present.
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  return Nal(0x68, b);
}

std::vector<uint8_t> IdrPcm(unsigned pps_id, unsigned mb_count,
                            const uint8_t* data, size_t size) {
  Bits b;
  b.Ue(0);           // first_mb_in_slice.
  b.Ue(2);           // I slice.
  b.Ue(pps_id);
  b.Value(0, 4);     // frame_num.
  b.Ue(0);           // idr_pic_id.
  b.Bit(0);
  b.Bit(0);          // IDR reference marking.
  b.Ue(0);           // slice_qp_delta = 0.
  b.Ue(1);           // Disable deblocking.
  for (unsigned mb = 0; mb < mb_count; ++mb) {
    b.Ue(25);        // I_PCM macroblock.
    b.AlignZero();
    for (unsigned j = 0; j < 384; ++j)
      b.Byte(data[(12 + static_cast<size_t>(mb) * 384 + j) % size]);
  }
  b.Trailing();
  return Nal(0x65, b);
}

std::vector<uint8_t> PSkip(unsigned pps_id, unsigned frame_num,
                           unsigned mb_count) {
  Bits b;
  b.Ue(0);
  b.Ue(0);           // P slice.
  b.Ue(pps_id);
  b.Value(frame_num & 15u, 4);
  b.Bit(0);          // Default active reference count.
  b.Bit(0);          // No reference-list reordering.
  b.Bit(0);          // No adaptive reference marking.
  b.Ue(0);           // slice_qp_delta = 0.
  b.Ue(1);           // Disable deblocking.
  b.Ue(mb_count);    // CAVLC skipped-macroblock run.
  b.Trailing();
  return Nal(0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t* planes[3], SBufferInfo* info) {
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()),
                        planes, info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 16 || size > 4096) return 0;

  static DecoderHolder holder;
  ISVCDecoder* decoder = holder.decoder;
  if (decoder == nullptr) return 0;

  // First exercise a delayed access-unit transition assembled from fuzzed
  // SPS fields. In particular, the second SPS can shrink the picture queue.
  const unsigned sps_id = data[0];
  const unsigned pps_id = data[8];
  const unsigned mb_width = 1u + (data[5] & 3u);
  const unsigned mb_height = 1u + (data[6] & 3u);
  const unsigned mb_count = mb_width * mb_height;
  const int quiet = static_cast<int>(WELS_LOG_QUIET);
  uint8_t* planes[3] = {nullptr, nullptr, nullptr};
  SBufferInfo info = {};

  SDecodingParam param = {};
  param.eEcActiveIdc = ERROR_CON_DISABLE;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) != 0) {
    decoder->Uninitialize();
    return 0;
  }
  int level = quiet;
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  Submit(decoder, Sps(sps_id, data[2], mb_width, mb_height), planes, &info);
  Submit(decoder, Pps(pps_id, sps_id), planes, &info);
  Submit(decoder, IdrPcm(pps_id, mb_count, data, size), planes, &info);
  decoder->DecodeFrame2(nullptr, 0, planes, &info);

  Submit(decoder, Sps(sps_id, data[0], mb_width, mb_height), planes, &info);
  Submit(decoder, Pps(pps_id, sps_id), planes, &info);
  Submit(decoder, PSkip(pps_id, data[2], mb_count), planes, &info);
  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->DecodeFrame2(nullptr, 0, planes, &info);
  decoder->Uninitialize();

  // Restore the reference harness's decoding mode and exact byte-to-NAL
  // mapping for the seeded PoC. Unlike DecodeFrameNoDelay, completion is an
  // explicit DecodeFrame2 drain after each submitted NAL.
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  if (decoder->Initialize(&param) != 0) {
    decoder->Uninitialize();
    return 0;
  }
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  memset(&info, 0, sizeof(info));

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, sizeof(start_code));

  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length < size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrame2(buffer.get() + pos, static_cast<int>(length),
                            planes, &info);
      decoder->DecodeFrame2(nullptr, 0, planes, &info);
    }
    pos += length;
  }

  end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  return 0;
}