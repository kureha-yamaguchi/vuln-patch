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

namespace WelsDec {
void GetI4LumaIChromaAddrTable(int32_t* pBlockOffset,
                               const int32_t kiYStride,
                               const int32_t kiUVStride);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > 1024 * 1024) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t startCode[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, startCode, sizeof(startCode));

  // Probe delayed completion before replaying the reference call sequence.
  // Stop before a second SPS so this probe cannot replace the PoC's
  // resolution-change sequence in the anchored decoder.
  int32_t offsets[256] = {};
  WelsDec::GetI4LumaIChromaAddrTable(offsets, 16 + data[0],
                                      8 + data[1]);
  uint64_t timestamp = 0;
  for (size_t i = 0; i < 8 && i < size; ++i)
    timestamp = (timestamp << 8) | data[i];

  ISVCDecoder* probe = NULL;
  if (WelsCreateDecoder(&probe) == 0 && probe != NULL) {
    SDecodingParam param = {};
    param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (probe->Initialize(&param) == 0) {
      int level = static_cast<int>(WELS_LOG_QUIET);
      probe->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info = {};
      size_t pos = 0;
      unsigned spsCount = 0;
      unsigned submitted = 0;

      while (pos < size && submitted < 4) {
        size_t length = 0;
        for (; length <= size - pos; ++length) {
          const uint8_t* p = buffer.get() + pos + length;
          if (length > 0 &&
              ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
               (p[0] == 0 && p[1] == 0 && p[2] == 1)))
            break;
        }
        if (length > size - pos) length = size - pos;
        if (length == 0) break;

        size_t header = pos;
        if (length >= 4 && data[pos] == 0 && data[pos + 1] == 0) {
          if (data[pos + 2] == 1)
            header += 3;
          else if (data[pos + 2] == 0 && data[pos + 3] == 1)
            header += 4;
        }
        if (header < pos + length && (data[header] & 31) == 7) {
          if (++spsCount == 2) break;
        }

        if (length >= 4) {
          info.uiInBsTimeStamp =
              timestamp + static_cast<uint32_t>(offsets[data[2] & 3]) +
              submitted;
          probe->DecodeFrame2(buffer.get() + pos, static_cast<int>(length),
                              planes, &info);
          ++submitted;
        }
        pos += length;
      }

      if (submitted != 0) {
        int endOfStream = 1;
        probe->SetOption(DECODER_OPTION_END_OF_STREAM, &endOfStream);
        probe->DecodeFrame2(NULL, 0, planes, &info);
      }
      probe->Uninitialize();
    }
    WelsDestroyDecoder(probe);
  }

  // Anchor: preserve the reference harness's start-code-delimited byte
  // mapping and its drain after every submitted NAL.
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam param = {};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};

  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length <= size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length > size - pos) length = size - pos;
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrame2(buffer.get() + pos, static_cast<int>(length),
                            planes, &info);
      decoder->DecodeFrame2(NULL, 0, planes, &info);
    }
    pos += length;
  }

  int endOfStream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &endOfStream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}