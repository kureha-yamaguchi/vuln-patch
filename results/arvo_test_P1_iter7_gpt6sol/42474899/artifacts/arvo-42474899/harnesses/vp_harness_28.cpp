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

static ISVCDecoder* CreateDecoder() {
  ISVCDecoder* decoder = NULL;
  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL)
    return NULL;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

static void DestroyDecoder(ISVCDecoder* decoder) {
  if (decoder != NULL) {
    decoder->Uninitialize();
    WelsDestroyDecoder(decoder);
  }
}

struct NalSpan {
  size_t begin;
  size_t end;
  size_t prefix;
};

static bool StartCode(const uint8_t* data, size_t size, size_t pos,
                      size_t* prefix) {
  if (pos + 3 <= size &&
      data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 1) {
    *prefix = 3;
    return true;
  }
  if (pos + 4 <= size &&
      data[pos] == 0 && data[pos + 1] == 0 &&
      data[pos + 2] == 0 && data[pos + 3] == 1) {
    *prefix = 4;
    return true;
  }
  return false;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536)
    return 0;

  // Exercise chunked DecodeFrame2 on a separate decoder before the anchored
  // reference sequence. Its first submission is the unmodified input.
  ISVCDecoder* chunked = CreateDecoder();
  if (chunked != NULL) {
    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info;
    memset(&info, 0, sizeof(info));
    chunked->DecodeFrame2(data, static_cast<int>(size), planes, &info);

    std::vector<NalSpan> nals;
    for (size_t pos = 0; pos < size && nals.size() < 32;) {
      size_t prefix = 0;
      if (!StartCode(data, size, pos, &prefix)) {
        ++pos;
        continue;
      }
      const size_t begin = pos;
      pos += prefix;
      size_t next = pos;
      size_t next_prefix = 0;
      while (next < size &&
             !StartCode(data, size, next, &next_prefix))
        ++next;
      if (pos < next)
        nals.push_back({begin, next, prefix});
      pos = next;
    }

    // Resubmit parameter-set changes and slices as separate Annex-B chunks.
    // The start codes are constructed here; NAL contents remain fuzz-controlled.
    for (size_t i = 0; i < nals.size() && i < 12; ++i) {
      const NalSpan& nal = nals[i];
      const uint8_t type = data[nal.begin + nal.prefix] & 0x1f;
      if (type != 7 && type != 8 && type != 1 && type != 5)
        continue;

      std::vector<uint8_t> chunk = {0, 0, 1};
      chunk.insert(chunk.end(),
                   data + nal.begin + nal.prefix, data + nal.end);
      chunk.insert(chunk.end(), {0, 0, 0, 1});
      chunked->DecodeFrame2(chunk.data(), static_cast<int>(chunk.size()),
                            planes, &info);
    }
    chunked->DecodeFrame2(NULL, 0, planes, &info);
    DestroyDecoder(chunked);
  }

  // Preserve the reference harness's PoC mapping exactly: append its sentinel,
  // split at Annex-B start codes, and submit each span with NoDelay.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size != 0)
    memcpy(buffer.get(), data, size);
  const uint8_t sentinel[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, sentinel, 4);

  ISVCDecoder* anchored = CreateDecoder();
  if (anchored == NULL)
    return 0;

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  int32_t position = 0;
  while (position < static_cast<int32_t>(size)) {
    int32_t length;
    for (length = 0; length < static_cast<int32_t>(size); ++length) {
      if (((buffer[position + length] == 0 &&
            buffer[position + length + 1] == 0 &&
            buffer[position + length + 2] == 0 &&
            buffer[position + length + 3] == 1) ||
           (buffer[position + length] == 0 &&
            buffer[position + length + 1] == 0 &&
            buffer[position + length + 2] == 1)) &&
          length > 0)
        break;
    }
    if (length == 0)
      break;
    if (length >= 4)
      anchored->DecodeFrameNoDelay(buffer.get() + position, length,
                                   planes, &info);
    position += length;
  }

  int32_t end_of_stream = 1;
  anchored->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DestroyDecoder(anchored);
  return 0;
}