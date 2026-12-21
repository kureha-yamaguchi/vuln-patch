#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

typedef struct {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
} MemFile;

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* pBuffer, OPJ_SIZE_T nBytes,
                               void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    if (memFile->nCurPos >= memFile->nLength) {
        return -1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return -1;
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = (MemFile*)pUserData;
    memFile->nCurPos += nBytes;
    return nBytes;
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back((uint8_t)(value >> 8));
    out.push_back((uint8_t)value);
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back((uint8_t)(value >> 24));
    out.push_back((uint8_t)(value >> 16));
    out.push_back((uint8_t)(value >> 8));
    out.push_back((uint8_t)value);
}

static uint32_t Get32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

/* Preserve the input's SIZ dimensions and component sampling as independent
 * controls, but establish the one-tile, origin-zero geometry of the fast path.
 * Empty packet headers precede the fuzzed tile payload so the seed can reach
 * tile reconstruction without requiring it to synthesize packet headers.
 */
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 47 || size > 8192) {
        return false;
    }

    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    if (!width || !height ||
            uint64_t(width) * uint64_t(height) > 262144) {
        return false;
    }

    const uint8_t decompositions = data[46];
    const uint32_t bands = 1U + 3U * decompositions;
    const uint32_t emptyPackets = 1U + decompositions;
    const size_t payloadLength = emptyPackets + size - 47;

    out.clear();
    Put16(out, 0xff4f);             // SOC
    Put16(out, 0xff51);             // SIZ
    Put16(out, 41);
    Put16(out, 0);                  // Rsiz
    Put32(out, width);              // Xsiz
    Put32(out, height);             // Ysiz
    Put32(out, 0);                  // XOsiz
    Put32(out, 0);                  // YOsiz
    Put32(out, width);              // XTsiz: exactly one tile
    Put32(out, height);             // YTsiz
    Put32(out, 0);                  // XTOsiz
    Put32(out, 0);                  // YTOsiz
    Put16(out, 1);                  // Csiz
    out.push_back(data[42]);        // SSiz, unmodified fuzz byte
    out.push_back(data[43]);        // XRsiz, unmodified fuzz byte
    out.push_back(data[44]);        // YRsiz, unmodified fuzz byte

    Put16(out, 0xff52);             // COD
    Put16(out, 12);
    out.push_back(0);               // Scod
    out.push_back(0);               // LRCP
    Put16(out, 1);                  // one quality layer
    out.push_back(0);               // no MCT
    out.push_back(decompositions);  // fuzzed resolution count
    out.push_back(4);               // code-block width exponent
    out.push_back(4);               // code-block height exponent
    out.push_back(0);               // code-block style
    out.push_back(1);               // reversible inverse DWT

    Put16(out, 0xff5c);             // QCD
    Put16(out, 3U + bands);
    out.push_back(0x40);            // no quantization, two guard bits
    for (uint32_t i = 0; i < bands; ++i) {
        out.push_back(0x28);
    }

    Put16(out, 0xff90);             // SOT
    Put16(out, 10);
    Put16(out, 0);                  // tile zero
    Put32(out, uint32_t(14 + payloadLength));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);             // SOD
    out.insert(out.end(), emptyPackets, uint8_t(0));
    out.insert(out.end(), data + 47, data + size);
    Put16(out, 0xffd9);             // EOC
    return true;
}

static void DecodeMemory(const uint8_t* data, size_t size,
                         OPJ_CODEC_FORMAT format, bool getTile)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        return;
    }
    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile memFile = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }
    opj_stream_set_user_data(stream, &memFile, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = NULL;
    if (opj_read_header(stream, codec, &image)) {
        OPJ_BOOL decoded = getTile
            ? opj_get_decoded_tile(codec, stream, image, 0)
            : opj_decode(codec, stream, image);
        if (decoded) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> singleTile;
    if (MakeSingleTile(data, size, singleTile)) {
        // The first decode exercises the one-tile opj_decode fast path.
        DecodeMemory(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K,
                     false);
        // Independently interrogate the same fuzz-controlled tile through
        // the public random-tile entry point before the anchored decode.
        DecodeMemory(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K,
                     true);
    }

    static const unsigned char jpc_header[] = {0xff, 0x4f};
    static const unsigned char jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpc_header) &&
            memcmp(data, jpc_header, sizeof(jpc_header)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Keep the reference harness's raw, unconsumed (data, size) mapping.
    DecodeMemory(data, size, format, false);
    return 0;
}