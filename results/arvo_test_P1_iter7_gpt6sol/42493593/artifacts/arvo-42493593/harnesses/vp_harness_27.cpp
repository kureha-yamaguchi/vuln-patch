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
        return (OPJ_SIZE_T)-1;
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return (OPJ_SIZE_T)-1;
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

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

static opj_stream_t* MakeStream(MemFile* file)
{
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (stream) {
        opj_stream_set_user_data(stream, file, NULL);
        opj_stream_set_user_data_length(stream, file->nLength);
        opj_stream_set_read_function(stream, ReadCallback);
        opj_stream_set_seek_function(stream, SeekCallback);
        opj_stream_set_skip_function(stream, SkipCallback);
    }
    return stream;
}

static opj_codec_t* MakeDecoder(OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (codec) {
        opj_set_error_handler(codec, ErrorCallback, NULL);
        opj_set_warning_handler(codec, WarningCallback, NULL);
        opj_set_info_handler(codec, InfoCallback, NULL);
        if (!opj_setup_decoder(codec, &parameters)) {
            opj_destroy_codec(codec);
            return NULL;
        }
    }
    return codec;
}

static void DecodeBytes(const uint8_t* data, size_t size,
                        OPJ_CODEC_FORMAT format, bool randomTile)
{
    MemFile file = {data, 0, size};
    opj_codec_t* codec = MakeDecoder(format);
    opj_stream_t* stream = MakeStream(&file);
    opj_image_t* image = NULL;

    if (codec && stream && opj_read_header(stream, codec, &image)) {
        if (randomTile) {
            /* A separate decoder and stream make this a genuine alternative
               route into tile decoding, not a call after opj_decode. */
            opj_get_decoded_tile(codec, stream, image, 0);
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) opj_image_destroy(image);
    if (stream) opj_stream_destroy(stream);
    if (codec) opj_destroy_codec(codec);
}

static void Put16(std::vector<uint8_t>& out, unsigned value)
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

static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    /* These are the seed's SIZ dimensions. Keep their full 32-bit values;
       the library, rather than this harness, validates codestream geometry. */
    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const uint8_t dx = data[43];
    const uint8_t dy = data[44];
    const uint8_t decompositions = data[46];

    const uint8_t* payload = data + 64;
    size_t payloadSize = size - 64;
    for (size_t i = 64; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload = data + i + 2;
            payloadSize = size - i - 2;
            break;
        }
    }
    if (payloadSize >= 2 &&
            payload[payloadSize - 2] == 0xff &&
            payload[payloadSize - 1] == 0xd9) {
        payloadSize -= 2;
    }
    if (payloadSize > 1024) payloadSize = 1024;

    std::vector<uint8_t> out;
    out.reserve(850 + payloadSize);

    Put16(out, 0xff4f);             // SOC
    Put16(out, 0xff51);             // SIZ
    Put16(out, 41);                 // One component
    Put16(out, 0);
    Put32(out, width);              // Xsiz
    Put32(out, height);             // Ysiz
    Put32(out, 0);                  // XOsiz
    Put32(out, 0);                  // YOsiz
    Put32(out, width);              // XTsiz: exactly one tile
    Put32(out, height);             // YTsiz
    Put32(out, 0);                  // XTOsiz
    Put32(out, 0);                  // YTOsiz
    Put16(out, 1);                  // Csiz
    out.push_back(data[42]);        // Component precision and sign
    out.push_back(dx);
    out.push_back(dy);

    Put16(out, 0xff52);             // COD
    Put16(out, 12);
    out.push_back(0);               // No precinct-size fields
    out.push_back(0);               // LRCP
    Put16(out, 1);                  // One layer
    out.push_back(0);               // No MCT
    out.push_back(decompositions);  // Fuzz the resolution count directly
    out.push_back(4);
    out.push_back(4);
    out.push_back(0);
    out.push_back(1);               // Reversible 5/3 transform

    Put16(out, 0xff5c);             // QCD: one byte per subband
    const unsigned bands = 1U + 3U * decompositions;
    Put16(out, 3U + bands);
    out.push_back(0x40);
    for (unsigned i = 0; i < bands; ++i) out.push_back(0x40);

    Put16(out, 0xff90);             // SOT
    Put16(out, 10);
    Put16(out, 0);                  // The only tile
    Put32(out, (uint32_t)(14 + payloadSize));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);             // SOD
    out.insert(out.end(), payload, payload + payloadSize);
    Put16(out, 0xffd9);             // EOC
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJP[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
            memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2BoxJP) &&
               memcmp(data + 4, jp2BoxJP, sizeof(jp2BoxJP)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K && size >= 64) {
        std::vector<uint8_t> singleTile = MakeSingleTile(data, size);

        /* Exercise tile selection through a distinct public entry point,
           then the single-tile opj_decode fast path with a fresh decoder. */
        DecodeBytes(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
        DecodeBytes(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, false);
    }

    /* Anchor: the complete original input, without a consumed prefix,
       rewritten marker, reduction factor, or decode-area override. */
    DecodeBytes(data, size, format, false);
    return 0;
}