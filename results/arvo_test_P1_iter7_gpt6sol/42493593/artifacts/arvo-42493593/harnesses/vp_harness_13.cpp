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
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    if (memFile->nCurPos >= memFile->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (memFile->nCurPos + nBytes >= memFile->nLength) {
        size_t nToRead = memFile->nLength - memFile->nCurPos;
        memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nToRead);
        memFile->nCurPos = memFile->nLength;
        return nToRead;
    }
    if (nBytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(pBuffer, memFile->pabyData + memFile->nCurPos, nBytes);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    memFile->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* pUserData)
{
    MemFile* memFile = static_cast<MemFile*>(pUserData);
    memFile->nCurPos += nBytes;
    return nBytes;
}

static void Decode(const uint8_t* bytes, size_t length,
                   OPJ_CODEC_FORMAT format, bool randomTile)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile input = {bytes, 0, length};
    opj_stream_set_user_data(stream, &input, nullptr);
    opj_stream_set_user_data_length(stream, length);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image)) {
        if (randomTile) {
            // A distinct public route into tile decoding, on its own codec.
            opj_get_decoded_tile(codec, stream, image, 0);
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t Read32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 64) return false;

    // Read the fields as supplied, without reducing or normalising them.
    // Only omit constructions whose image storage would dominate fuzzing.
    const uint32_t width = Read32(data + 8);
    const uint32_t height = Read32(data + 28);
    const uint8_t levels = data[46];
    if (!width || !height ||
        uint64_t(width) * uint64_t(height) > 131072) {
        return false;
    }

    Put16(out, 0xff4f);                 // SOC

    Put16(out, 0xff51);                 // SIZ: three fuzzed components
    Put16(out, 47);
    Put16(out, 0);                      // Rsiz
    Put32(out, width);                  // Xsiz
    Put32(out, height);                 // Ysiz
    Put32(out, 0);                      // image origin
    Put32(out, 0);
    Put32(out, width);                  // exactly one tile, at origin zero
    Put32(out, height);
    Put32(out, 0);                      // tile origin
    Put32(out, 0);
    Put16(out, 3);
    for (size_t i = 42; i < 51; ++i) {
        out.push_back(data[i]);         // precision and component sampling
    }

    Put16(out, 0xff52);                 // COD
    Put16(out, 12);
    out.push_back(0);                   // default precincts
    out.push_back(0);                   // LRCP
    Put16(out, 1);                      // one layer
    out.push_back(0);                   // no MCT
    out.push_back(levels);              // fuzzed resolution count
    out.push_back(4);                   // code-block width exponent
    out.push_back(4);                   // code-block height exponent
    out.push_back(0);                   // code-block style
    out.push_back(1);                   // reversible transform

    Put16(out, 0xff5c);                 // QCD, one entry per subband
    Put16(out, 4u + 3u * levels);
    out.push_back(0x40);                // no quantisation, two guard bits
    for (unsigned i = 0; i < 1u + 3u * levels; ++i) {
        out.push_back(0x40);
    }

    const size_t payloadOffset = 64;
    const size_t available = size - payloadOffset;
    const size_t payloadLength = available < 2048 ? available : 2048;

    Put16(out, 0xff90);                 // SOT
    Put16(out, 10);
    Put16(out, 0);                      // tile zero
    Put32(out, static_cast<uint32_t>(14 + payloadLength));
    out.push_back(0);                   // tile-part index
    out.push_back(1);                   // one tile part
    Put16(out, 0xff93);                 // SOD
    out.insert(out.end(), data + payloadOffset,
               data + payloadOffset + payloadLength);
    Put16(out, 0xffd9);                 // EOC
    return true;
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> singleTile;
    if (MakeSingleTile(data, size, singleTile)) {
        // Exercise tile selection before the anchored decode. Use separate
        // codecs because either API consumes its input stream.
        Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, true);
        Decode(singleTile.data(), singleTile.size(), OPJ_CODEC_J2K, false);
    }

    // Preserve the reference target's raw-byte mapping for the PoC: no
    // prefix is consumed and no codestream bytes are rewritten.
    OPJ_CODEC_FORMAT format;
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJP[] = {0x6a, 0x50, 0x20, 0x20};
    if (size >= sizeof(jpcHeader) &&
        memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2BoxJP) &&
               memcmp(data + 4, jp2BoxJP, sizeof(jp2BoxJP)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    Decode(data, size, format, false);
    return 0;
}