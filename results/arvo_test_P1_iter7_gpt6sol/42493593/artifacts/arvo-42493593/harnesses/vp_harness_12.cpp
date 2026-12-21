#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + nBytes >= file->nLength) {
        size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (nBytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, nBytes);
    file->nCurPos += nBytes;
    return nBytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos = nBytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T nBytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos += nBytes;
    return nBytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;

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

    MemFile file = {data, 0, size};
    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image) && image) {
        if (opj_decode(codec, stream, image))
            opj_end_decompress(codec, stream);
    }

    if (image)
        opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static void Byte(std::vector<uint8_t>& out, unsigned value)
{
    out.push_back(static_cast<uint8_t>(value));
}

static void U16(std::vector<uint8_t>& out, unsigned value)
{
    Byte(out, value >> 8);
    Byte(out, value);
}

static void U32(std::vector<uint8_t>& out, uint32_t value)
{
    Byte(out, value >> 24);
    Byte(out, value >> 16);
    Byte(out, value >> 8);
    Byte(out, value);
}

// Construct a one-tile codestream. The image and tile have identical bounds
// at the origin, selecting the decoder's single-tile output-transfer path.
static void DecodeSingleTileVariant(const uint8_t* data, size_t size)
{
    if (size < 64 || size > 4096)
        return;

    const unsigned width = (unsigned(data[10]) << 8) | data[11];
    const unsigned height = (unsigned(data[14]) << 8) | data[15];
    const unsigned levels = data[58];
    const unsigned dx = data[46];
    const unsigned dy = data[47];

    // Bound per-execution allocation, without rewriting any fuzzed geometry.
    if (uint64_t(width) * height > 131072)
        return;

    std::vector<uint8_t> codestream;
    codestream.reserve(size + 256);

    U16(codestream, 0xff4f);       // SOC
    U16(codestream, 0xff51);       // SIZ
    U16(codestream, 41);           // One component
    U16(codestream, 0);            // Rsiz
    U32(codestream, width);        // Xsiz
    U32(codestream, height);       // Ysiz
    U32(codestream, 0);            // XOsiz
    U32(codestream, 0);            // YOsiz
    U32(codestream, width);        // XTsiz: exactly one tile
    U32(codestream, height);       // YTsiz
    U32(codestream, 0);            // XTOsiz
    U32(codestream, 0);            // YTOsiz
    U16(codestream, 1);            // Csiz
    Byte(codestream, 7);           // Eight-bit component
    Byte(codestream, dx);
    Byte(codestream, dy);

    U16(codestream, 0xff52);       // COD
    U16(codestream, 12);
    Byte(codestream, 0);           // No precinct-size fields
    Byte(codestream, 0);           // LRCP
    U16(codestream, 1);            // One layer
    Byte(codestream, 0);           // No MCT
    Byte(codestream, levels);      // Fuzzed decomposition count
    Byte(codestream, 4);           // Code-block width exponent
    Byte(codestream, 4);           // Code-block height exponent
    Byte(codestream, 0);           // Code-block style
    Byte(codestream, data[46] & 1); // Transform; seed selects reversible

    // For accepted decomposition counts, supply every reversible subband's
    // quantization exponent. Leave out-of-range counts intact for validation.
    const unsigned qbands = levels <= 32 ? 1 + 3 * levels : 1;
    U16(codestream, 0xff5c);       // QCD
    U16(codestream, 3 + qbands);
    Byte(codestream, 0x40);        // No quantization
    for (unsigned i = 0; i < qbands; ++i)
        Byte(codestream, 0x40);

    const uint32_t payloadSize = 32 + static_cast<uint32_t>(size - 64);
    U16(codestream, 0xff90);       // SOT
    U16(codestream, 10);
    U16(codestream, 0);            // Tile zero
    U32(codestream, 14 + payloadSize);
    Byte(codestream, 0);           // First tile part
    Byte(codestream, 1);           // One tile part
    U16(codestream, 0xff93);       // SOD
    for (unsigned i = 0; i < 32; ++i)
        Byte(codestream, 0);       // Empty packet headers
    codestream.insert(codestream.end(), data + 64, data + size);
    U16(codestream, 0xffd9);       // EOC

    Decode(codestream.data(), codestream.size(), OPJ_CODEC_J2K);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJP[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
        memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
        // Explore the distinct single-tile path before the anchored decode.
        DecodeSingleTileVariant(data, size);
    } else if (size >= 4 + sizeof(jp2BoxJP) &&
               memcmp(data + 4, jp2BoxJP, sizeof(jp2BoxJP)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Preserve the reference target's raw, unmodified input-to-stream mapping.
    Decode(data, size, format);
    return 0;
}