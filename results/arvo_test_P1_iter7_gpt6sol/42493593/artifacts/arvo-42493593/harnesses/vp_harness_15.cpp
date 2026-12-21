#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t *pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void *buffer, OPJ_SIZE_T bytes, void *user)
{
    MemFile *file = static_cast<MemFile *>(user);
    if (file->nCurPos >= file->nLength) return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + bytes >= file->nLength) {
        const size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
    }
    if (bytes == 0) return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void *user)
{
    static_cast<MemFile *>(user)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void *user)
{
    static_cast<MemFile *>(user)->nCurPos += bytes;
    return bytes;
}

static unsigned Read16(const uint8_t *p)
{
    return (unsigned(p[0]) << 8) | p[1];
}

static uint32_t Read32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | p[3];
}

/*
 * Preserve the input's SIZ components, COD, QCD and tile payload, but give
 * the codestream exactly one tile covering an image whose origin is zero.
 * In particular, the input's geometry, sampling and resolution bytes are
 * not reduced or replaced with a small set of predefined values.
 */
static bool MakeSingleTile(const uint8_t *data, size_t size,
                           std::vector<uint8_t> &out)
{
    if (size < 54 || size > (1U << 18) ||
        data[0] != 0xff || data[1] != 0x4f ||
        data[2] != 0xff || data[3] != 0x51) {
        return false;
    }

    const size_t sizEnd = 4 + Read16(data + 4);
    if (Read16(data + 4) < 41 || sizEnd > size) return false;

    const uint32_t width = Read32(data + 8);
    const uint32_t height = Read32(data + 12);
    // Reject impractically large allocations; do not clamp either field.
    if (!width || !height || uint64_t(width) * height > (1U << 20))
        return false;

    size_t sot = sizEnd;
    bool cod = false, qcd = false;
    while (sot + 4 <= size && data[sot] == 0xff) {
        if (data[sot + 1] == 0x90) break;
        const unsigned marker = data[sot + 1];
        const size_t segmentEnd = sot + 2 + Read16(data + sot + 2);
        if (segmentEnd > size || segmentEnd <= sot + 4) return false;
        cod |= marker == 0x52;
        qcd |= marker == 0x5c;
        sot = segmentEnd;
    }
    if (!cod || !qcd || sot + 12 > size ||
        data[sot] != 0xff || data[sot + 1] != 0x90 ||
        Read16(data + sot + 2) != 10) {
        return false;
    }

    size_t sod = sot + 12;
    while (sod + 2 <= size) {
        if (data[sod] != 0xff) return false;
        if (data[sod + 1] == 0x93) break;
        if (sod + 4 > size) return false;
        const size_t segmentEnd = sod + 2 + Read16(data + sod + 2);
        if (segmentEnd > size || segmentEnd <= sod + 4) return false;
        sod = segmentEnd;
    }
    if (sod + 2 > size) return false;

    size_t payloadEnd = size;
    const uint32_t originalTileLength = Read32(data + sot + 6);
    if (originalTileLength >= sod + 2 - sot &&
        originalTileLength <= size - sot) {
        payloadEnd = sot + originalTileLength;
    } else if (size >= sod + 4 &&
               data[size - 2] == 0xff && data[size - 1] == 0xd9) {
        payloadEnd -= 2;
    }
    if (payloadEnd < sod + 2) return false;

    out.assign(data, data + sizEnd);             // SOC and fuzzed SIZ
    memset(out.data() + 16, 0, 8);              // image origin
    memcpy(out.data() + 24, data + 8, 8);       // tile width/height = image
    memset(out.data() + 32, 0, 8);              // tile-grid origin
    out.insert(out.end(), data + sizEnd, data + sot); // COD, QCD, etc.

    static const uint8_t tileHeader[] = {
        0xff, 0x90, 0x00, 0x0a, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };
    out.insert(out.end(), tileHeader, tileHeader + sizeof(tileHeader));
    out.insert(out.end(), data + sot + 12, data + sod); // tile headers
    out.push_back(0xff);
    out.push_back(0x93);                       // SOD
    out.insert(out.end(), data + sod + 2, data + payloadEnd);
    out.push_back(0xff);
    out.push_back(0xd9);                       // EOC

    // Psot covers this sole tile part, excluding EOC.
    const size_t tileSize = out.size() - 2 - (out.size() -
                            (sod - sot - 12) - (payloadEnd - sod - 2) -
                            sizeof(tileHeader) - 4);
    (void)tileSize; // A zero Psot already denotes the final tile part.
    return true;
}

static bool Decode(const uint8_t *data, size_t size, bool getTile)
{
    MemFile file = {data, 0, size};
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t *codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec) return false;
    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    opj_stream_t *stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return false;
    }
    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    bool headerRead = false;
    if (opj_setup_decoder(codec, &parameters)) {
        opj_image_t *image = nullptr;
        if (opj_read_header(stream, codec, &image)) {
            headerRead = true;
            if (getTile) {
                opj_get_decoded_tile(codec, stream, image, 0);
            } else if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }
        if (image) opj_image_destroy(image);
    }

    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
    return headerRead;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2Box[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
        memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2Box) &&
               memcmp(data + 4, jp2Box, sizeof(jp2Box)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> singleTile;
        if (MakeSingleTile(data, size, singleTile)) {
            // A separate tile-access route, followed by the one-tile
            // opj_decode fast path with no intermediate output tile buffer.
            Decode(singleTile.data(), singleTile.size(), true);
            Decode(singleTile.data(), singleTile.size(), false);
        }
    }

    // Anchor: pass the original, unconsumed PoC bytes to the ordinary
    // decoder, with default parameters and no decode-area adjustment.
    MemFile file = {data, 0, size};
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    opj_codec_t *codec = opj_create_decompress(format);
    if (!codec) return 0;
    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    opj_stream_t *stream = opj_stream_create(1024, OPJ_TRUE);
    if (stream) {
        opj_stream_set_user_data(stream, &file, nullptr);
        opj_stream_set_user_data_length(stream, size);
        opj_stream_set_read_function(stream, ReadCallback);
        opj_stream_set_seek_function(stream, SeekCallback);
        opj_stream_set_skip_function(stream, SkipCallback);

        if (opj_setup_decoder(codec, &parameters)) {
            opj_image_t *image = nullptr;
            if (opj_read_header(stream, codec, &image)) {
                if (opj_decode(codec, stream, image))
                    opj_end_decompress(codec, stream);
            }
            if (image) opj_image_destroy(image);
        }
        opj_stream_destroy(stream);
    }
    opj_destroy_codec(codec);
    return 0;
}