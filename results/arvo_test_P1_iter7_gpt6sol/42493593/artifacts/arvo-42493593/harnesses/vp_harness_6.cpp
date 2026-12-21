#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>

struct MemFile {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    if (file->nCurPos >= file->nLength || bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }

    size_t available = file->nLength - file->nCurPos;
    size_t count = bytes < available ? bytes : available;
    memcpy(buffer, file->pabyData + file->nCurPos, count);
    file->nCurPos += count;
    return count;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* userData)
{
    MemFile* file = static_cast<MemFile*>(userData);
    file->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool explicitTiles)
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

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return;
    }

    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = nullptr;
    if (opj_read_header(stream, codec, &image)) {
        if (explicitTiles) {
            for (unsigned int attempt = 0; attempt < 128; ++attempt) {
                OPJ_UINT32 tileIndex = 0, tileSize = 0, components = 0;
                OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                OPJ_BOOL goOn = OPJ_FALSE;

                if (!opj_read_tile_header(codec, stream, &tileIndex,
                                          &tileSize, &x0, &y0, &x1, &y1,
                                          &components, &goOn) || !goOn) {
                    break;
                }

                // Bound only harness-owned output allocation, not codestream
                // geometry or the values supplied to the decoder.
                if (tileSize > 16U * 1024U * 1024U) break;
                OPJ_BYTE* tile = static_cast<OPJ_BYTE*>(
                    malloc(tileSize ? tileSize : 1));
                if (!tile) break;

                OPJ_BOOL decoded = opj_decode_tile_data(
                    codec, tileIndex, tile, tileSize, stream);
                free(tile);
                if (!decoded) break;
            }
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t j2kMagic[] = {0xff, 0x4f};
    static const uint8_t jp2Signature[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(j2kMagic) &&
        memcmp(data, j2kMagic, sizeof(j2kMagic)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2Signature) &&
               memcmp(data + 4, jp2Signature, sizeof(jp2Signature)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // First exercise the explicit J2K tile-data route. Both decoders receive
    // the complete, unchanged input, including the recorded PoC's first byte.
    if (format == OPJ_CODEC_J2K) {
        Decode(data, size, format, true);
    }
    Decode(data, size, format, false);
    return 0;
}