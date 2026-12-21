#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>

typedef struct {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
} MemFile;

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    if (file->nCurPos >= file->nLength || bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }

    const size_t remaining = file->nLength - file->nCurPos;
    const size_t count = bytes < remaining ? bytes : remaining;
    memcpy(buffer, file->pabyData + file->nCurPos, count);
    file->nCurPos += count;
    return count;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos = offset;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos += bytes;
    return bytes;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The recorded PoC is a raw J2K codestream. Give its complete, unchanged
    // byte sequence to the same in-memory stream interface as the reference.
    if (size < 2 || data[0] != 0xff || data[1] != 0x4f) {
        return 0;
    }

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec) {
        return 0;
    }

    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

    opj_stream_t* stream = opj_stream_default_create(OPJ_TRUE);
    if (!stream) {
        opj_destroy_codec(codec);
        return 0;
    }

    MemFile file = {data, 0, size};
    opj_stream_set_user_data(stream, &file, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = NULL;
    if (opj_setup_decoder(codec, &parameters) &&
            opj_read_header(stream, codec, &image)) {
        // Unlike opj_decode(), this route leaves the output image unset in
        // the tile decoder and uses its private-image bounds.
        for (unsigned int attempts = 0; attempts < 64; ++attempts) {
            OPJ_UINT32 tile_index = 0;
            OPJ_UINT32 tile_size = 0;
            OPJ_UINT32 components = 0;
            OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            OPJ_BOOL go_on = OPJ_FALSE;

            if (!opj_read_tile_header(codec, &tile_index, &tile_size,
                                      &x0, &y0, &x1, &y1, &components,
                                      &go_on, stream) || !go_on) {
                break;
            }

            if (tile_size > 16U * 1024U * 1024U) {
                break;
            }

            OPJ_BYTE* tile = static_cast<OPJ_BYTE*>(
                malloc(tile_size ? tile_size : 1));
            if (!tile) {
                break;
            }

            const OPJ_BOOL decoded =
                opj_decode_tile_data(codec, tile_index, tile, tile_size, stream);
            free(tile);
            if (!decoded) {
                break;
            }
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
    return 0;
}