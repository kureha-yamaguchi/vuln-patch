#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>

typedef struct {
    const uint8_t *pabyData;
    size_t nCurPos;
    size_t nLength;
} MemFile;

static void ErrorCallback(const char *, void *) {}
static void WarningCallback(const char *, void *) {}
static void InfoCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void *buffer, OPJ_SIZE_T requested, void *user)
{
    MemFile *file = static_cast<MemFile *>(user);
    if (file->nCurPos >= file->nLength || requested == 0)
        return static_cast<OPJ_SIZE_T>(-1);

    size_t available = file->nLength - file->nCurPos;
    size_t count = requested < available ? requested : available;
    memcpy(buffer, file->pabyData + file->nCurPos, count);
    file->nCurPos += count;
    return count;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T position, void *user)
{
    MemFile *file = static_cast<MemFile *>(user);
    file->nCurPos = static_cast<size_t>(position);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T count, void *user)
{
    MemFile *file = static_cast<MemFile *>(user);
    file->nCurPos += count;
    return count;
}

static opj_stream_t *MakeStream(MemFile *file)
{
    opj_stream_t *stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream)
        return NULL;

    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);
    opj_stream_set_user_data(stream, file, NULL);
    opj_stream_set_user_data_length(stream, file->nLength);
    return stream;
}

static opj_codec_t *MakeDecoder(OPJ_CODEC_FORMAT format)
{
    opj_codec_t *codec = opj_create_decompress(format);
    if (!codec)
        return NULL;

    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return NULL;
    }
    return codec;
}

/* Explicit tile-header/tile-data route: unlike opj_decode(), this reaches
 * opj_j2k_decode_tile with no whole-image output buffer. */
static void DecodeTiles(const uint8_t *data, size_t size)
{
    MemFile file = {data, 0, size};
    opj_stream_t *stream = MakeStream(&file);
    if (!stream)
        return;

    opj_codec_t *codec = MakeDecoder(OPJ_CODEC_J2K);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }

    opj_image_t *image = NULL;
    if (opj_read_header(stream, codec, &image)) {
        for (unsigned attempt = 0; attempt < 4; ++attempt) {
            OPJ_UINT32 tile_index = 0, tile_size = 0, components = 0;
            OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            OPJ_BOOL go_on = OPJ_FALSE;

            if (!opj_read_tile_header(codec, stream, &tile_index, &tile_size,
                                      &x0, &y0, &x1, &y1, &components,
                                      &go_on))
                break;
            if (!go_on)
                break;

            /* Bound only the harness-owned output allocation, not any SIZ,
             * sampling, resolution, or tile-coordinate field. */
            if (tile_size > 64U * 1024U * 1024U)
                break;
            OPJ_BYTE *output = static_cast<OPJ_BYTE *>(
                malloc(tile_size ? tile_size : 1));
            if (!output)
                break;

            OPJ_BOOL decoded =
                opj_decode_tile_data(codec, tile_index, output, tile_size,
                                     stream);
            free(output);
            if (!decoded)
                break;
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

/* Preserve the reference target's unmodified input-to-stream mapping as
 * well. These calls use separate decoder state from the explicit-tile route. */
static void DecodeWhole(const uint8_t *data, size_t size,
                        OPJ_CODEC_FORMAT format, unsigned area_mode)
{
    MemFile file = {data, 0, size};
    opj_stream_t *stream = MakeStream(&file);
    if (!stream)
        return;

    opj_codec_t *codec = MakeDecoder(format);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }

    opj_image_t *image = NULL;
    if (opj_read_header(stream, codec, &image) && image) {
        OPJ_BOOL ready = OPJ_TRUE;
        if (area_mode == 1) {
            ready = opj_set_decode_area(codec, image, image->x0, image->y0,
                                        image->x1, image->y1);
        } else if (area_mode == 2) {
            ready = opj_set_decode_area(codec, image, 0, 0, 0, 0);
        }
        if (ready && opj_decode(codec, stream, image))
            opj_end_decompress(codec, stream);
    }

    if (image)
        opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t jpc_header[] = {0xff, 0x4f};
    static const uint8_t jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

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

    if (format == OPJ_CODEC_J2K)
        DecodeTiles(data, size);

    DecodeWhole(data, size, format, 0);
    DecodeWhole(data, size, format, 1);
    DecodeWhole(data, size, format, 2);
    return 0;
}