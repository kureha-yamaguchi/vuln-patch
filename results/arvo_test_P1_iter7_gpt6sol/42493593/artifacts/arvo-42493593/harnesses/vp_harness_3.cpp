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

static OPJ_SIZE_T ReadCallback(void *buffer, OPJ_SIZE_T bytes, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    if (file->nCurPos >= file->nLength || bytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);

    size_t available = file->nLength - file->nCurPos;
    size_t count = bytes < available ? static_cast<size_t>(bytes) : available;
    memcpy(buffer, file->pabyData + file->nCurPos, count);
    file->nCurPos += count;
    return static_cast<OPJ_SIZE_T>(count);
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T position, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    file->nCurPos = static_cast<size_t>(position);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    file->nCurPos += static_cast<size_t>(bytes);
    return bytes;
}

static void Decode(const uint8_t *data, size_t size,
                   OPJ_CODEC_FORMAT format, bool explicit_tiles)
{
    MemFile file = {data, 0, size};

    OPJ_STREAM stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream)
        return;

    opj_stream_set_user_data(stream, &file, nullptr);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t *codec = opj_create_decompress(format);
    if (!codec) {
        opj_stream_destroy(stream);
        return;
    }

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_image_t *image = nullptr;
    if (opj_setup_decoder(codec, &parameters) &&
            opj_read_header(stream, codec, &image)) {
        // Keep the original codestream bytes and full-area decode settings.
        if (opj_set_decode_area(codec, image, 0, 0, 0, 0)) {
            if (explicit_tiles) {
                for (unsigned attempt = 0; attempt < 32; ++attempt) {
                    OPJ_UINT32 tile_index = 0;
                    OPJ_UINT32 tile_size = 0;
                    OPJ_UINT32 components = 0;
                    OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                    OPJ_BOOL more = OPJ_FALSE;

                    // The stream is the second argument of the public API.
                    if (!opj_read_tile_header(codec, stream, &tile_index,
                                              &tile_size, &x0, &y0, &x1, &y1,
                                              &components, &more) || !more)
                        break;

                    if (tile_size > 8U * 1024U * 1024U)
                        break;

                    std::vector<OPJ_BYTE> tile(
                        tile_size ? static_cast<size_t>(tile_size) : 1U);
                    if (!opj_decode_tile_data(codec, tile_index, tile.data(),
                                              tile_size, stream))
                        break;
                }
            } else if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint8_t j2k_header[] = {0xff, 0x4f};
    static const uint8_t jp2_box_jp[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(j2k_header) &&
            memcmp(data, j2k_header, sizeof(j2k_header)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_box_jp) &&
               memcmp(data + 4, jp2_box_jp, sizeof(jp2_box_jp)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Explore the explicit tile-data route first, using the entire PoC
    // unchanged. Then retain the reference whole-image route as the anchor.
    if (format == OPJ_CODEC_J2K)
        Decode(data, size, format, true);
    Decode(data, size, format, false);
    return 0;
}