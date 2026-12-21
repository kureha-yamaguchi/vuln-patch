#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t *data;
    size_t pos;
    size_t size;
};

static void MessageCallback(const char *, void *) {}

static OPJ_SIZE_T ReadCallback(void *buffer, OPJ_SIZE_T bytes, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    if (bytes == 0 || file->pos >= file->size)
        return static_cast<OPJ_SIZE_T>(-1);

    size_t available = file->size - file->pos;
    size_t count = bytes < available ? static_cast<size_t>(bytes) : available;
    memcpy(buffer, file->data + file->pos, count);
    file->pos += count;
    return static_cast<OPJ_SIZE_T>(count);
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    if (offset < 0 || static_cast<uint64_t>(offset) > file->size)
        return OPJ_FALSE;
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T offset, void *user_data)
{
    MemFile *file = static_cast<MemFile *>(user_data);
    if (offset < 0 || static_cast<uint64_t>(offset) > file->size - file->pos)
        return static_cast<OPJ_OFF_T>(-1);
    file->pos += static_cast<size_t>(offset);
    return offset;
}

static void Decode(const uint8_t *data, size_t size,
                   OPJ_CODEC_FORMAT format, bool explicit_tiles)
{
    MemFile file = {data, 0, size};
    opj_stream_t *stream = opj_stream_create(1024, OPJ_TRUE);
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

    opj_set_error_handler(codec, MessageCallback, nullptr);
    opj_set_warning_handler(codec, MessageCallback, nullptr);
    opj_set_info_handler(codec, MessageCallback, nullptr);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_image_t *image = nullptr;
    if (opj_setup_decoder(codec, &parameters) &&
        opj_read_header(stream, codec, &image)) {
        if (explicit_tiles) {
            // This route uses the private-image bounds in opj_j2k_decode_tile,
            // rather than the output-image bounds used by opj_decode.
            for (unsigned int attempt = 0; attempt < 8; ++attempt) {
                OPJ_UINT32 tile_index = 0, tile_size = 0, components = 0;
                OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                OPJ_BOOL go_on = OPJ_FALSE;

                if (!opj_read_tile_header(codec, stream, &tile_index,
                                          &tile_size, &x0, &y0, &x1, &y1,
                                          &components, &go_on) ||
                    !go_on)
                    break;

                // Bound harness-owned storage, not the codestream's geometry.
                if (tile_size > 16U * 1024U * 1024U)
                    break;
                std::vector<OPJ_BYTE> tile(tile_size ? tile_size : 1);
                if (!opj_decode_tile_data(codec, tile_index, tile.data(),
                                          tile_size, stream))
                    break;
            }
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_destroy_codec(codec);
    opj_stream_destroy(stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 1024U * 1024U)
        return 0;

    OPJ_CODEC_FORMAT format;
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 8 && memcmp(data + 4, "jP  ", 4) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Feed the entire original input unchanged to both decoders. Try the
    // explicit tile route first; retain the reference whole-image route so
    // the recorded PoC remains an effective seed.
    if (format == OPJ_CODEC_J2K)
        Decode(data, size, format, true);
    Decode(data, size, format, false);
    return 0;
}