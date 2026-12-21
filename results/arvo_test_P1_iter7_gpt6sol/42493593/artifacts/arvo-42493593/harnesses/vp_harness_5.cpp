#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* data;
    size_t position;
    size_t length;
};

static void MessageCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T count, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    if (file->position >= file->length || count == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }

    size_t available = file->length - file->position;
    size_t n = count < available ? static_cast<size_t>(count) : available;
    memcpy(buffer, file->data + file->position, n);
    file->position += n;
    return static_cast<OPJ_SIZE_T>(n);
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    if (offset < 0 || static_cast<uint64_t>(offset) > file->length) {
        return OPJ_FALSE;
    }
    file->position = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T offset, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    if (offset < 0) {
        if (static_cast<uint64_t>(-(offset + 1)) + 1 > file->position) {
            return static_cast<OPJ_OFF_T>(-1);
        }
        file->position -= static_cast<size_t>(-(offset + 1)) + 1;
    } else {
        if (static_cast<uint64_t>(offset) > file->length - file->position) {
            return static_cast<OPJ_OFF_T>(-1);
        }
        file->position += static_cast<size_t>(offset);
    }
    return offset;
}

static opj_stream_t* MakeStream(MemFile* file)
{
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (stream) {
        opj_stream_set_user_data(stream, file, NULL);
        opj_stream_set_user_data_length(stream, file->length);
        opj_stream_set_read_function(stream, ReadCallback);
        opj_stream_set_seek_function(stream, SeekCallback);
        opj_stream_set_skip_function(stream, SkipCallback);
    }
    return stream;
}

static opj_codec_t* MakeDecoder()
{
    opj_codec_t* codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec) {
        return NULL;
    }

    opj_set_error_handler(codec, MessageCallback, NULL);
    opj_set_warning_handler(codec, MessageCallback, NULL);
    opj_set_info_handler(codec, MessageCallback, NULL);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return NULL;
    }
    return codec;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t soc[] = {0xff, 0x4f};
    if (size < sizeof(soc) || memcmp(data, soc, sizeof(soc)) != 0) {
        return 0;
    }

    // First take the explicit tile-header/tile-data route. The entire input,
    // including its SIZ, COD and tile-part bytes, remains the raw codestream.
    {
        MemFile file = {data, 0, size};
        opj_stream_t* stream = MakeStream(&file);
        opj_codec_t* codec = MakeDecoder();
        opj_image_t* image = NULL;

        if (stream && codec && opj_read_header(stream, codec, &image)) {
            for (unsigned int attempt = 0; attempt < 4; ++attempt) {
                OPJ_UINT32 tile_index = 0, tile_size = 0, components = 0;
                OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                OPJ_BOOL go_on = OPJ_FALSE;

                if (!opj_read_tile_header(codec, stream, &tile_index,
                                          &tile_size, &x0, &y0, &x1, &y1,
                                          &components, &go_on) || !go_on) {
                    break;
                }

                // Bound harness-owned output storage, not codestream geometry.
                if (tile_size > 16U * 1024U * 1024U) {
                    break;
                }
                std::vector<OPJ_BYTE> output(tile_size ? tile_size : 1);
                if (!opj_decode_tile_data(codec, tile_index, output.data(),
                                          tile_size, stream)) {
                    break;
                }
            }
        }

        if (image) opj_image_destroy(image);
        if (codec) opj_destroy_codec(codec);
        if (stream) opj_stream_destroy(stream);
    }

    // Preserve the reference whole-image call path as an anchor: the same
    // unmodified PoC bytes are supplied to a fresh decoder and stream.
    {
        MemFile file = {data, 0, size};
        opj_stream_t* stream = MakeStream(&file);
        opj_codec_t* codec = MakeDecoder();
        opj_image_t* image = NULL;

        if (stream && codec && opj_read_header(stream, codec, &image)) {
            if (opj_decode(codec, stream, image)) {
                opj_end_decompress(codec, stream);
            }
        }

        if (image) opj_image_destroy(image);
        if (codec) opj_destroy_codec(codec);
        if (stream) opj_stream_destroy(stream);
    }

    return 0;
}