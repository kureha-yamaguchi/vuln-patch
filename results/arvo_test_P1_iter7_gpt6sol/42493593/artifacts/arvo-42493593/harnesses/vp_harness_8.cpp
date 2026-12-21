#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <stdlib.h>

struct MemFile {
    const uint8_t* data;
    size_t pos;
    size_t length;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    if (file->pos >= file->length) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (bytes >= file->length - file->pos) {
        const size_t available = file->length - file->pos;
        memcpy(buffer, file->data + file->pos, available);
        file->pos = file->length;
        return available;
    }
    if (bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(buffer, file->data + file->pos, bytes);
    file->pos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user_data)
{
    MemFile* file = static_cast<MemFile*>(user_data);
    file->pos += bytes;
    return bytes;
}

struct Decoder {
    MemFile file;
    opj_stream_t* stream;
    opj_codec_t* codec;
    opj_image_t* image;

    Decoder(const uint8_t* data, size_t size)
        : file{data, 0, size}, stream(NULL), codec(NULL), image(NULL)
    {
        codec = opj_create_decompress(OPJ_CODEC_J2K);
        if (!codec) return;

        opj_set_error_handler(codec, ErrorCallback, NULL);
        opj_set_warning_handler(codec, WarningCallback, NULL);
        opj_set_info_handler(codec, InfoCallback, NULL);

        opj_dparameters_t parameters;
        opj_set_default_decoder_parameters(&parameters);
        if (!opj_setup_decoder(codec, &parameters)) return;

        stream = opj_stream_create(4096, OPJ_TRUE);
        if (!stream) return;

        opj_stream_set_user_data(stream, &file, NULL);
        opj_stream_set_user_data_length(stream, size);
        opj_stream_set_read_function(stream, ReadCallback);
        opj_stream_set_seek_function(stream, SeekCallback);
        opj_stream_set_skip_function(stream, SkipCallback);
    }

    ~Decoder()
    {
        if (image) opj_image_destroy(image);
        if (stream) opj_stream_destroy(stream);
        if (codec) opj_destroy_codec(codec);
    }

    bool read_header()
    {
        return stream && opj_read_header(stream, codec, &image);
    }

    Decoder(const Decoder&) = delete;
    Decoder& operator=(const Decoder&) = delete;
};

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || data[0] != 0xff || data[1] != 0x4f ||
            size > 1024 * 1024) {
        return 0;
    }

    // Exercise the explicit tile API first. Its tile decoder uses the
    // private image for bounds rather than the whole-image output image.
    {
        Decoder decoder(data, size);
        if (decoder.read_header()) {
            for (unsigned attempt = 0; attempt < 8; ++attempt) {
                OPJ_UINT32 tile_index = 0, tile_size = 0, components = 0;
                OPJ_INT32 x0 = 0, y0 = 0, x1 = 0, y1 = 0;
                OPJ_BOOL go_on = OPJ_FALSE;

                if (!opj_read_tile_header(
                        decoder.codec, decoder.stream, &tile_index, &tile_size,
                        &x0, &y0, &x1, &y1, &components, &go_on) ||
                        !go_on) {
                    break;
                }

                if (tile_size > 16U * 1024U * 1024U) break;
                OPJ_BYTE* output = static_cast<OPJ_BYTE*>(
                    malloc(tile_size ? tile_size : 1));
                if (!output) break;

                const OPJ_BOOL decoded = opj_decode_tile_data(
                    decoder.codec, tile_index, output, tile_size,
                    decoder.stream);
                free(output);
                if (!decoded) break;
            }
        }
    }

    // Keep the recorded codestream intact for the reference whole-image
    // route, then explore area-of-interest windows on fresh decoders.
    static const OPJ_INT32 areas[][4] = {
        {0, 0, 0, 0},
        {0, 0, 1000, 1000},
        {0, 0, 1024, 1024},
        {0, 0, 256, 256},
        {0, 0, 64, 64}
    };

    for (unsigned mode = 0; mode <= sizeof(areas) / sizeof(areas[0]);
            ++mode) {
        Decoder decoder(data, size);
        if (!decoder.read_header()) continue;

        if (mode != 0) {
            const OPJ_INT32* area = areas[mode - 1];
            if (!opj_set_decode_area(decoder.codec, decoder.image,
                                     area[0], area[1], area[2], area[3])) {
                continue;
            }
        }

        if (opj_decode(decoder.codec, decoder.stream, decoder.image)) {
            opj_end_decompress(decoder.codec, decoder.stream);
        }
    }

    return 0;
}