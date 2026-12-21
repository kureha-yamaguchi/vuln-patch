#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* data;
    size_t pos;
    size_t length;
};

static void MessageCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T count, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    if (file->pos >= file->length || count == 0)
        return static_cast<OPJ_SIZE_T>(-1);

    const size_t available = file->length - file->pos;
    const size_t n = count < available ? count : available;
    memcpy(buffer, file->data + file->pos, n);
    file->pos += n;
    return n;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T count, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->pos += count;
    return count;
}

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool get_tile)
{
    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;

    opj_set_error_handler(codec, MessageCallback, nullptr);
    opj_set_warning_handler(codec, MessageCallback, nullptr);
    opj_set_info_handler(codec, MessageCallback, nullptr);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1000, OPJ_TRUE);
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
        if (get_tile) {
            opj_get_decoded_tile(codec, stream, image, 0);
        } else if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image)
        opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t ReadBE32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size > (1U << 20))
        return 0;

    OPJ_CODEC_FORMAT format;
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 8 &&
               memcmp(data + 4, "\x6a\x50\x20\x20", 4) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K && size >= 42 &&
        data[2] == 0xff && data[3] == 0x51) {
        // Preserve the fuzzed SIZ component sampling, COD resolution and
        // transform settings, QCD, and tile payload. Change only the SIZ
        // grid relationships needed to make tile zero cover the image.
        const uint32_t width = ReadBE32(data + 8);
        const uint32_t height = ReadBE32(data + 12);
        if (width && height && width <= 65536 && height <= 65536 &&
            uint64_t(width) * height <= (1U << 18)) {
            std::vector<uint8_t> single(data, data + size);
            memset(single.data() + 16, 0, 8);              // image origin
            memcpy(single.data() + 24, single.data() + 8, 8); // tile size
            memset(single.data() + 32, 0, 8);              // tile origin

            // Exercise the whole-single-tile decode path before the
            // unchanged PoC decode can encounter its original fault.
            Decode(single.data(), single.size(), OPJ_CODEC_J2K, false);

            // A fresh decoder also exercises tile retrieval with the same
            // fuzz-controlled geometry and compressed tile part.
            Decode(single.data(), single.size(), OPJ_CODEC_J2K, true);
        }
    }

    // The anchor receives every original byte, without a prefix or rewrite.
    Decode(data, size, format, false);
    return 0;
}