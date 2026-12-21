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

static void IgnoreMessage(const char*, void*) {}

static OPJ_SIZE_T Read(void* buffer, OPJ_SIZE_T requested, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    if (file->pos >= file->length || requested == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    size_t count = requested;
    if (count > file->length - file->pos)
        count = file->length - file->pos;
    memcpy(buffer, file->data + file->pos, count);
    file->pos += count;
    return count;
}

static OPJ_BOOL Seek(OPJ_OFF_T offset, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    if (offset < 0 || static_cast<uint64_t>(offset) > file->length)
        return OPJ_FALSE;
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T Skip(OPJ_OFF_T amount, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    if (amount < 0) {
        if (static_cast<uint64_t>(-(amount + 1)) + 1 > file->pos)
            return static_cast<OPJ_OFF_T>(-1);
    } else if (static_cast<uint64_t>(amount) > file->length - file->pos) {
        return static_cast<OPJ_OFF_T>(-1);
    }
    file->pos = static_cast<size_t>(
        static_cast<OPJ_OFF_T>(file->pos) + amount);
    return amount;
}

static void Decode(const uint8_t* bytes, size_t length,
                   OPJ_CODEC_FORMAT format, bool select_tile) {
    MemFile file = {bytes, 0, length};
    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;

    opj_set_error_handler(codec, IgnoreMessage, nullptr);
    opj_set_warning_handler(codec, IgnoreMessage, nullptr);
    opj_set_info_handler(codec, IgnoreMessage, nullptr);

    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);
    if (opj_setup_decoder(codec, &parameters)) {
        opj_stream_t* stream = opj_stream_create(4096, OPJ_TRUE);
        if (stream) {
            opj_stream_set_user_data(stream, &file, nullptr);
            opj_stream_set_user_data_length(stream, length);
            opj_stream_set_read_function(stream, Read);
            opj_stream_set_seek_function(stream, Seek);
            opj_stream_set_skip_function(stream, Skip);

            opj_image_t* image = nullptr;
            if (opj_read_header(stream, codec, &image) && image) {
                OPJ_BOOL decoded = select_tile
                    ? opj_get_decoded_tile(codec, stream, image, 0)
                    : opj_decode(codec, stream, image);
                if (decoded)
                    opj_end_decompress(codec, stream);
            }
            if (image)
                opj_image_destroy(image);
            opj_stream_destroy(stream);
        }
    }
    opj_destroy_codec(codec);
}

static uint32_t Get32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put16(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static std::vector<uint8_t> SingleTileCodestream(const uint8_t* data,
                                                  size_t size) {
    std::vector<uint8_t> out;
    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const uint8_t decompositions = data[62];
    const uint32_t bands = 3U * decompositions + 1U;

    // Preserve fuzz-controlled dimensions and component sampling, but make
    // the image and its sole tile coincide at (0, 0).
    Put16(out, 0xff4f);                 // SOC
    Put16(out, 0xff51);                 // SIZ
    Put16(out, 38 + 3 * 3);             // three components
    Put16(out, 0);                      // Rsiz
    Put32(out, width);                  // Xsiz
    Put32(out, height);                 // Ysiz
    Put32(out, 0);                      // XOsiz
    Put32(out, 0);                      // YOsiz
    Put32(out, width);                  // XTsiz
    Put32(out, height);                 // YTsiz
    Put32(out, 0);                      // XTOsiz
    Put32(out, 0);                      // YTOsiz
    Put16(out, 3);                      // Csiz
    for (unsigned i = 0; i < 3; ++i) {
        out.push_back(data[42 + 3 * i]); // precision and signedness
        out.push_back(data[43 + 3 * i]); // XRsiz, including unusual factors
        out.push_back(data[44 + 3 * i]); // YRsiz
    }

    Put16(out, 0xff52);                 // COD
    Put16(out, 12);
    out.push_back(0);                   // default precincts
    out.push_back(0);                   // LRCP
    Put16(out, 1);                      // one quality layer
    out.push_back(0);                   // no MCT
    out.push_back(decompositions);      // unmodified fuzz-controlled count
    out.push_back(4);                   // code-block width exponent minus 2
    out.push_back(4);                   // code-block height exponent minus 2
    out.push_back(0);                   // code-block style
    out.push_back(data[64] & 1);        // 9/7 or 5/3 transform

    Put16(out, 0xff5c);                 // QCD
    Put16(out, 3 + bands);
    out.push_back(0);                   // no quantization
    for (uint32_t i = 0; i < bands; ++i)
        out.push_back(0x50);

    // Reuse the fuzzed tile packet bytes when the input contains an SOD.
    // The original input is decoded separately, without this transformation.
    size_t payload_begin = 65;
    for (size_t i = 51; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload_begin = i + 2;
            break;
        }
    }
    if (payload_begin > size)
        payload_begin = size;
    size_t payload_end = size;
    if (payload_end >= payload_begin + 2 &&
        data[payload_end - 2] == 0xff && data[payload_end - 1] == 0xd9) {
        payload_end -= 2;
    }
    const size_t payload_length = payload_end - payload_begin;

    Put16(out, 0xff90);                 // SOT
    Put16(out, 10);                     // Lsot
    Put16(out, 0);                      // sole tile
    Put32(out, static_cast<uint32_t>(14 + payload_length));
    out.push_back(0);                   // first tile part
    out.push_back(1);                   // one tile part
    Put16(out, 0xff93);                 // SOD
    out.insert(out.end(), data + payload_begin, data + payload_end);
    Put16(out, 0xffd9);                 // EOC
    return out;
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65536)
        return 0;

    // Exercise the single-tile decode path before the unchanged PoC path:
    // on the vulnerable build, the latter may crash immediately.
    if (size >= 65) {
        std::vector<uint8_t> tile = SingleTileCodestream(data, size);
        Decode(tile.data(), tile.size(), OPJ_CODEC_J2K, false);

        // A fresh decoder takes the same constructed tile through the
        // public random-tile entry point as an additional bounds comparison.
        Decode(tile.data(), tile.size(), OPJ_CODEC_J2K, true);
    }

    OPJ_CODEC_FORMAT format;
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 8 && memcmp(data + 4, "jP  ", 4) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Preserve the reference harness's direct (data, size) stream mapping.
    Decode(data, size, format, false);
    return 0;
}