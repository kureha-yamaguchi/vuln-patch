#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* pabyData;
    size_t nCurPos;
    size_t nLength;
};

static void ErrorCallback(const char*, void*) {}
static void WarningCallback(const char*, void*) {}
static void InfoCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* buffer, OPJ_SIZE_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    if (file->nCurPos >= file->nLength) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    if (file->nCurPos + bytes >= file->nLength) {
        const size_t available = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, available);
        file->nCurPos = file->nLength;
        return available;
    }
    if (bytes == 0) {
        return static_cast<OPJ_SIZE_T>(-1);
    }
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) {
        return;
    }
    opj_set_error_handler(codec, ErrorCallback, NULL);
    opj_set_warning_handler(codec, WarningCallback, NULL);
    opj_set_info_handler(codec, InfoCallback, NULL);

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
    opj_stream_set_user_data(stream, &file, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_image_t* image = NULL;
    if (opj_read_header(stream, codec, &image)) {
        if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) {
        opj_image_destroy(image);
    }
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t Read32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void Put16(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

static void Put32(std::vector<uint8_t>& out, uint32_t value)
{
    out.push_back(static_cast<uint8_t>(value >> 24));
    out.push_back(static_cast<uint8_t>(value >> 16));
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value));
}

/*
 * Give the same fuzzed SIZ dimensions, component sampling, COD/QCD header
 * and tile payload a separate, single-tile decode. Unlike the raw-input
 * decode below, this codestream has the origin and tile bounds required by
 * opj_j2k_decode_tiles' single-tile, NULL-output-buffer path.
 */
static bool MakeSingleTile(const uint8_t* data, size_t size,
                           std::vector<uint8_t>& out)
{
    if (size < 51 || data[0] != 0xff || data[1] != 0x4f ||
        data[2] != 0xff || data[3] != 0x51 || size > 4096) {
        return false;
    }

    const uint32_t components = (uint32_t(data[40]) << 8) | data[41];
    if (components == 0 || components > 4 ||
        size < 42 + 3 * components) {
        return false;
    }

    const uint32_t width = Read32(data + 8);
    const uint32_t height = Read32(data + 12);
    if (width == 0 || height == 0 ||
        uint64_t(width) * height > 1000000) {
        return false;
    }
    for (uint32_t i = 0; i < components; ++i) {
        if (data[43 + 3 * i] == 0 || data[44 + 3 * i] == 0) {
            return false;
        }
    }

    out.push_back(0xff);
    out.push_back(0x4f);                 // SOC
    out.push_back(0xff);
    out.push_back(0x51);                 // SIZ
    Put16(out, 38 + 3 * components);
    out.push_back(data[6]);             // Rsiz
    out.push_back(data[7]);
    Put32(out, width);                   // Xsiz, Ysiz
    Put32(out, height);
    Put32(out, 0);                       // XOsiz, YOsiz
    Put32(out, 0);
    Put32(out, width);                   // One tile covers the image
    Put32(out, height);
    Put32(out, 0);                       // XTOsiz, YTOsiz
    Put32(out, 0);
    Put16(out, components);
    out.insert(out.end(), data + 42, data + 42 + 3 * components);

    // Retain the seed's COD/QCD and tile bytes when it has a tile part.
    // Only the container geometry and SOT are rebuilt.
    const size_t source_header_end = 42 + 3 * components;
    size_t sot = size;
    for (size_t i = source_header_end; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x90) {
            sot = i;
            break;
        }
    }
    if (sot == size || sot < source_header_end || sot + 12 > size) {
        return false;
    }

    size_t sod = size;
    for (size_t i = sot + 12; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            sod = i;
            break;
        }
    }
    if (sod == size) {
        return false;
    }

    out.insert(out.end(), data + source_header_end, data + sot);
    out.push_back(0xff);
    out.push_back(0x90);                 // SOT
    Put16(out, 10);
    Put16(out, 0);                       // Isot: the sole tile
    Put32(out, 0);                       // Psot: extends to EOC
    out.push_back(0);                    // TPsot
    out.push_back(1);                    // TNsot
    out.push_back(0xff);
    out.push_back(0x93);                 // SOD

    size_t payload_end = size;
    if (payload_end >= sod + 4 &&
        data[payload_end - 2] == 0xff && data[payload_end - 1] == 0xd9) {
        payload_end -= 2;
    }
    out.insert(out.end(), data + sod + 2, data + payload_end);
    out.push_back(0xff);
    out.push_back(0xd9);                 // EOC
    return true;
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OPJ_CODEC_FORMAT format;
    if (size >= 2 && data[0] == 0xff && data[1] == 0x4f) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 8 &&
               memcmp(data + 4, "jP  ", 4) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Exercise the single-tile fast path before the seeded raw decode.
    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> single_tile;
        if (MakeSingleTile(data, size, single_tile)) {
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K);
        }
    }

    // Preserve the reference target's unconsumed, unmodified byte mapping.
    Decode(data, size, format);
    return 0;
}