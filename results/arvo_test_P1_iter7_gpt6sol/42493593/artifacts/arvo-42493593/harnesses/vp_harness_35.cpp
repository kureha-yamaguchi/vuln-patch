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
        const size_t count = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, count);
        file->nCurPos = file->nLength;
        return count;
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

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool get_tile)
{
    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
    if (!stream) return;

    opj_stream_set_user_data(stream, &file, NULL);
    opj_stream_set_user_data_length(stream, size);
    opj_stream_set_read_function(stream, ReadCallback);
    opj_stream_set_seek_function(stream, SeekCallback);
    opj_stream_set_skip_function(stream, SkipCallback);

    opj_codec_t* codec = opj_create_decompress(format);
    if (codec) {
        opj_set_error_handler(codec, ErrorCallback, NULL);
        opj_set_warning_handler(codec, WarningCallback, NULL);
        opj_set_info_handler(codec, InfoCallback, NULL);

        opj_dparameters_t parameters;
        opj_set_default_decoder_parameters(&parameters);
        if (opj_setup_decoder(codec, &parameters)) {
            opj_image_t* image = NULL;
            if (opj_read_header(stream, codec, &image) && image) {
                OPJ_BOOL decoded = get_tile
                    ? opj_get_decoded_tile(codec, stream, image, 0)
                    : opj_decode(codec, stream, image);
                if (decoded) opj_end_decompress(codec, stream);
            }
            if (image) opj_image_destroy(image);
        }
        opj_destroy_codec(codec);
    }
    opj_stream_destroy(stream);
}

static void Put16(std::vector<uint8_t>& out, unsigned value)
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

static uint32_t Get32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void BuildSingleTile(const uint8_t* data, size_t size,
                            std::vector<uint8_t>& out)
{
    // Take the PoC's SIZ dimensions, component descriptions and a COD
    // resolution byte without restricting their representable values.
    const uint32_t width = Get32(data + 8);
    const uint32_t height = Get32(data + 12);
    const unsigned levels = data[62];

    size_t payload_begin = 64;
    for (size_t i = 51; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload_begin = i + 2;
            break;
        }
    }
    if (payload_begin > size) payload_begin = size;
    size_t payload_end = size;
    if (payload_end >= payload_begin + 2 &&
        data[payload_end - 2] == 0xff && data[payload_end - 1] == 0xd9) {
        payload_end -= 2;
    }

    Put16(out, 0xff4f);                 // SOC
    Put16(out, 0xff51);                 // SIZ
    Put16(out, 47);                     // Three component descriptions
    Put16(out, 0);                      // Rsiz
    Put32(out, width);                  // Xsiz
    Put32(out, height);                 // Ysiz
    Put32(out, 0);                      // Image origin
    Put32(out, 0);
    Put32(out, width);                  // Exactly one tile, at origin zero
    Put32(out, height);
    Put32(out, 0);                      // Tile origin
    Put32(out, 0);
    Put16(out, 3);
    out.insert(out.end(), data + 42, data + 51);

    Put16(out, 0xff52);                 // COD
    Put16(out, 12);
    out.push_back(0);                   // Default precincts
    out.push_back(0);                   // LRCP
    Put16(out, 1);                      // One quality layer
    out.push_back(0);                   // No MCT
    out.push_back(static_cast<uint8_t>(levels));
    out.push_back(4);                   // Code-block dimensions
    out.push_back(4);
    out.push_back(0);
    out.push_back(1);                   // Reversible transform

    Put16(out, 0xff5c);                 // QCD
    Put16(out, 4 + 3 * levels);
    out.push_back(0x40);                // Scalar, no quantization
    for (unsigned i = 0; i < 1 + 3 * levels; ++i) {
        out.push_back(0x58);
    }

    Put16(out, 0xff90);                 // SOT: one tile part
    Put16(out, 10);
    Put16(out, 0);
    Put32(out, static_cast<uint32_t>(14 + payload_end - payload_begin));
    out.push_back(0);
    out.push_back(1);
    Put16(out, 0xff93);                 // SOD
    out.insert(out.end(), data + payload_begin, data + payload_end);
    Put16(out, 0xffd9);                 // EOC
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    OPJ_CODEC_FORMAT format;
    static const uint8_t j2k_magic[] = {0xff, 0x4f};
    static const uint8_t jp2_magic[] = {0x6a, 0x50, 0x20, 0x20};

    if (size >= sizeof(j2k_magic) &&
        memcmp(data, j2k_magic, sizeof(j2k_magic)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2_magic) &&
               memcmp(data + 4, jp2_magic, sizeof(jp2_magic)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    if (format == OPJ_CODEC_J2K && size >= 64 && size <= 8192) {
        const uint32_t width = Get32(data + 8);
        const uint32_t height = Get32(data + 12);

        // Avoid constructing images too large for a fast fuzz iteration;
        // qualifying geometry is emitted unchanged.
        if (width && height && width <= 1048576 &&
            height <= 1048576 / width) {
            std::vector<uint8_t> single_tile;
            single_tile.reserve(size + 1024);
            BuildSingleTile(data, size, single_tile);

            // The first decode selects the whole-single-tile fast path.
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   false);
            // Independently exercise tile selection on the same geometry.
            Decode(single_tile.data(), single_tile.size(), OPJ_CODEC_J2K,
                   true);
        }
    }

    // Preserve the reference target's raw, unconsumed input-to-stream mapping.
    Decode(data, size, format, false);
    return 0;
}