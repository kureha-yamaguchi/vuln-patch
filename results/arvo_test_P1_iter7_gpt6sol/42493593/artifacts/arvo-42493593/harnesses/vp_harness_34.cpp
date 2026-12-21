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
    if (file->nCurPos >= file->nLength)
        return static_cast<OPJ_SIZE_T>(-1);
    if (file->nCurPos + bytes >= file->nLength) {
        size_t available = file->nLength - file->nCurPos;
        memcpy(buffer, file->pabyData + file->nCurPos, available);
        file->nCurPos = file->nLength;
        return available;
    }
    if (bytes == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    memcpy(buffer, file->pabyData + file->nCurPos, bytes);
    file->nCurPos += bytes;
    return bytes;
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user)
{
    static_cast<MemFile*>(user)->nCurPos = offset;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    static_cast<MemFile*>(user)->nCurPos += bytes;
    return bytes;
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
}

static void Decode(const uint8_t* data, size_t size,
                   OPJ_CODEC_FORMAT format, bool set_full_area)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec)
        return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_create(4096, OPJ_TRUE);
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
    if (opj_read_header(stream, codec, &image) && image) {
        if (!set_full_area ||
            opj_set_decode_area(codec, image, image->x0, image->y0,
                                image->x1, image->y1)) {
            if (opj_decode(codec, stream, image))
                opj_end_decompress(codec, stream);
        }
    }

    if (image)
        opj_image_destroy(image);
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
 * Rehouse the seed's component sampling, coding settings and packet bytes
 * in a one-tile, origin-zero codestream. In particular, XTsiz and YTsiz
 * equal the image dimensions: opj_decode can take decode_tiles' single-tile
 * path instead of the seed's multi-tile path.
 */
static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size)
{
    std::vector<uint8_t> out;
    if (size < 65 || size > 4096)
        return out;

    const uint32_t width = Read32(data + 8);
    const uint32_t height = Read32(data + 12);
    // Limit work in this additional branch, without rewriting either
    // fuzz-controlled coordinate. The unchanged-input decode has no such gate.
    if (!width || !height || uint64_t(width) * height > 524288)
        return out;

    out.reserve(size + 160);
    Put16(out, 0xff4f);               // SOC
    Put16(out, 0xff51);               // SIZ
    Put16(out, 47);                   // three component records
    Put16(out, 2);                    // Rsiz
    Put32(out, width);                // Xsiz
    Put32(out, height);               // Ysiz
    Put32(out, 0);                    // XOsiz
    Put32(out, 0);                    // YOsiz
    Put32(out, width);                // XTsiz
    Put32(out, height);               // YTsiz
    Put32(out, 0);                    // XTOsiz
    Put32(out, 0);                    // YTOsiz
    Put16(out, 3);                    // Csiz
    out.insert(out.end(), data + 42, data + 51); // precision and sampling

    Put16(out, 0xff52);               // COD
    Put16(out, 12);
    out.insert(out.end(), data + 55, data + 65);

    // Preserve a usable QCD from the seed when present; otherwise supply
    // one with step entries for the resolution count carried by COD.
    bool copied_qcd = false;
    for (size_t i = 65; i + 4 <= size && i < 128; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x5c) {
            size_t length = (size_t(data[i + 2]) << 8) | data[i + 3];
            if (length >= 3 && length <= size - i - 2) {
                out.insert(out.end(), data + i, data + i + 2 + length);
                copied_qcd = true;
            }
            break;
        }
        if (data[i] == 0xff && data[i + 1] == 0x90)
            break;
    }
    if (!copied_qcd) {
        const unsigned levels = data[60];
        const unsigned entries = 1 + 3 * (levels > 32 ? 32 : levels);
        Put16(out, 0xff5c);           // QCD
        Put16(out, 3 + entries);
        out.push_back(0x40);
        for (unsigned i = 0; i < entries; ++i)
            out.push_back(0x58);
    }

    size_t payload_begin = size;
    for (size_t i = 65; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payload_begin = i + 2;    // after the seed's SOD
            break;
        }
    }
    size_t payload_end = size;
    if (payload_begin < size && size >= 2 &&
        data[size - 2] == 0xff && data[size - 1] == 0xd9)
        payload_end -= 2;
    const size_t payload_size =
        payload_begin < payload_end ? payload_end - payload_begin : 0;

    Put16(out, 0xff90);               // sole SOT
    Put16(out, 10);
    Put16(out, 0);                    // Isot
    Put32(out, static_cast<uint32_t>(14 + payload_size));
    out.push_back(0);                 // TPsot
    out.push_back(1);                 // TNsot
    Put16(out, 0xff93);               // SOD
    if (payload_size)
        out.insert(out.end(), data + payload_begin, data + payload_end);
    Put16(out, 0xffd9);               // EOC
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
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

    // Do real single-tile work before the anchored decode: on the vulnerable
    // build the latter can terminate this invocation at the recorded crash.
    if (format == OPJ_CODEC_J2K) {
        std::vector<uint8_t> single = MakeSingleTile(data, size);
        if (!single.empty())
            Decode(single.data(), single.size(), OPJ_CODEC_J2K, false);
    }

    // The seed is passed intact, beginning at its SOC marker, with its exact
    // original length. No prefix is consumed or added.
    Decode(data, size, format, false);
    Decode(data, size, format, true);
    return 0;
}