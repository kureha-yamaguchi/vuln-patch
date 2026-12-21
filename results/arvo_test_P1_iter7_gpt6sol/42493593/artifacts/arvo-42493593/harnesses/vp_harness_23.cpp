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
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos = bytes;
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T bytes, void* user)
{
    MemFile* file = static_cast<MemFile*>(user);
    file->nCurPos += bytes;
    return bytes;
}

static void Decode(const uint8_t* data, size_t size, OPJ_CODEC_FORMAT format)
{
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(format);
    if (!codec) return;

    opj_set_error_handler(codec, ErrorCallback, nullptr);
    opj_set_warning_handler(codec, WarningCallback, nullptr);
    opj_set_info_handler(codec, InfoCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

    MemFile file = {data, 0, size};
    opj_stream_t* stream = opj_stream_default_create(OPJ_TRUE);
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
        if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);
        }
    }

    if (image) opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t BigEndian32(const uint8_t* p)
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

/* One tile at (0,0), covering the entire image: this selects the
 * single-tile branch of opj_j2k_decode_tiles. */
static void DecodeSingleTileVariant(const uint8_t* data, size_t size)
{
    if (size < 65 || size > 65536) return;

    const uint32_t width = BigEndian32(data + 8);
    const uint32_t height = BigEndian32(data + 12);

    /* Bound per-execution storage without changing the encoded coordinates. */
    if (width == 0 || height == 0 ||
        uint64_t(width) * height > 1000000) {
        return;
    }

    const uint8_t levels = data[62];
    const uint32_t steps = 1U + 3U * levels;
    std::vector<uint8_t> codestream;
    codestream.reserve(size + steps + 128);

    Put16(codestream, 0xff4f);  // SOC

    Put16(codestream, 0xff51);  // SIZ: one component, one tile
    Put16(codestream, 41);
    Put16(codestream, 0);
    Put32(codestream, width);
    Put32(codestream, height);
    Put32(codestream, 0);
    Put32(codestream, 0);
    Put32(codestream, width);
    Put32(codestream, height);
    Put32(codestream, 0);
    Put32(codestream, 0);
    Put16(codestream, 1);
    codestream.push_back(data[45]);  // Component precision/sign.
    codestream.push_back(data[46]);  // Horizontal sampling.
    codestream.push_back(data[47]);  // Vertical sampling.

    Put16(codestream, 0xff52);  // COD
    Put16(codestream, 12);
    codestream.push_back(0);    // Default precincts.
    codestream.push_back(0);    // LRCP.
    Put16(codestream, 1);       // One layer.
    codestream.push_back(0);    // No MCT.
    codestream.push_back(levels);
    codestream.push_back(4);    // Code-block width exponent.
    codestream.push_back(4);    // Code-block height exponent.
    codestream.push_back(0);    // Code-block style.
    codestream.push_back(1);    // Reversible transform.

    Put16(codestream, 0xff5c);  // QCD
    Put16(codestream, 3U + steps);
    codestream.push_back(0x40);
    for (uint32_t i = 0; i < steps; ++i) {
        codestream.push_back(0x50);
    }

    Put16(codestream, 0xff90);  // SOT
    Put16(codestream, 10);
    Put16(codestream, 0);
    Put32(codestream, static_cast<uint32_t>(14 + 33 + size - 65));
    codestream.push_back(0);
    codestream.push_back(1);
    Put16(codestream, 0xff93);  // SOD

    /* Empty packets make the seed's tile independently decodable; subsequent
     * fuzz bytes remain available as tile-part data. */
    codestream.insert(codestream.end(), 33, 0);
    codestream.insert(codestream.end(), data + 65, data + size);
    Put16(codestream, 0xffd9);  // EOC

    Decode(codestream.data(), codestream.size(), OPJ_CODEC_J2K);
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    return 0;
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

    if (format == OPJ_CODEC_J2K) {
        DecodeSingleTileVariant(data, size);
    }

    /* Preserve the reference target's unmodified, full-length input mapping.
     * In particular, the recorded codestream is not consumed as variant
     * metadata before this decode. */
    Decode(data, size, format);
    return 0;
}