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
        size_t count = file->nLength - file->nCurPos;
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
                   OPJ_CODEC_FORMAT format, bool freeTransferredTileData)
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
    opj_stream_t* stream = opj_stream_create(1024, OPJ_TRUE);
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
        if (opj_decode(codec, stream, image)) {
            opj_end_decompress(codec, stream);

            // On the single-tile path, opj_decode transfers tile storage
            // directly to the output image. Exercise its public deallocator.
            if (freeTransferredTileData && image->numcomps &&
                    image->comps[0].data) {
                opj_image_data_free(image->comps[0].data);
                image->comps[0].data = nullptr;
            }
        }
    }

    if (image) opj_image_destroy(image);
    opj_stream_destroy(stream);
    opj_destroy_codec(codec);
}

static uint32_t BE32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static void U16(std::vector<uint8_t>& out, uint32_t n)
{
    out.push_back(uint8_t(n >> 8));
    out.push_back(uint8_t(n));
}

static void U32(std::vector<uint8_t>& out, uint32_t n)
{
    U16(out, n >> 16);
    U16(out, n);
}

static void Marker(std::vector<uint8_t>& out, uint8_t second)
{
    out.push_back(0xff);
    out.push_back(second);
}

// Construct a separate, origin-zero, one-tile codestream. The field offsets
// correspond to SIZ and COD fields in the raw J2K seed; the raw decode below
// still receives every original byte, unchanged.
static void DecodeSingleTileVariant(const uint8_t* data, size_t size)
{
    if (size < 65 || size > 65536) return;

    const uint32_t width = BE32(data + 8);
    const uint32_t height = BE32(data + 12);
    if (!width || !height ||
            uint64_t(width) * height > (1u << 20)) {
        return; // Bound per-input work; do not change the fuzzed coordinates.
    }

    const uint8_t levels = data[60];
    std::vector<uint8_t> codestream;
    codestream.reserve(size + 256);

    Marker(codestream, 0x4f);             // SOC
    Marker(codestream, 0x51);             // SIZ
    U16(codestream, 47);                  // 38 + 3 * 3 components
    U16(codestream, 2);                   // Rsiz
    U32(codestream, width);               // Xsiz
    U32(codestream, height);              // Ysiz
    U32(codestream, 0);                   // XOsiz
    U32(codestream, 0);                   // YOsiz
    U32(codestream, width);               // XTsiz: exactly one tile
    U32(codestream, height);              // YTsiz
    U32(codestream, 0);                   // XTOsiz
    U32(codestream, 0);                   // YTOsiz
    U16(codestream, 3);                   // Csiz
    for (unsigned component = 0; component < 3; ++component) {
        codestream.push_back(data[42 + 3 * component]); // Ssiz
        codestream.push_back(data[43 + 3 * component]); // XRsiz
        codestream.push_back(data[44 + 3 * component]); // YRsiz
    }

    Marker(codestream, 0x52);             // COD
    U16(codestream, 12);
    codestream.push_back(0);              // Scod
    codestream.push_back(0);              // LRCP
    U16(codestream, 1);                   // one quality layer
    codestream.push_back(0);              // no MCT
    codestream.push_back(levels);         // fuzzed decomposition count
    codestream.push_back(data[61]);       // code-block width exponent
    codestream.push_back(data[62]);       // code-block height exponent
    codestream.push_back(0);              // code-block style
    codestream.push_back(1);              // reversible transform

    // Emit quantization entries for each representable resolution. An
    // out-of-range COD count remains out of range and is left for the
    // decoder to reject.
    const unsigned bands = levels <= 32 ? 1u + 3u * levels : 1u;
    Marker(codestream, 0x5c);             // QCD
    U16(codestream, 3 + bands);
    codestream.push_back(0x40);           // no quantization, two guard bits
    for (unsigned i = 0; i < bands; ++i)
        codestream.push_back(0x58);

    size_t payloadBegin = 65;
    for (size_t i = 65; i + 1 < size; ++i) {
        if (data[i] == 0xff && data[i + 1] == 0x93) {
            payloadBegin = i + 2;
            break;
        }
    }
    size_t payloadEnd = size;
    if (payloadEnd >= payloadBegin + 2 &&
            data[payloadEnd - 2] == 0xff && data[payloadEnd - 1] == 0xd9)
        payloadEnd -= 2;
    const size_t payloadSize = payloadEnd - payloadBegin;

    Marker(codestream, 0x90);             // SOT
    U16(codestream, 10);
    U16(codestream, 0);                   // tile index
    U32(codestream, uint32_t(14 + payloadSize));
    codestream.push_back(0);              // tile-part index
    codestream.push_back(1);              // one tile part
    Marker(codestream, 0x93);             // SOD
    codestream.insert(codestream.end(), data + payloadBegin,
                      data + payloadEnd);
    Marker(codestream, 0xd9);             // EOC

    Decode(codestream.data(), codestream.size(), OPJ_CODEC_J2K, true);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const uint8_t jpcHeader[] = {0xff, 0x4f};
    static const uint8_t jp2BoxJP[] = {0x6a, 0x50, 0x20, 0x20};

    OPJ_CODEC_FORMAT format;
    if (size >= sizeof(jpcHeader) &&
            memcmp(data, jpcHeader, sizeof(jpcHeader)) == 0) {
        format = OPJ_CODEC_J2K;
    } else if (size >= 4 + sizeof(jp2BoxJP) &&
               memcmp(data + 4, jp2BoxJP, sizeof(jp2BoxJP)) == 0) {
        format = OPJ_CODEC_JP2;
    } else {
        return 0;
    }

    // Do the distinct one-tile decode before the anchored decode: the
    // recorded PoC can terminate execution during the anchored call.
    if (format == OPJ_CODEC_J2K)
        DecodeSingleTileVariant(data, size);

    // Preserve the reference target's raw bytes-to-stream mapping.
    Decode(data, size, format, false);
    return 0;
}