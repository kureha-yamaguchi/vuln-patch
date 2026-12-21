#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

#include <vector>

struct MemFile {
    const uint8_t* data;
    size_t pos;
    size_t size;
};

static void QuietCallback(const char*, void*) {}

static OPJ_SIZE_T ReadCallback(void* dst, OPJ_SIZE_T count, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    if (file->pos >= file->size || count == 0)
        return static_cast<OPJ_SIZE_T>(-1);
    const size_t available = file->size - file->pos;
    const size_t n = count < available ? count : available;
    memcpy(dst, file->data + file->pos, n);
    file->pos += n;
    return static_cast<OPJ_SIZE_T>(n);
}

static OPJ_BOOL SeekCallback(OPJ_OFF_T offset, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T SkipCallback(OPJ_OFF_T count, void* user) {
    MemFile* file = static_cast<MemFile*>(user);
    file->pos += static_cast<size_t>(count);
    return count;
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

static uint32_t Get32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

/* The tile origin and dimensions select the single-tile decode path. The
 * image geometry, sampling factors, decomposition count, transform and tile
 * payload still come from the fuzz input. */
static std::vector<uint8_t> MakeSingleTile(const uint8_t* data, size_t size) {
    std::vector<uint8_t> out;
    Put16(out, 0xff4f);                    // SOC

    Put16(out, 0xff51);                    // SIZ
    Put16(out, 47);                        // Three components
    Put16(out, 0);                         // Rsiz
    Put32(out, Get32(data + 8));           // Xsiz
    Put32(out, Get32(data + 12));          // Ysiz
    Put32(out, 0);                         // XOsiz
    Put32(out, 0);                         // YOsiz
    Put32(out, Get32(data + 8));           // XTsiz: one tile
    Put32(out, Get32(data + 12));          // YTsiz: one tile
    Put32(out, 0);                         // XTOsiz
    Put32(out, 0);                         // YTOsiz
    Put16(out, 3);                         // Csiz
    out.insert(out.end(), data + 42, data + 51); // SSiz, XRsiz, YRsiz

    Put16(out, 0xff52);                    // COD
    Put16(out, 12);
    out.push_back(0);                      // Scod
    out.push_back(0);                      // LRCP
    Put16(out, 1);                         // One quality layer
    out.push_back(0);                      // No MCT
    out.push_back(data[46]);               // Decomposition levels
    out.push_back(4);                      // Code-block width exponent
    out.push_back(4);                      // Code-block height exponent
    out.push_back(0);                      // Code-block style
    out.push_back(data[50]);               // Wavelet transform

    const unsigned levels = data[46];
    const unsigned steps = levels <= 32 ? 3 * levels + 1 : 1;
    Put16(out, 0xff5c);                    // QCD
    Put16(out, 3 + steps);
    out.push_back(0x40);                   // No quantization
    for (unsigned i = 0; i < steps; ++i)
        out.push_back(0x40);

    const size_t payload_offset = 64;
    const size_t supplied = size > payload_offset ? size - payload_offset : 0;
    const size_t payload_size = supplied < 4096 ? supplied : 4096;
    const uint32_t tile_length = static_cast<uint32_t>(14 + 128 + payload_size);

    Put16(out, 0xff90);                    // SOT
    Put16(out, 10);
    Put16(out, 0);                         // Tile zero
    Put32(out, tile_length);
    out.push_back(0);                      // Tile-part zero
    out.push_back(1);                      // One tile part
    Put16(out, 0xff93);                    // SOD
    out.insert(out.end(), 128, 0);         // Empty packet headers
    if (payload_size)
        out.insert(out.end(), data + payload_offset,
                   data + payload_offset + payload_size);
    Put16(out, 0xffd9);                    // EOC
    return out;
}

static void Decode(const uint8_t* data, size_t size, bool selected_tile) {
    MemFile file = {data, 0, size};
    opj_dparameters_t parameters;
    opj_set_default_decoder_parameters(&parameters);

    opj_codec_t* codec = opj_create_decompress(OPJ_CODEC_J2K);
    if (!codec)
        return;
    opj_set_error_handler(codec, QuietCallback, nullptr);
    opj_set_warning_handler(codec, QuietCallback, nullptr);
    opj_set_info_handler(codec, QuietCallback, nullptr);

    if (!opj_setup_decoder(codec, &parameters)) {
        opj_destroy_codec(codec);
        return;
    }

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
        if (selected_tile) {
            // A separate public entry path through the single-tile decoder.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static const uint8_t soc[] = {0xff, 0x4f};
    if (size < sizeof(soc) || memcmp(data, soc, sizeof(soc)) != 0)
        return 0;

    // Exercise the constructed single-tile paths before the anchored call:
    // the recorded input crashes during that call on the vulnerable build.
    if (size >= 64) {
        const std::vector<uint8_t> tile = MakeSingleTile(data, size);
        Decode(tile.data(), tile.size(), false);
        Decode(tile.data(), tile.size(), true);
    }

    // Preserve the reference target's raw, unconsumed J2K byte stream and
    // default decoder settings for the recorded PoC.
    Decode(data, size, false);
    return 0;
}