#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include "openjpeg.h"

struct MemFile {
    const uint8_t *data;
    size_t pos;
    size_t size;
};

static void IgnoreMessage(const char *, void *) {}

static OPJ_SIZE_T Read(void *buffer, OPJ_SIZE_T count, void *user) {
    MemFile *file = static_cast<MemFile *>(user);
    if (file->pos >= file->size) return static_cast<OPJ_SIZE_T>(-1);
    if (count == 0) return static_cast<OPJ_SIZE_T>(-1);

    size_t available = file->size - file->pos;
    size_t n = count < available ? count : available;
    memcpy(buffer, file->data + file->pos, n);
    file->pos += n;
    return n;
}

static OPJ_BOOL Seek(OPJ_OFF_T offset, void *user) {
    MemFile *file = static_cast<MemFile *>(user);
    if (offset < 0) return OPJ_FALSE;
    file->pos = static_cast<size_t>(offset);
    return OPJ_TRUE;
}

static OPJ_OFF_T Skip(OPJ_OFF_T offset, void *user) {
    MemFile *file = static_cast<MemFile *>(user);
    if (offset < 0) {
        size_t backwards = static_cast<size_t>(-(offset + 1)) + 1;
        if (backwards > file->pos) return static_cast<OPJ_OFF_T>(-1);
        file->pos -= backwards;
    } else {
        size_t forwards = static_cast<size_t>(offset);
        if (forwards > SIZE_MAX - file->pos)
            return static_cast<OPJ_OFF_T>(-1);
        file->pos += forwards;
    }
    return offset;
}

static uint32_t ReadBE32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static uint64_t Boundary(uint64_t lo, uint64_t hi,
                         uint32_t origin, uint32_t step) {
    if (step && origin < hi && hi - 1 >= origin) {
        uint64_t b = uint64_t(origin) +
                     ((hi - 1 - origin) / step) * step;
        if (b > lo && b < hi) return b;
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64 || size > 262144) return 0;

    // The recorded codestream takes this path unchanged: its bytes and length
    // are passed directly to the same in-memory stream as the reference target.
    // If mutations damage the fixed prefix, restore only that prefix; SIZ
    // geometry, component sampling, COD, and tile-part bytes remain fuzzed.
    static const uint8_t prefix[] = {
        0xff, 0x4f, 0xff, 0x51, 0x00, 0x2f, 0x00, 0x02
    };
    uint8_t *repaired = nullptr;
    const uint8_t *codestream = data;
    if (memcmp(data, prefix, sizeof(prefix)) != 0) {
        repaired = new uint8_t[size];
        memcpy(repaired, data, size);
        memcpy(repaired, prefix, sizeof(prefix));
        codestream = repaired;
    }

    static struct Defaults {
        opj_dparameters_t parameters;
        Defaults() { opj_set_default_decoder_parameters(&parameters); }
    } defaults;

    opj_dparameters_t parameters = defaults.parameters;
    opj_codec_t *codec = opj_create_decompress(OPJ_CODEC_J2K);
    opj_stream_t *stream = nullptr;
    opj_image_t *image = nullptr;

    if (!codec) goto done;
    opj_set_error_handler(codec, IgnoreMessage, nullptr);
    opj_set_warning_handler(codec, IgnoreMessage, nullptr);
    opj_set_info_handler(codec, IgnoreMessage, nullptr);
    if (!opj_setup_decoder(codec, &parameters)) goto done;

    {
        MemFile file = {codestream, 0, size};
        stream = opj_stream_create(1024, OPJ_TRUE);
        if (!stream) goto done;
        opj_stream_set_user_data(stream, &file, nullptr);
        opj_stream_set_user_data_length(stream, size);
        opj_stream_set_read_function(stream, Read);
        opj_stream_set_seek_function(stream, Seek);
        opj_stream_set_skip_function(stream, Skip);

        if (opj_read_header(stream, codec, &image) && image &&
            image->numcomps && image->comps) {
            // Exercise a reduced-resolution decode as well as explicit AOI
            // bounds. The sampling byte varies the reduction without changing
            // the seed's codestream or restricting its geometry fields.
            OPJ_UINT32 reduction = 1U + (codestream[43] & 1U);
            if (opj_set_decoded_resolution_factor(codec, reduction)) {
                uint64_t x0 = image->x0, x1 = image->x1;
                uint64_t y0 = image->y0, y1 = image->y1;

                if (x0 < x1 && y0 < y1) {
                    // SIZ tile origins/sizes are read without normalising
                    // them. Prefer the last interior tile boundary, where a
                    // two-pixel AOI can map to an empty subsampled interval.
                    uint64_t bx = Boundary(
                        x0, x1, ReadBE32(codestream + 32),
                        ReadBE32(codestream + 24));
                    uint64_t by = Boundary(
                        y0, y1, ReadBE32(codestream + 36),
                        ReadBE32(codestream + 28));

                    if (!bx) {
                        uint32_t dx = image->comps[0].dx;
                        if (dx) {
                            uint64_t b = (x0 / dx + 1) * uint64_t(dx);
                            if (b > x0 && b < x1) bx = b;
                        }
                    }
                    if (!bx) bx = x0 + (x1 - x0) / 2;
                    if (!by) by = y0 + (y1 - y0) / 2;

                    OPJ_INT32 ax0 = static_cast<OPJ_INT32>(
                        bx > x0 ? bx - 1 : x0);
                    OPJ_INT32 ax1 = static_cast<OPJ_INT32>(
                        bx + 1 < x1 ? bx + 1 : x1);
                    OPJ_INT32 ay0 = static_cast<OPJ_INT32>(
                        y1 - y0 <= 2 ? y0 : (by > y0 ? by - 1 : y0));
                    OPJ_INT32 ay1 = static_cast<OPJ_INT32>(
                        y1 - y0 <= 2 ? y1 : (by + 1 < y1 ? by + 1 : y1));

                    if (opj_set_decode_area(codec, image,
                                            ax0, ay0, ax1, ay1) &&
                        opj_decode(codec, stream, image)) {
                        opj_end_decompress(codec, stream);
                    }
                }
            }
        }
    }

done:
    if (image) opj_image_destroy(image);
    if (stream) opj_stream_destroy(stream);
    if (codec) opj_destroy_codec(codec);
    delete[] repaired;
    return 0;
}