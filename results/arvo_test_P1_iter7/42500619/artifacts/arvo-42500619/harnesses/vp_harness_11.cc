#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Little-endian helpers for building the TIFF/IFD scaffold (II byte order). */
static void put16(std::vector<uint8_t> &v, size_t off, uint16_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
}
static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
    v[off + 2] = (uint8_t)((x >> 16) & 0xff);
    v[off + 3] = (uint8_t)((x >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve controlling fields from the fuzz input. We want the fuzzer to own:
     *  - the intra-note 4-byte offset (read at buf+datao+8 in fuji_load),
     *  - the tag count,
     *  - the raw MakerNote payload bytes that follow 'FUJIFILM'.
     * Give libFuzzer the full range; do not clamp to "safe" values. */
    if (size < 8)
        return 0;

    /* First 4 bytes -> the embedded 4-byte offset field placed at note+8.
     * fuji_load does: datao = 6 + n->offset;  datao += exif_get_long(buf+datao+8);
     * The note starts with 'FUJIFILM' (8 bytes), so note+8 is right after the
     * magic -- that is exactly where we splice this attacker-controlled long. */
    uint32_t embedded_off =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    /* Next 2 bytes -> tag count written at the location datao points to,
     * though the real tag count the library reads depends on the embedded
     * offset; we also leave the payload fully fuzzer-controlled so that
     * the short at buf+datao can land anywhere. */
    uint16_t tagcount = (uint16_t)data[4] | ((uint16_t)data[5] << 8);

    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;

    /* The MakerNote value = 'FUJIFILM' magic (needed by fuji_identify) +
     * the 4-byte embedded offset at +8, + a 2-byte tag count hint, + the
     * remaining fuzz bytes used as raw entry area. */
    const char magic[8] = {'F', 'U', 'J', 'I', 'F', 'I', 'L', 'M'};

    std::vector<uint8_t> mnote;
    mnote.reserve(8 + 4 + 2 + payload_len);
    for (int i = 0; i < 8; ++i) mnote.push_back((uint8_t)magic[i]);
    /* embedded 4-byte offset at note offset 8 */
    mnote.push_back((uint8_t)(embedded_off & 0xff));
    mnote.push_back((uint8_t)((embedded_off >> 8) & 0xff));
    mnote.push_back((uint8_t)((embedded_off >> 16) & 0xff));
    mnote.push_back((uint8_t)((embedded_off >> 24) & 0xff));
    /* tag count hint */
    mnote.push_back((uint8_t)(tagcount & 0xff));
    mnote.push_back((uint8_t)((tagcount >> 8) & 0xff));
    /* raw fuzz-controlled remainder */
    for (size_t i = 0; i < payload_len; ++i)
        mnote.push_back(payload[i]);

    const uint32_t mnote_size = (uint32_t)mnote.size();

    /* Build the EXIF/TIFF/IFD0 scaffold (II byte order) with a single IFD0
     * entry: the MakerNote tag (0x927C), type UNDEFINED (7), count = mnote_size,
     * value offset pointing at the appended MakerNote payload. */
    const char exifhdr[6] = {'E', 'x', 'i', 'f', 0, 0};

    /* Layout after the 6-byte Exif header (this is the TIFF block, base=0 here):
     *   [0..1]   byte order "II"
     *   [2..3]   0x002a
     *   [4..7]   IFD0 offset = 8
     *   [8..9]   entry count = 1
     *   [10..21] IFD0 entry (12 bytes)
     *   [22..25] next IFD offset = 0
     *   [26.. ]  MakerNote payload
     */
    const uint32_t ifd0_off = 8;
    const uint32_t entry_off = ifd0_off + 2;      /* 10 */
    const uint32_t next_ifd_off = entry_off + 12; /* 22 */
    const uint32_t mnote_payload_off = next_ifd_off + 4; /* 26 */

    const uint32_t tiff_size = mnote_payload_off + mnote_size;

    std::vector<uint8_t> tiff(tiff_size, 0);

    /* byte order + magic + IFD0 offset */
    tiff[0] = 'I';
    tiff[1] = 'I';
    put16(tiff, 2, 0x002a);
    put32(tiff, 4, ifd0_off);

    /* IFD0 */
    put16(tiff, ifd0_off, 1); /* one entry */

    /* Entry: MakerNote tag */
    put16(tiff, entry_off + 0, 0x927C);         /* EXIF_TAG_MAKER_NOTE */
    put16(tiff, entry_off + 2, 7);              /* EXIF_FORMAT_UNDEFINED */
    put32(tiff, entry_off + 4, mnote_size);     /* components */
    put32(tiff, entry_off + 8, mnote_payload_off); /* value offset (TIFF-relative) */

    put32(tiff, next_ifd_off, 0); /* no IFD1 */

    /* Copy the MakerNote payload */
    memcpy(&tiff[mnote_payload_off], mnote.data(), mnote_size);

    /* Full buffer = "Exif\0\0" + TIFF block */
    std::vector<uint8_t> full;
    full.reserve(6 + tiff_size);
    for (int i = 0; i < 6; ++i) full.push_back((uint8_t)exifhdr[i]);
    for (uint32_t i = 0; i < tiff_size; ++i) full.push_back(tiff[i]);

    /* ROUTE 1 (new): drive the crafted Fuji container through the streaming
     * loader path -- exif_loader_write / exif_loader_get_data -- which reaches
     * exif_data_load_data -> interpret_maker_note -> exif_mnote_data_fuji_load.
     * This is a distinct entry point into the region from the anchored
     * exif_data_new_from_data route. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed in two chunks to exercise the incremental assembly path. */
            size_t half = full.size() / 2;
            if (half > 0)
                exif_loader_write(loader, full.data(), (unsigned int)half);
            exif_loader_write(loader, full.data() + half,
                              (unsigned int)(full.size() - half));

            ExifData *ldata = exif_loader_get_data(loader);
            if (ldata) {
                /* Force the MakerNote to be materialised / walked. */
                ExifMnoteData *mn = exif_data_get_mnote_data(ldata);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(ldata);
            }
            exif_loader_unref(loader);
        }
    }

    /* ROUTE 2 (anchor): the direct in-memory parse, matching the reference
     * harness's bytes-to-API mapping but with our Fuji-shaped container. This
     * keeps the Fuji loader exercised even if the loader path short-circuits. */
    {
        ExifData *d = exif_data_new_from_data(full.data(),
                                              (unsigned int)full.size());
        if (d) {
            exif_data_get_mnote_data(d);
            exif_data_fix(d);
            exif_data_unref(d);
        }
    }

    return 0;
}