#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Declarations for the public identify entry points we steer toward.
 * These are compiled/linked in this project; declare the ones we call. */
extern "C" {
int exif_mnote_data_pentax_identify (const ExifData *ed, const ExifEntry *e);
int exif_mnote_data_canon_identify (const ExifData *ed, const ExifEntry *e);
int exif_mnote_data_olympus_identify (const ExifData *ed, const ExifEntry *e);
}

/* Little-endian helpers for building the TIFF container. */
static void put16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xff));
    b.push_back((uint8_t)((v >> 8) & 0xff));
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xff));
    b.push_back((uint8_t)((v >> 8) & 0xff));
    b.push_back((uint8_t)((v >> 16) & 0xff));
    b.push_back((uint8_t)((v >> 24) & 0xff));
}

/*
 * Build a self-contained EXIF blob that:
 *   - begins with the EXIF header ("Exif\0\0")
 *   - II byte order TIFF
 *   - IFD0 containing a single MakerNote (tag 0x927c) entry whose data
 *     region we fully control, starting with "AOC\0" or "QVC\0" so that
 *     exif_mnote_data_pentax_identify picks pentax_new.
 *
 * The MakerNote entry's data-offset is what becomes offset_mnote/d->offset.
 * We let the fuzzer control that offset, the detection tag bytes, the
 * pentax byte-order bytes, the tag-count short, and the entry words — i.e.
 * the fields that feed datao = 6 + n->offset and the subsequent reads in
 * exif_mnote_data_pentax_load.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    if (size < 16) return 0;

    /* Carve controlling fields from the fuzz input. */
    size_t p = 0;
    uint8_t variant_sel = data[p++];          /* which pentax/casio header */
    uint8_t order_in_note = data[p++];         /* II vs MM inside AOC note */
    uint32_t mnote_off = (uint32_t)data[p] |
                         ((uint32_t)data[p+1] << 8) |
                         ((uint32_t)data[p+2] << 16) |
                         ((uint32_t)data[p+3] << 24);
    p += 4;                                    /* attacker-controlled offset */
    uint16_t tag_count = (uint16_t)(data[p] | (data[p+1] << 8));
    p += 2;

    /* Remaining bytes become the raw MakerNote payload body (entry words etc). */
    const uint8_t *body = data + p;
    size_t body_len = size - p;

    /* ---- Build the MakerNote data block ---- */
    std::vector<uint8_t> mnote;

    /* detection header: AOC\0 / QVC\0 / neither (v1) */
    switch (variant_sel % 3) {
        case 0:
            mnote.push_back('A'); mnote.push_back('O');
            mnote.push_back('C'); mnote.push_back('\0');
            /* byte order marker bytes (controlled) */
            mnote.push_back((order_in_note & 1) ? 'I' : 'M');
            mnote.push_back((order_in_note & 1) ? 'I' : 'M');
            break;
        case 1:
            mnote.push_back('Q'); mnote.push_back('V');
            mnote.push_back('C'); mnote.push_back('\0');
            mnote.push_back(0x00);
            mnote.push_back(0x00);
            break;
        default:
            /* v1: probably \x00\x1b ... just put arbitrary bytes */
            mnote.push_back(0x00); mnote.push_back(0x1b);
            mnote.push_back(0x00); mnote.push_back(0x00);
            mnote.push_back(0x00); mnote.push_back(0x00);
            break;
    }

    /* tag count short (controlled) */
    put16(mnote, tag_count);

    /* append the fuzzer-owned entry words / payload */
    for (size_t i = 0; i < body_len; ++i)
        mnote.push_back(body[i]);

    /* pad a little so loaders have some room to read */
    while (mnote.size() < 64) mnote.push_back(0x00);

    size_t mnote_len = mnote.size();

    /* ---- Build the TIFF/EXIF container ---- */
    std::vector<uint8_t> blob;

    /* EXIF header "Exif\0\0" */
    blob.push_back('E'); blob.push_back('x'); blob.push_back('i');
    blob.push_back('f'); blob.push_back('\0'); blob.push_back('\0');

    size_t tiff_start = blob.size();   /* this is where TIFF (d+6) begins */

    /* TIFF header: II, 0x002a, IFD0 offset = 8 */
    blob.push_back('I'); blob.push_back('I');
    put16(blob, 0x002a);
    put32(blob, 8);

    /* IFD0 at offset 8 from tiff_start: 1 entry */
    put16(blob, 1);                 /* entry count */

    /*
     * Single entry: MakerNote tag 0x927c, format UNDEFINED(7),
     * components = mnote_len. Data offset points to the MakerNote block.
     *
     * We place the MakerNote block right after the IFD + next-IFD-ptr.
     * Entry layout: tag(2) fmt(2) count(4) valueoffset(4) = 12 bytes.
     *
     * After the entry (12 bytes) comes next-IFD offset (4 bytes).
     * MakerNote data begins after that.
     */
    size_t entry_pos = blob.size();
    (void)entry_pos;

    /* Compute where MakerNote data will sit, relative to tiff_start. */
    /* current blob so far after header: tiff_start + 2(II)+2(2a)+4(ifdoff) = +8
       then +2 (entry count). Entry is 12 bytes, next-ifd 4 bytes. */
    size_t mnote_data_tiff_off =
        (blob.size() - tiff_start)   /* position right after entry-count field */
        + 12                         /* the entry */
        + 4;                         /* next IFD pointer */

    put16(blob, 0x927c);            /* EXIF_TAG_MAKER_NOTE */
    put16(blob, 7);                 /* FORMAT UNDEFINED */
    put32(blob, (uint32_t)mnote_len);
    put32(blob, (uint32_t)mnote_data_tiff_off); /* value offset -> MakerNote */

    /* next IFD offset = 0 */
    put32(blob, 0);

    /* Append the MakerNote block */
    for (size_t i = 0; i < mnote_len; ++i)
        blob.push_back(mnote[i]);

    /*
     * At this point the library will parse the MakerNote and record
     * offset_mnote = mnote_data_tiff_off (the entry's data offset within
     * the TIFF block).  exif_mnote_data_pentax_load then computes
     * datao = 6 + n->offset.  To let the fuzzer violate the offset/buf_size
     * assumption directly, we *also* exercise the Pentax identify + the
     * generic parse with a deliberately mutated offset.
     *
     * We do this by producing TWO variants: one "normal" and one where the
     * declared value-offset is replaced by the attacker-controlled
     * mnote_off, so the loader trusts an offset inconsistent with the
     * actual buffer.
     */

    /* ---- Route A: normal, well-formed container ---- */
    {
        ExifData *ed = exif_data_new_from_data(blob.data(),
                                               (unsigned int)blob.size());
        if (ed) {
            /* Steer toward the uncovered identify entry points: run the
             * Pentax / Casio / Olympus identify directly on the MakerNote
             * entry so the fuzzer explores those dialect selectors. */
            ExifEntry *e = exif_content_get_entry(
                ed->ifd[EXIF_IFD_0], (ExifTag)0x927c);
            if (e) {
                (void)exif_mnote_data_pentax_identify(ed, e);
                (void)exif_mnote_data_canon_identify(ed, e);
                (void)exif_mnote_data_olympus_identify(ed, e);
            }

            /* Exercise the loaded maker-note structure. */
            ExifMnoteData *mn = exif_data_get_mnote_data(ed);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num && i < 256; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ed);
        }
    }

    /* ---- Route B: mutate the MakerNote entry's value-offset to the
     * fully attacker-controlled mnote_off, so offset_mnote becomes
     * inconsistent with the buffer -> drives datao = 6 + n->offset past
     * / into the padded region in exif_mnote_data_pentax_load. ---- */
    {
        std::vector<uint8_t> blob2 = blob;

        /* The value-offset field is the last 4 bytes of the 12-byte entry.
         * Entry started at: tiff_start + 8 + 2.  value-offset at +8 within
         * the entry. */
        size_t voff_pos = tiff_start + 8 + 2 + 8;
        if (voff_pos + 4 <= blob2.size()) {
            blob2[voff_pos + 0] = (uint8_t)(mnote_off & 0xff);
            blob2[voff_pos + 1] = (uint8_t)((mnote_off >> 8) & 0xff);
            blob2[voff_pos + 2] = (uint8_t)((mnote_off >> 16) & 0xff);
            blob2[voff_pos + 3] = (uint8_t)((mnote_off >> 24) & 0xff);
        }

        ExifData *ed2 = exif_data_new_from_data(blob2.data(),
                                                (unsigned int)blob2.size());
        if (ed2) {
            ExifEntry *e2 = exif_content_get_entry(
                ed2->ifd[EXIF_IFD_0], (ExifTag)0x927c);
            if (e2) {
                (void)exif_mnote_data_pentax_identify(ed2, e2);
            }
            ExifMnoteData *mn2 = exif_data_get_mnote_data(ed2);
            if (mn2) {
                int num = exif_mnote_data_count(mn2);
                for (int i = 0; i < num && i < 256; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn2, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ed2);
        }
    }

    return 0;
}