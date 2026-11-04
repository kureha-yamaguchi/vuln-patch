#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H7: mnote_olympus_entry_get_value sibling.
 *
 * Root cause: the Olympus/Nikon value-extraction path reads
 *   exif_get_short(entry->data + 2)
 * for the Nikon ISO tags (MNOTE_NIKON_TAG_ISO / ISO2) guarded only by a
 * component-count check (CC(components,2)), NOT by entry->size >= 4.
 * If the MakerNote loader stored an undersized data buffer for such an
 * entry, requesting its value over-reads.
 *
 * Route: build an EXIF/TIFF container carrying a MakerNote tag whose bytes
 * look like a Nikon "Olympus"-family MakerNote, feed it through the
 * ExifLoader streaming entry point (a path no accepted harness drives into
 * the MakerNote region), then iterate the parsed MakerNote entries and
 * request each value -> reaching mnote_olympus_entry_get_value.
 *
 * The fuzz bytes are spliced into the MakerNote payload so the mutator
 * starts inside the Nikon/Olympus dialect instead of discovering it.
 */

/* Little helpers for building a TIFF/EXIF blob. */
static void put16le(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Iterate MakerNote entries and request each value; also an idempotence
 * oracle: the same entry asked twice must return equal bytes. */
static void exercise_mnote(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf1[256];
        char buf2[256];
        memset(buf1, 0, sizeof(buf1));
        memset(buf2, 0, sizeof(buf2));
        exif_mnote_data_get_value(mn, i, buf1, sizeof(buf1));
        exif_mnote_data_get_value(mn, i, buf2, sizeof(buf2));
        /* Metamorphic idempotence: extracting the same entry's value twice,
         * with no mutation in between, must produce identical output. A
         * mismatch indicates reliance on uninitialised / over-read memory. */
        if (memcmp(buf1, buf2, sizeof(buf1)) != 0) {
            fprintf(stderr,
                    "[oracle:mnote_value_nondeterministic] entry %d differs "
                    "across identical get_value calls\n", i);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* We need at least a few bytes to control the MakerNote shape. */
    if (size < 8) return 0;

    /*
     * Carve controlling fields from the fuzz input (give the fuzzer the full
     * range; do NOT clamp to "safe" values):
     *   - the MakerNote IFD tag's format/components (influence dsize)
     *   - the raw MakerNote payload bytes
     */
    const uint32_t mnote_components =
        ((uint32_t)data[0]) | ((uint32_t)data[1] << 8); /* keep modest span */

    /* The remainder of the fuzz input is spliced as the MakerNote payload. */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /*
     * Build a minimal EXIF/TIFF blob:
     *
     *   "Exif\0\0"                        (6 bytes)  EXIF header
     *   TIFF header   "II" 0x2a 00  off=8 (8 bytes)
     *   IFD0: 1 entry
     *     entry: tag=MakerNote(0x927c) fmt=UNDEFINED(7) count=mnlen offset
     *     next-IFD = 0
     *   MakerNote data (Nikon/Olympus-looking)
     *
     * To get the Olympus loader selected, the MakerNote begins with the
     * classic Nikon "Nikon\0" family signature which the olympus identify
     * routine recognises. We then provide a sub-IFD with a Nikon ISO tag
     * whose data is deliberately short.
     */

    /* MakerNote content we construct ourselves, then overlay fuzz payload. */
    unsigned char mnote[512];
    memset(mnote, 0, sizeof(mnote));
    size_t mn = 0;

    /* Nikon "type 1"/Olympus-family header: "Nikon\0" then a TIFF-ish IFD.
     * The olympus identify logic keys on a "Nikon" / "OLYMP" / etc. prefix.
     * We give the broadly-recognised "Nikon\0\x01\x00" header followed by a
     * sub-TIFF. Exact recognition is up to the library; if it does not pick
     * Olympus, another vendor loader runs and the input is simply explored. */
    const unsigned char nikon_sig[] = { 'N','i','k','o','n', 0x00, 0x01, 0x00 };
    memcpy(mnote + mn, nikon_sig, sizeof(nikon_sig));
    mn += sizeof(nikon_sig);

    /* A tiny embedded TIFF for the Nikon note: "II" 0x2a 00, IFD at offset 8. */
    unsigned char tiff[256];
    memset(tiff, 0, sizeof(tiff));
    size_t t = 0;
    tiff[t++] = 'I'; tiff[t++] = 'I';
    put16le(tiff + t, 0x002a); t += 2;
    put32le(tiff + t, 8);      t += 4;   /* IFD0 offset within this TIFF */

    /* IFD0: a single Nikon ISO entry with UNDERSIZED data.
     * MNOTE_NIKON_TAG_ISO is 0x0002; format SHORT(3), components 2 would
     * normally be 4 bytes, but we store the value inline / short so the
     * value path reads entry->data + 2 past the stored buffer. */
    put16le(tiff + t, 1); t += 2;                  /* entry count */

    /* entry: tag=0x0002 (Nikon ISO), format=SHORT(3) */
    put16le(tiff + t, 0x0002); t += 2;             /* tag */
    put16le(tiff + t, 3);      t += 2;             /* format SHORT */
    /* components: fuzz-controlled (unclamped low 16 bits) */
    put32le(tiff + t, (uint32_t)(mnote_components & 0xffff)); t += 4;
    /* value/offset: 2 inline bytes (short tag stored inline => data short) */
    tiff[t++] = (unsigned char)(payload_len ? payload[0] : 0x00);
    tiff[t++] = (unsigned char)(payload_len > 1 ? payload[1] : 0x00);
    tiff[t++] = 0x00;
    tiff[t++] = 0x00;

    /* next-IFD offset = 0 */
    put32le(tiff + t, 0); t += 4;

    /* Copy TIFF into the MakerNote after the Nikon signature. */
    if (mn + t <= sizeof(mnote)) {
        memcpy(mnote + mn, tiff, t);
        mn += t;
    }

    /* Overlay the fuzz payload over the tail of the MakerNote so mutations
     * drive the offset/size fields the vendor loaders read. */
    {
        size_t room = sizeof(mnote) - mn;
        size_t cp = payload_len < room ? payload_len : room;
        /* splice (not append) starting a bit into the note to perturb IFD */
        size_t at = (mn > 16) ? 16 : 0;
        size_t cap = sizeof(mnote) - at;
        if (cp > cap) cp = cap;
        for (size_t k = 0; k < cp; ++k)
            mnote[at + k] ^= payload[k];
        if (at + cp > mn) mn = at + cp;
    }

    const uint32_t mnote_len = (uint32_t)mn;

    /* Now assemble the outer EXIF/TIFF container. */
    unsigned char blob[1024];
    memset(blob, 0, sizeof(blob));
    size_t b = 0;

    /* EXIF header */
    memcpy(blob + b, "Exif\0\0", 6); b += 6;

    size_t tiff_start = b;
    /* TIFF header */
    blob[b++] = 'I'; blob[b++] = 'I';
    put16le(blob + b, 0x002a); b += 2;
    put32le(blob + b, 8); b += 4;         /* IFD0 at offset 8 from TIFF start */

    /* IFD0: one entry (MakerNote), then next-IFD=0, then MakerNote payload. */
    put16le(blob + b, 1); b += 2;         /* entry count */

    /* MakerNote data placed right after: entry(12) + next(4) = 16 bytes hdr */
    size_t ifd_entries_at = b;
    size_t mnote_off_in_tiff = (ifd_entries_at - tiff_start) + 12 + 4;

    /* entry: tag=0x927c MakerNote, format=UNDEFINED(7), count=mnote_len */
    put16le(blob + b, 0x927c); b += 2;    /* EXIF_TAG_MAKER_NOTE */
    put16le(blob + b, 7);      b += 2;    /* UNDEFINED */
    put32le(blob + b, mnote_len); b += 4; /* count */
    put32le(blob + b, (uint32_t)mnote_off_in_tiff); b += 4; /* offset */

    /* next-IFD offset = 0 */
    put32le(blob + b, 0); b += 4;

    /* MakerNote payload */
    if (b + mnote_len <= sizeof(blob)) {
        memcpy(blob + b, mnote, mnote_len);
        b += mnote_len;
    }

    const size_t blob_len = b;

    /*
     * ROUTE A (new entry point into the region): drive the constructed blob
     * through the streaming ExifLoader. This reaches exif_data_load_data ->
     * interpret_maker_note -> MakerNote load, exercising the loader path.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, blob, (unsigned int)blob_len);
        ExifData *d1 = exif_loader_get_data(loader);
        if (d1) {
            exercise_mnote(d1);      /* -> mnote_olympus_entry_get_value */
            exif_data_fix(d1);
            exif_data_unref(d1);
        }
        exif_loader_unref(loader);
    }

    /*
     * ROUTE B (anchor): also feed the ORIGINAL fuzz bytes verbatim through
     * exif_data_new_from_data with the SAME bytes-to-API mapping as the
     * reference harness, so the recorded PoC remains a valid seed and the
     * fuzzer can still reach the Apple/MakerNote sites directly.
     */
    ExifData *d2 = exif_data_new_from_data(data, (unsigned int)size);
    if (d2) {
        exercise_mnote(d2);
        exif_data_unref(d2);
    }

    return 0;
}