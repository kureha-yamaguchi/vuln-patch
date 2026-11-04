#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H1: exif_mnote_data_apple_load — drive execution into the Apple MakerNote
 * loader's per-entry dsize>4 / memcpy branch (not just the initial short-read).
 *
 * We build an EXIF container in the harness that:
 *   - starts with "Exif\0\0" + a TIFF/II header,
 *   - has IFD0 with a single MakerNote tag (0x927c),
 *   - whose data begins "Apple iOS\0\0\0" followed by a nested II header,
 *   - with tcount, per-entry format/components mutated from the fuzz bytes so
 *     dsize = exif_format_get_size(format)*components can exceed 4, forcing the
 *     dofs branch and the memcpy from buf+dofs.
 *
 * The fuzzer owns tcount, the per-entry format/components words and the value
 * offset, so dsize and dofs are mutable and NOT clamped to safe values.
 *
 * NEW ROUTE: in addition to exif_data_new_from_data, this harness also feeds
 * the SAME constructed blob through the streaming loader entry point
 * exif_loader_write + exif_loader_get_data before the direct parse, exercising
 * a public API path the accepted-crash harness for this site did not take.
 */

static void le16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void le32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Build an EXIF blob into out (caller-allocated, large enough). Returns size. */
static size_t build_blob(const uint8_t *data, size_t size,
                         unsigned char *out, size_t out_cap) {
    /* Carve controlling fields from the fuzz input. */
    uint16_t tcount    = 1;
    uint16_t e_tag     = 0x0001;
    uint16_t e_format  = 3;   /* SHORT */
    uint32_t e_comp    = 1;
    uint32_t e_valoff  = 0;   /* value offset used when dsize>4 */
    uint16_t mn_bytes  = 64;  /* how many payload bytes to tack after header */

    if (size >= 2)  tcount   = (uint16_t)(data[0] | (data[1] << 8));
    if (size >= 4)  e_tag    = (uint16_t)(data[2] | (data[3] << 8));
    if (size >= 6)  e_format = (uint16_t)(data[4] | (data[5] << 8));
    if (size >= 10) e_comp   = (uint32_t)(data[6] | (data[7] << 8) |
                                          (data[8] << 16) | (data[9] << 24));
    if (size >= 14) e_valoff = (uint32_t)(data[10] | (data[11] << 8) |
                                          (data[12] << 16) | (data[13] << 24));
    if (size >= 16) mn_bytes = (uint16_t)(data[14] | (data[15] << 8));

    /* Use remaining fuzz bytes as trailing MakerNote payload. */
    const uint8_t *payload = (size > 16) ? data + 16 : data;
    size_t payload_len = (size > 16) ? size - 16 : 0;

    /* Keep tcount in a sane-ish band so most inputs build a real structure,
       but still large enough to overflow the apple sanity check often.
       Do NOT fully clamp: allow the fuzzer the whole 16-bit range via mutation
       of the two tcount bytes; we only cap the number of entry bytes we emit. */
    uint16_t emit_entries = tcount;
    if (emit_entries > 32) emit_entries = 32; /* bound container size only */

    /* Apple MakerNote body layout the loader expects:
       body[0..5]   : "Apple iOS\0..." signature region (identify() checks this)
       d->offset is set from offset_mnote; ofs = d->offset + 6.
       Then at buf[ofs+12..13] a byte-order marker ('II'/'MM'),
       buf[ofs+14..15] = tcount, then entries at ofs+16.
       We lay a nested II header so the Intel path is taken. */

    unsigned char *p = out;
    size_t pos = 0;

    /* "Exif\0\0" */
    const unsigned char exifhdr[6] = {'E','x','i','f',0,0};
    if (pos + 6 > out_cap) return 0;
    memcpy(p + pos, exifhdr, 6); pos += 6;

    size_t tiff_base = pos; /* TIFF header starts here; all offsets relative */

    /* TIFF header: "II", 0x002a, offset to IFD0 (=8) */
    if (pos + 8 > out_cap) return 0;
    p[pos+0] = 'I'; p[pos+1] = 'I';
    le16(p + pos + 2, 0x002a);
    le32(p + pos + 4, 8);
    pos += 8;

    /* IFD0: num entries (1), one entry (MakerNote 0x927c), next-IFD=0 */
    /* IFD0 is at tiff_base + 8. */
    size_t ifd0 = tiff_base + 8;
    (void)ifd0;

    uint16_t ifd0_count = 1;
    if (pos + 2 > out_cap) return 0;
    le16(p + pos, ifd0_count); pos += 2;

    /* We need to know where the MakerNote data lives so we can set the
       entry's value-offset (relative to tiff_base). Entry = 12 bytes, then
       next-IFD = 4 bytes, then MakerNote data. */
    size_t entry_pos = pos;
    size_t after_ifd = entry_pos + 12 /*entry*/ + 4 /*next ifd ptr*/;
    size_t mn_data_off_rel = after_ifd - tiff_base;

    /* Build the Apple MakerNote data content first in a temp region to know
       its length, then write the entry pointing to it. */
    /* Compose MakerNote content: "Apple iOS\0\0\0" + pad to ofs+12 marker. */
    /* ofs = d->offset + 6; d->offset == mn_data_off_rel (offset_mnote). The
       library reads from the full buffer d (the maker-note tag buffer passed
       as d,ds in interpret_maker_note == the entry data). For the Apple loader
       buf is the maker note tag data and d->offset is offset_mnote relative to
       that; in practice the signature sits at the start. We just lay a header
       region large enough so buf[ofs+12..] is inside the content. */

    /* Build MakerNote body in a staging buffer. */
    static unsigned char mn[8192];
    size_t mlen = 0;

    const char *sig = "Apple iOS\0\0";
    /* "Apple iOS" is 9 chars; append NULs. */
    memset(mn, 0, sizeof(mn));
    memcpy(mn, "Apple iOS", 9);
    mlen = 12; /* "Apple iOS\0\0\0" */

    /* The loader computes ofs = d->offset + 6, then looks at buf[ofs+12..13].
       With a typical Apple MakerNote, d->offset is 0 relative to the tag buffer
       passed to the loader; the nested II header follows the signature. Place
       the II marker + tcount so buf[6+12]=buf[18] onward holds the header. */
    /* Ensure mn has room up to a nested header at some anchor. We lay the
       nested header right at offset 6+12 = 18 to match ofs+12 with offset 0. */
    size_t hdr_at = 6 + 12; /* = 18 */
    if (hdr_at + 4 > sizeof(mn)) return 0;
    mn[hdr_at + 0] = 'I';
    mn[hdr_at + 1] = 'I';
    le16(mn + hdr_at + 2, tcount);  /* tcount read here (buf+ofs+14..15) */
    size_t entries_at = hdr_at + 4; /* = ofs+16 */
    if (mlen < entries_at) mlen = entries_at;

    /* Lay the entries: each is 12 bytes: tag(2) format(2) components(4) off(4) */
    for (uint16_t i = 0; i < emit_entries; i++) {
        size_t e = entries_at + (size_t)i * 12;
        if (e + 12 > sizeof(mn)) break;
        le16(mn + e + 0, e_tag);
        le16(mn + e + 2, e_format);
        le32(mn + e + 4, e_comp);
        le32(mn + e + 8, e_valoff);  /* dofs = d->offset + this when dsize>4 */
        if (mlen < e + 12) mlen = e + 12;
    }

    /* Append trailing fuzz payload after the entries. */
    if (payload_len > sizeof(mn) - mlen) payload_len = sizeof(mn) - mlen;
    if (payload_len) {
        memcpy(mn + mlen, payload, payload_len);
        mlen += payload_len;
    }

    /* Also honour mn_bytes to pad the MakerNote tag data (bounded). */
    if (mn_bytes > 0 && mn_bytes < 4096 && (size_t)mn_bytes > mlen &&
        (size_t)mn_bytes <= sizeof(mn)) {
        mlen = mn_bytes;
    }

    /* Now write the IFD0 MakerNote entry: tag=0x927c, format=UNDEFINED(7),
       components=mlen, value-offset = mn_data_off_rel. */
    if (entry_pos + 12 > out_cap) return 0;
    le16(p + entry_pos + 0, 0x927c);          /* EXIF_TAG_MAKER_NOTE */
    le16(p + entry_pos + 2, 7);               /* UNDEFINED */
    le32(p + entry_pos + 4, (uint32_t)mlen);  /* component count == byte count */
    le32(p + entry_pos + 8, (uint32_t)mn_data_off_rel);

    /* next-IFD offset = 0 */
    if (after_ifd > out_cap) return 0;
    le32(p + entry_pos + 12, 0);
    pos = after_ifd;

    /* Append the MakerNote data content. */
    if (pos + mlen > out_cap) {
        if (pos >= out_cap) return 0;
        mlen = out_cap - pos;
    }
    memcpy(p + pos, mn, mlen);
    pos += mlen;

    return pos;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 2) return 0;

    static unsigned char blob[16384];
    size_t blen = build_blob(data, size, blob, sizeof(blob));
    if (blen == 0) return 0;

    /* NEW ROUTE: stream the SAME constructed blob through the loader API
       (exif_loader_write + exif_loader_get_data) before the direct parse.
       This reaches exif_data_load_data -> interpret_maker_note ->
       exif_mnote_data_apple_load via exif_loader_get_data, a public entry
       point not used by the accepted Apple-site crash harness. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, blob, (unsigned int)blen);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                /* Walk the parsed MakerNote entries (post-load) too. */
                ExifMnoteData *mn = exif_data_get_mnote_data(ld);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    /* ANCHOR: the PoC's own entry point, same bytes-to-API mapping as the
       reference harness (pass the constructed blob straight to the parser). */
    ExifData *image = exif_data_new_from_data(blob, (unsigned int)blen);
    if (image) {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}