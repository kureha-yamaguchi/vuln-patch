#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags, forcing the Apple MakerNote value-interpretation
 * path (post-load) in addition to the load path reached via
 * exif_data_new_from_data. */
static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

/*
 * Build an EXIF blob whose IFD0 carries an Apple MakerNote tag (0x927c)
 * whose data begins "Apple iOS\0\0\0" followed by a nested II/MM header.
 * The fuzzer owns tcount and the per-entry format/components words, so the
 * dsize>4 / memcpy-beyond-buf_size branch of exif_mnote_data_apple_load is
 * reachable.  We splice fuzz-controlled bytes into those fields and hand the
 * whole blob to exif_data_new_from_data exactly the way the reference harness
 * maps (data,size) -> API (no length prefix, no re-encoding).
 */
static unsigned char *build_apple_blob(const uint8_t *data, size_t size,
                                       unsigned int *out_len) {
    /* "Apple iOS\0\0\0" signature required by exif_mnote_data_apple_identify. */
    static const unsigned char apple_sig[] = {
        'A','p','p','l','e',' ','i','O','S',0,0,0
    };

    /* MakerNote body: apple_sig + nested TIFF-ish header + nested IFD.
     * Layout mirrors what exif_mnote_data_apple_load indexes:
     *   ofs = d->offset + 6; buf[ofs+12..13] = byte order, buf[ofs+14..15]=tcount
     * d->offset is offset_mnote, which is the MakerNote tag's data position in
     * the outer TIFF.  We place the MakerNote data right after IFD0, so its
     * byte-order/count words land where the loader reads them. */

    /* Fuzzer-controlled nested fields (carved from input). */
    unsigned int nested_order_is_mm = (size > 0) ? (data[0] & 1) : 1;
    unsigned int tcount             = (size > 2) ? ((unsigned int)data[1] |
                                                   ((unsigned int)data[2] << 8))
                                                 : 1;
    unsigned int e_tag    = (size > 4) ? ((unsigned int)data[3] |
                                         ((unsigned int)data[4] << 8)) : 1;
    unsigned int e_format = (size > 6) ? ((unsigned int)data[5] |
                                         ((unsigned int)data[6] << 8)) : 3;
    unsigned int e_comps  = (size > 10) ? ((unsigned int)data[7] |
                                          ((unsigned int)data[8] << 8) |
                                          ((unsigned int)data[9] << 16) |
                                          ((unsigned int)data[10] << 24)) : 8;
    unsigned int e_dataoff = (size > 14) ? ((unsigned int)data[11] |
                                           ((unsigned int)data[12] << 8) |
                                           ((unsigned int)data[13] << 16) |
                                           ((unsigned int)data[14] << 24)) : 0;

    /* MakerNote body build. We keep it small so the sanity check
     * buf_size < 6+16+tcount*6+4 can be overflowed/under-satisfied by the
     * fuzzer-chosen tcount, and so dofs = d->offset + e_dataoff runs off the
     * end on the dsize>4 path. */
    unsigned char mn[64];
    unsigned int mn_len = 0;
    memcpy(mn + mn_len, apple_sig, sizeof(apple_sig));
    mn_len += sizeof(apple_sig);

    /* 2 bytes padding so that the nested header lands where the loader expects
     * (the loader reads at d->offset+6+12). d->offset here equals the position
     * of the MakerNote data within d+6 (the TIFF region). We simply pack a
     * nested header region directly after the signature so indexing is live. */
    /* nested TIFF: byte order (2) + 0x002a (2) + reserved(4) placeholder */
    if (nested_order_is_mm) {
        mn[mn_len++] = 'M'; mn[mn_len++] = 'M';
    } else {
        mn[mn_len++] = 'I'; mn[mn_len++] = 'I';
    }
    mn[mn_len++] = 0x00; mn[mn_len++] = 0x2a;  /* magic */
    /* This positions us around offset+12 for the loader's byte-order read.
     * Write byte-order + count words that the loader reads. */
    if (nested_order_is_mm) {
        mn[mn_len++] = 'M'; mn[mn_len++] = 'M';
        mn[mn_len++] = (unsigned char)((tcount >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(tcount & 0xff);
        /* first entry */
        mn[mn_len++] = (unsigned char)((e_tag >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_tag & 0xff);
        mn[mn_len++] = (unsigned char)((e_format >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_format & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 24) & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 16) & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_comps & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 24) & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 16) & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_dataoff & 0xff);
    } else {
        mn[mn_len++] = 'I'; mn[mn_len++] = 'I';
        mn[mn_len++] = (unsigned char)(tcount & 0xff);
        mn[mn_len++] = (unsigned char)((tcount >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_tag & 0xff);
        mn[mn_len++] = (unsigned char)((e_tag >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_format & 0xff);
        mn[mn_len++] = (unsigned char)((e_format >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)(e_comps & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 16) & 0xff);
        mn[mn_len++] = (unsigned char)((e_comps >> 24) & 0xff);
        mn[mn_len++] = (unsigned char)(e_dataoff & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 8) & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 16) & 0xff);
        mn[mn_len++] = (unsigned char)((e_dataoff >> 24) & 0xff);
    }

    /* Now assemble the outer EXIF container:
     *   "Exif\0\0" + TIFF header (II 0x2a, IFD0 offset=8) + IFD0 with 1 entry
     *   (MakerNote, tag 0x927c), undefined format, count=mn_len, data offset
     *   pointing at the MakerNote body appended after the IFD. */
    unsigned int ifd0_off = 8;
    unsigned int num_entries = 1;
    /* IFD0 starts at TIFF-region offset 8; it has 2 bytes count + 12*entries
     * + 4 bytes next-IFD. MakerNote body goes right after. */
    unsigned int ifd0_size = 2 + 12 * num_entries + 4;
    unsigned int mn_data_off = ifd0_off + ifd0_size; /* TIFF-relative */

    /* Total TIFF region = mn_data_off + mn_len */
    unsigned int tiff_size = mn_data_off + mn_len;

    unsigned int total = 6 /*Exif\0\0*/ + tiff_size;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return NULL;

    unsigned int p = 0;
    blob[p++] = 'E'; blob[p++] = 'x'; blob[p++] = 'i'; blob[p++] = 'f';
    blob[p++] = 0;   blob[p++] = 0;

    unsigned int tiff_base = p; /* start of TIFF region (d+6) */
    /* TIFF header: II, 0x2a, IFD0 offset=8 (little endian) */
    blob[p++] = 'I'; blob[p++] = 'I';
    blob[p++] = 0x2a; blob[p++] = 0x00;
    blob[p++] = (unsigned char)(ifd0_off & 0xff);
    blob[p++] = (unsigned char)((ifd0_off >> 8) & 0xff);
    blob[p++] = (unsigned char)((ifd0_off >> 16) & 0xff);
    blob[p++] = (unsigned char)((ifd0_off >> 24) & 0xff);

    /* IFD0 at tiff_base + ifd0_off (== current p) */
    /* entry count */
    blob[p++] = (unsigned char)(num_entries & 0xff);
    blob[p++] = (unsigned char)((num_entries >> 8) & 0xff);

    /* Entry: MakerNote (0x927c), format UNDEFINED(7), count=mn_len,
     * value offset = mn_data_off (TIFF-relative). */
    unsigned int tag = 0x927c;
    unsigned int fmt = 7;          /* EXIF_FORMAT_UNDEFINED */
    unsigned int cnt = mn_len;
    blob[p++] = (unsigned char)(tag & 0xff);
    blob[p++] = (unsigned char)((tag >> 8) & 0xff);
    blob[p++] = (unsigned char)(fmt & 0xff);
    blob[p++] = (unsigned char)((fmt >> 8) & 0xff);
    blob[p++] = (unsigned char)(cnt & 0xff);
    blob[p++] = (unsigned char)((cnt >> 8) & 0xff);
    blob[p++] = (unsigned char)((cnt >> 16) & 0xff);
    blob[p++] = (unsigned char)((cnt >> 24) & 0xff);
    blob[p++] = (unsigned char)(mn_data_off & 0xff);
    blob[p++] = (unsigned char)((mn_data_off >> 8) & 0xff);
    blob[p++] = (unsigned char)((mn_data_off >> 16) & 0xff);
    blob[p++] = (unsigned char)((mn_data_off >> 24) & 0xff);

    /* next IFD = 0 */
    blob[p++] = 0; blob[p++] = 0; blob[p++] = 0; blob[p++] = 0;

    /* MakerNote body at tiff_base + mn_data_off (== current p) */
    memcpy(blob + p, mn, mn_len);
    p += mn_len;

    (void)tiff_base;
    *out_len = total;
    return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* --------------------------------------------------------------------
     * ANCHOR: feed the raw PoC bytes to exif_data_new_from_data exactly the
     * way the reference harness does (no length prefix, no re-encoding). This
     * is what reproduces the recorded crash when the PoC is replayed, and
     * exercises the Apple MakerNote load path.
     * ------------------------------------------------------------------ */
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        if (image) {
            exif_data_get_mnote_data(image);
            data_dump(image);
            mnote_dump(image);
            unsigned char *buf = NULL;
            unsigned int sz = 0;
            exif_data_save_data(image, &buf, &sz);
            free(buf);
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /* --------------------------------------------------------------------
     * EXPLORE (H1): synthesize an Apple MakerNote container from the fuzz
     * bytes that forces the dsize>4 / memcpy branch of
     * exif_mnote_data_apple_load (per-entry format/components mutable, nested
     * tcount mutable, nested data offset mutable). Drive it through BOTH
     * public entry points into exif_data_load_data: the streaming loader
     * (exif_loader_write / exif_loader_get_data) which no accepted harness
     * uses for this route, and the direct new_from_data path. The synthesized
     * blob's per-entry words are given to the fuzzer with full range so dofs
     * and dsize run off the heap buffer.
     * ------------------------------------------------------------------ */
    unsigned int blob_len = 0;
    unsigned char *blob = build_apple_blob(data, size, &blob_len);
    if (blob) {
        /* Route A: streaming loader (new public entry point for this set). */
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, blob, blob_len);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                exif_data_get_mnote_data(ld);
                data_dump(ld);
                mnote_dump(ld);
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }

        /* Route B: direct parse of the synthesized Apple MakerNote blob. */
        ExifData *image2 = exif_data_new_from_data(blob, blob_len);
        if (image2) {
            exif_data_get_mnote_data(image2);
            data_dump(image2);
            mnote_dump(image2);
            exif_data_fix(image2);
            exif_data_unref(image2);
        }

        free(blob);
    }

    return 0;
}