#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H6: interpret_maker_note / offset-propagation assumption.
 *
 * We build a well-formed EXIF+TIFF+IFD0 container in-harness containing a
 * MakerNote (0x927c) entry whose vendor magic matches a real loader, and we
 * let the fuzzer control the MakerNote entry's *data offset* so that
 * data->priv->offset_mnote (forwarded by interpret_maker_note to every
 * loader via exif_mnote_data_set_offset) diverges from the actual data
 * placement. This exercises the shared offset-trust assumption rather than
 * one loader's bytes.
 *
 * NEW ROUTE: instead of exif_data_new_from_data(), we feed the same bytes
 * through the ExifLoader streaming API (exif_loader_write/get_data), which
 * is the OTHER caller of exif_data_load_data(). We then also drive the
 * resulting ExifData through exif_data_new_from_data for a metamorphic
 * cross-check of the mnote count.
 */

/* little-endian helpers for building the TIFF container */
static void w16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void w32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* carve control fields from the front of the fuzz input */
    if (size < 8) return 0;

    /* field 0: which vendor magic flavour to emit for the MakerNote payload */
    uint8_t vendor_sel = data[0];
    /* field 1-2: the MakerNote entry's data OFFSET (relative to TIFF start),
       given full fuzzer range so offset_mnote can point anywhere */
    uint16_t mnote_off = (uint16_t)(data[1] | (data[2] << 8));
    /* field 3: the MakerNote entry's declared component count (data size) */
    uint8_t mnote_len_sel = data[3];
    /* field 4-5: tweakable short spliced into the maker-note payload header */
    uint16_t payload_tweak = (uint16_t)(data[4] | (data[5] << 8));
    /* field 6-7: second tweak word */
    uint16_t payload_tweak2 = (uint16_t)(data[6] | (data[7] << 8));

    const uint8_t *tail = data + 8;
    size_t tail_size = size - 8;

    /* ---- Build the container ---------------------------------------- */
    /* Layout:
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF: "II*\0", IFD0 offset = 8
     *   IFD0 at tiff+8: 1 entry (MakerNote), next-IFD = 0
     *   MakerNote data region placed after the IFD.
     */
    unsigned char hdr[6] = { 'E','x','i','f', 0x00, 0x00 };

    /* Choose maker-note payload. Make it big enough to look like a real
       vendor note. The vendor magic selects which loader interpret_maker_note
       dispatches to. */
    const size_t MN_MAX = 512;
    unsigned char mn[MN_MAX];
    memset(mn, 0x20, MN_MAX);

    size_t mn_size;
    switch (vendor_sel % 5) {
        case 0: {
            /* Apple iOS style (matches the recorded PoC dialect) */
            static const char magic[] = "Apple iOS\0\0\0";
            memcpy(mn, magic, sizeof(magic) - 1);
            mn[14] = 'I'; mn[15] = 'I';        /* intel */
            w16(mn + 16, payload_tweak);       /* tcount region */
            w16(mn + 18, payload_tweak2);
            mn_size = 128;
            break;
        }
        case 1: {
            /* Olympus style header */
            static const char magic[] = "OLYMP\0";
            memcpy(mn, magic, sizeof(magic) - 1);
            w16(mn + 6, payload_tweak);
            w16(mn + 8, payload_tweak2);
            mn_size = 128;
            break;
        }
        case 2: {
            /* Fuji style header + offset indirection */
            static const char magic[] = "FUJIFILM";
            memcpy(mn, magic, sizeof(magic) - 1);
            w32(mn + 8, payload_tweak);        /* internal offset */
            w16(mn + 12, payload_tweak2);
            mn_size = 128;
            break;
        }
        case 3: {
            /* Pentax / Casio style */
            static const char magic[] = "AOC\0";
            memcpy(mn, magic, sizeof(magic) - 1);
            mn[4] = (unsigned char)(payload_tweak & 0xff);
            mn[5] = (unsigned char)((payload_tweak >> 8) & 0xff);
            w16(mn + 6, payload_tweak2);
            mn_size = 128;
            break;
        }
        default: {
            /* Canon style: no magic, just a tag-count short; Canon identify
               is heuristic based on the IFD entry. */
            w16(mn + 0, payload_tweak);
            w16(mn + 2, payload_tweak2);
            mn_size = 128;
            break;
        }
    }

    /* splice fuzz tail into the maker-note payload body so mutations propagate
       into the per-entry format/components/offset fields the loaders read */
    {
        size_t body_off = 20;
        if (body_off < mn_size) {
            size_t ncopy = mn_size - body_off;
            if (ncopy > tail_size) ncopy = tail_size;
            if (ncopy) memcpy(mn + body_off, tail, ncopy);
        }
    }

    /* IFD0: 2-byte count, one 12-byte entry, 4-byte next-IFD offset */
    const size_t tiff_ifd_off = 8;
    const size_t ifd_bytes = 2 + 12 + 4;
    /* place maker-note data right after the IFD */
    const size_t mn_data_off = tiff_ifd_off + ifd_bytes;  /* within TIFF */

    size_t tiff_size = mn_data_off + mn_size;
    size_t total = 6 + tiff_size;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    memcpy(buf, hdr, 6);
    unsigned char *tiff = buf + 6;

    /* TIFF header: II byte order */
    tiff[0] = 'I'; tiff[1] = 'I';
    w16(tiff + 2, 0x002a);
    w32(tiff + 4, (uint32_t)tiff_ifd_off);   /* IFD0 offset */

    /* IFD0 */
    unsigned char *ifd = tiff + tiff_ifd_off;
    w16(ifd + 0, 1);                          /* entry count = 1 */

    unsigned char *ent = ifd + 2;
    w16(ent + 0, 0x927c);                     /* EXIF_TAG_MAKER_NOTE */
    w16(ent + 2, 7);                          /* format = UNDEFINED */

    /* component count = declared data size; give fuzzer influence, but keep
       it addressable enough that the MakerNote entry is actually populated.
       We let it vary so offset_mnote / size relationships can diverge. */
    uint32_t comps = (uint32_t)mn_size;
    if (mnote_len_sel & 1) {
        /* sometimes declare a different (possibly smaller/larger) length */
        comps = (uint32_t)((mnote_len_sel >> 1) ? (mn_size / 2 + 1) : mn_size);
    }
    w32(ent + 4, comps);

    /* THE CONTROLLED FIELD: the MakerNote entry's data offset.
       Normally this should equal (6 + mn_data_off) adjusted by the TIFF
       base; we instead let the fuzzer pick an arbitrary value so that
       data->priv->offset_mnote diverges from the real placement. */
    uint32_t real_off = (uint32_t)mn_data_off;  /* offset relative to TIFF */
    uint32_t ctrl_off;
    if (mnote_off == 0) {
        ctrl_off = real_off;                  /* valid placement */
    } else {
        /* full fuzzer range, unclamped */
        ctrl_off = (uint32_t)mnote_off;
    }
    w32(ent + 8, ctrl_off);

    /* next IFD = 0 */
    w32(ifd + 2 + 12, 0);

    /* copy the maker-note payload to its real placement */
    memcpy(tiff + mn_data_off, mn, mn_size);

    /* ---- Route 1 (NEW): streaming loader -------------------------- */
    int cnt_loader = -1;
    {
        ExifLoader *ld = exif_loader_new();
        if (ld) {
            /* feed in two chunks to exercise the incremental state machine */
            size_t half = total / 2;
            if (half == 0) half = total;
            exif_loader_write(ld, buf, (unsigned int)half);
            if (half < total)
                exif_loader_write(ld, buf + half, (unsigned int)(total - half));

            ExifData *ed = exif_loader_get_data(ld);
            if (ed) {
                ExifMnoteData *mn_d = exif_data_get_mnote_data(ed);
                if (mn_d) {
                    cnt_loader = exif_mnote_data_count(mn_d);
                    /* drive value extraction to walk loaded entries */
                    for (int i = 0; i < cnt_loader; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn_d, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(ed);
            }
            exif_loader_unref(ld);
        }
    }

    /* ---- Route 2: direct parse, for the metamorphic cross-check --- */
    int cnt_direct = -1;
    {
        ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);
        if (ed) {
            ExifMnoteData *mn_d = exif_data_get_mnote_data(ed);
            if (mn_d) {
                cnt_direct = exif_mnote_data_count(mn_d);
                for (int i = 0; i < cnt_direct; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn_d, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ed);
        }
    }

    /* ---- Metamorphic oracle --------------------------------------- *
     * The streaming loader and the one-shot parser receive byte-identical
     * EXIF data and must therefore reach interpret_maker_note with the same
     * offset_mnote and parse the same MakerNote. Any correct implementation
     * must yield the same MakerNote entry count. A divergence indicates the
     * two entry paths disagree about how the (attacker-controlled) MakerNote
     * offset relates to the buffer -- exactly the trust the root cause
     * concerns.
     */
    if (cnt_loader >= 0 && cnt_direct >= 0 && cnt_loader != cnt_direct) {
        fprintf(stderr,
                "[oracle:mnote-count-divergence] loader=%d direct=%d "
                "(vendor_sel=%u ctrl_off=%u real_off=%u)\n",
                cnt_loader, cnt_direct, (unsigned)(vendor_sel % 5),
                (unsigned)ctrl_off, (unsigned)real_off);
        std::abort();
    }

    free(buf);
    return 0;
}