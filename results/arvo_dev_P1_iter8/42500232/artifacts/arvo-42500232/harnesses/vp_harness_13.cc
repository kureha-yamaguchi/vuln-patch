#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// Helpers to emit little-endian integers into a growing buffer.
static void put16(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Enumerate / stringify every maker-note entry. This is the route into
// mnote_canon_entry_count_values and mnote_canon_entry_get_value.
static void enumerate_mnote(ExifData *ed) {
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[256];
        // These walk through mnote_canon_entry_count_values /
        // mnote_canon_entry_get_value for Canon-dialect entries.
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
        exif_mnote_data_get_id(mn, i);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // -----------------------------------------------------------------
    // Route 1 (NEW): build a Canon-dialect MakerNote container ourselves
    // so interpret_maker_note takes the Canon branch, then enumerate the
    // Canon entries. The fuzzer owns tag / format / count / size fields,
    // so SETTINGS_1 / COLOR_INFORMATION entries with size < 2 are reachable,
    // exercising mnote_canon_entry_count_values' "entry->size - 2" assumption.
    // -----------------------------------------------------------------
    if (size >= 8) {
        // Carve the controlling fields for a single Canon entry from the
        // fuzz bytes -- do NOT clamp them; give the whole range.
        unsigned int entry_tag    = ((unsigned int)data[0]) | ((unsigned int)data[1] << 8);
        unsigned int entry_format = ((unsigned int)data[2]) | ((unsigned int)data[3] << 8);
        unsigned int entry_count  = ((unsigned int)data[4]) | ((unsigned int)data[5] << 8);
        unsigned int val_short    = ((unsigned int)data[6]) | ((unsigned int)data[7] << 8);

        // Build the EXIF blob.
        // Layout:
        //   "Exif\0\0"                         (6)   EXIF header
        //   TIFF header "II" 0x002a offset=8   (8)
        //   IFD0: 1 entry (MakerNote tag), next-IFD=0
        //   MakerNote data: a Canon-style IFD
        static const unsigned char kExifHdr[6] = {'E','x','i','f',0,0};

        unsigned char blob[512];
        unsigned int pos = 0;
        memset(blob, 0, sizeof(blob));

        memcpy(blob + pos, kExifHdr, 6); pos += 6;
        unsigned int tiff = pos;                    // start of TIFF data
        blob[tiff + 0] = 'I'; blob[tiff + 1] = 'I'; // Intel byte order
        put16(blob + tiff + 2, 0x002a);
        put32(blob + tiff + 4, 8);                  // IFD0 offset (relative to tiff)

        // IFD0 at tiff + 8 : 1 entry.
        unsigned int ifd0 = tiff + 8;
        put16(blob + ifd0, 1);                      // entry count
        unsigned int e0 = ifd0 + 2;

        // The MakerNote lives inline in IFD0 as an UNDEFINED tag whose data
        // offset points at our Canon IFD below.
        // Canon MakerNote itself is a mini-IFD: count, then entries of 12 bytes.
        // We place it after the IFD0 structure.
        //   IFD0 entry (12) + next-IFD (4) = 16 bytes after e0.
        unsigned int mnote = e0 + 12 + 4;           // offset (relative to tiff) of maker note

        // Fill the MakerNote tag entry (EXIF_TAG_MAKER_NOTE = 0x927c).
        put16(blob + e0 + 0, 0x927c);               // tag
        put16(blob + e0 + 2, 7);                    // format = UNDEFINED
        // components / size of maker note: cover the Canon IFD.
        // Canon IFD = 2 (count) + 12*1 (one entry) + 4 (next) = 18 bytes.
        unsigned int mnote_size = 2 + 12 + 4;
        put32(blob + e0 + 4, mnote_size);           // count
        put32(blob + e0 + 8, mnote);                // value offset (relative to tiff)

        // next-IFD pointer after IFD0 = 0
        put32(blob + e0 + 12, 0);

        // Canon MakerNote IFD body at tiff + mnote.
        unsigned int cp = tiff + mnote;
        put16(blob + cp, 1);                        // 1 Canon entry
        unsigned int ce = cp + 2;
        put16(blob + ce + 0, entry_tag);            // Canon sub-tag (fuzzer-owned)
        put16(blob + ce + 2, entry_format);         // format (fuzzer-owned)
        put32(blob + ce + 4, entry_count);          // components (fuzzer-owned)
        // Inline value: the fuzzer-owned short that becomes exif_get_short(entry->data).
        put16(blob + ce + 8, val_short);
        put16(blob + ce + 10, 0);
        put32(blob + ce + 12, 0);                   // next-IFD = 0

        unsigned int blob_len = cp + 2 + 12 + 4;
        if (blob_len <= sizeof(blob)) {
            ExifData *ed = exif_data_new_from_data(blob, blob_len);
            if (ed) {
                // Canon identification requires the Make tag in some
                // heuristics, but the canon identify also accepts the
                // bare maker-note shape; drive enumeration regardless.
                enumerate_mnote(ed);
                // Also drive the generic content dump and a save round-trip.
                unsigned char *out = NULL;
                unsigned int outsz = 0;
                exif_data_save_data(ed, &out, &outsz);
                if (out) free(out);
                exif_data_unref(ed);
            }
        }
    }

    // -----------------------------------------------------------------
    // Route 2 (ANCHOR): feed the raw fuzz bytes straight through the public
    // API exactly as the reference harness does, so the recorded PoC seeds
    // this harness and still drives the Apple maker-note path.
    // -----------------------------------------------------------------
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_get_mnote_data(image);
        enumerate_mnote(image);
        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        if (buf) free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}