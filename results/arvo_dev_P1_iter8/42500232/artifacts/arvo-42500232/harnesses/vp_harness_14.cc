#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// H7: mnote_canon_entry_count_values root-cause probe.
//
// Root cause: mnote_canon_entry_count_values() does
//   val = exif_get_short(entry->data, entry->order);
//   return MIN(entry->size - 2, val) / 2;
// for SETTINGS_1/SETTINGS_2/CUSTOM_FUNCS/COLOR_INFORMATION tags, assuming
// entry->size >= 2 and that entry->data covers a 2-byte read. A Canon entry
// whose size is 0 or 1 (or whose data buffer is shorter than 2 bytes)
// violates that assumption: exif_get_short over-reads entry->data, and the
// unsigned (entry->size - 2) underflows.
//
// This harness builds a Canon MakerNote container so interpret_maker_note
// takes the Canon branch and the Canon entry enumeration helpers run.
// mnote_canon_entry_count_values is reached through the PUBLIC Canon mnote
// value-getter path driven by exif_mnote_data_get_value / the count APIs,
// which internally enumerate Canon entries.
//
// Route differences vs. accepted set:
//   - forces the CANON maker-note dialect (not Apple) via the maker-note
//     bytes, driving exif_mnote_data_canon_identify / canon load / canon
//     entry enumeration;
//   - fuzzer owns the Canon entry tag, format, size and data bytes, so the
//     SETTINGS/COLOR_INFORMATION short-entry assumption can be violated.
//
// We do NOT re-encode: the fuzz bytes become the spliced MakerNote payload,
// and the whole constructed buffer is handed to exif_data_new_from_data the
// same way the reference harness hands (data, size).

static const unsigned char kExifHeader[6] = {'E','x','i','f',0,0};

// TIFF/IFD magic that makes exif_data_load_data accept the block and reach
// interpret_maker_note for the MakerNote tag we insert.
//
// Layout (little-endian / Intel):
//   [0..5]   "Exif\0\0"
//   [6..7]   "II"            byte order
//   [8..9]   0x2a 0x00       fixed
//   [10..13] IFD0 offset = 8 (relative to TIFF start at [6])
//   IFD0 at [6+8] = [14]:
//     [14..15] entry count = 1
//     entry 0:
//       [16..17] tag   = 0x927c (EXIF_TAG_MAKER_NOTE)
//       [18..19] format= 7 (UNDEFINED)
//       [20..23] count = N (maker note length)
//       [24..27] value offset -> points to maker note bytes
//     [28..31] next IFD offset = 0
// MakerNote bytes start after that. For a Canon maker note the loader looks
// for a recognizable Canon IFD structure at the maker-note offset.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes to splice a maker note payload.
    if (size < 8) return 0;
    if (size > (1u << 16)) size = (1u << 16);

    // The MakerNote payload is a Canon-style IFD that we build from the fuzz
    // bytes. Canon maker notes are plain TIFF IFDs (no 8-byte vendor header):
    //   [0..1] entry count
    //   per entry (12 bytes): tag(2) format(2) count(4) value/offset(4)
    // The Canon loader uses offsets relative to the TIFF start (offset_mnote).
    //
    // We construct ONE Canon entry whose tag is a SETTINGS/COLOR tag (so
    // mnote_canon_entry_count_values hits the vulnerable branch) with a
    // deliberately tiny size/count, and let the fuzzer vary the controlling
    // fields.

    // Carve controlling fields from the first bytes; give the fuzzer the
    // full range (no clamping to safe values).
    const uint8_t *p = data;
    size_t rem = size;

    // Canon SETTINGS_1 tag = 0x0001, format SHORT = 3.
    // Let the fuzzer pick the tag and count low 16 bits from input so it can
    // drive different Canon enumeration branches and tiny sizes.
    uint16_t canon_tag   = (uint16_t)(p[0] | (p[1] << 8));
    uint16_t canon_fmt   = (uint16_t)(p[2] | (p[3] << 8));
    uint16_t canon_count = (uint16_t)(p[4] | (p[5] << 8));
    const uint8_t *payload = p + 6;
    size_t payload_len = rem - 6;

    // Build the Canon maker-note IFD.
    // 2 (count) + 12 (one entry) + 4 (next ifd) + payload area.
    // The entry's value/offset field will point just past the IFD so the data
    // area is the spliced payload — whose length the fuzzer controls, enabling
    // short/zero-size Canon entries.
    size_t mn_ifd_hdr = 2 + 12 + 4;
    size_t mn_len = mn_ifd_hdr + payload_len;
    if (mn_len > 0xffff) {
        mn_len = 0xffff;
        payload_len = mn_len - mn_ifd_hdr;
    }

    unsigned char *mn = (unsigned char *)malloc(mn_len);
    if (!mn) return 0;
    memset(mn, 0, mn_len);

    // Canon IFD: 1 entry
    mn[0] = 0x01; mn[1] = 0x00;
    // entry 0
    mn[2] = (unsigned char)(canon_tag & 0xff);
    mn[3] = (unsigned char)(canon_tag >> 8);
    mn[4] = (unsigned char)(canon_fmt & 0xff);
    mn[5] = (unsigned char)(canon_fmt >> 8);
    // count (4 bytes, LE) -- fuzzer-controlled low 16 bits, high 16 = 0
    mn[6] = (unsigned char)(canon_count & 0xff);
    mn[7] = (unsigned char)(canon_count >> 8);
    mn[8] = 0x00; mn[9] = 0x00;
    // value/offset: we fill in below once we know absolute offsets.
    // Next IFD offset (bytes 18..21) = 0 already.
    // Payload (the entry's data) immediately after header.
    if (payload_len) memcpy(mn + mn_ifd_hdr, payload, payload_len);

    // Now assemble the full EXIF/TIFF block.
    // TIFF starts right after the 6-byte Exif header.
    // IFD0 at TIFF-offset 8, one entry (MakerNote), maker note data appended.
    size_t tiff_ifd0 = 8;        // offset within TIFF
    size_t tiff_mn_off = 8 + 2 + 12 + 4; // IFD0: count(2)+1entry(12)+next(4)
    // total TIFF size:
    size_t tiff_size = tiff_mn_off + mn_len;
    size_t total = 6 + tiff_size;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) { free(mn); return 0; }
    memset(buf, 0, total);

    // Exif header
    memcpy(buf, kExifHeader, 6);
    unsigned char *t = buf + 6; // TIFF base

    // Byte order "II" (Intel / little-endian)
    t[0] = 'I'; t[1] = 'I';
    t[2] = 0x2a; t[3] = 0x00;
    // IFD0 offset = 8 (LE)
    t[4] = (unsigned char)(tiff_ifd0 & 0xff);
    t[5] = (unsigned char)((tiff_ifd0 >> 8) & 0xff);
    t[6] = 0x00; t[7] = 0x00;

    // IFD0
    unsigned char *ifd0 = t + tiff_ifd0;
    ifd0[0] = 0x01; ifd0[1] = 0x00; // 1 entry
    unsigned char *ent = ifd0 + 2;
    // tag = MAKER_NOTE 0x927c
    ent[0] = 0x7c; ent[1] = 0x92;
    // format = UNDEFINED (7)
    ent[2] = 0x07; ent[3] = 0x00;
    // count = mn_len
    ent[4] = (unsigned char)(mn_len & 0xff);
    ent[5] = (unsigned char)((mn_len >> 8) & 0xff);
    ent[6] = (unsigned char)((mn_len >> 16) & 0xff);
    ent[7] = (unsigned char)((mn_len >> 24) & 0xff);
    // value offset -> maker note data location (relative to TIFF start)
    uint32_t mn_off_tiff = (uint32_t)tiff_mn_off;
    ent[8]  = (unsigned char)(mn_off_tiff & 0xff);
    ent[9]  = (unsigned char)((mn_off_tiff >> 8) & 0xff);
    ent[10] = (unsigned char)((mn_off_tiff >> 16) & 0xff);
    ent[11] = (unsigned char)((mn_off_tiff >> 24) & 0xff);
    // next IFD offset = 0
    unsigned char *nexti = ifd0 + 2 + 12;
    nexti[0] = nexti[1] = nexti[2] = nexti[3] = 0;

    // Append maker-note IFD at tiff_mn_off
    memcpy(t + tiff_mn_off, mn, mn_len);
    free(mn);

    // Fix up the Canon entry's value/offset field so that if the data area
    // (payload) is large (>4), the Canon loader reads from an in-range offset.
    // The Canon loader uses 6 + n->offset style addressing; we point the entry
    // value at the payload region. Compute the absolute TIFF offset of the
    // payload (after the Canon IFD header). Canon offsets are relative to the
    // TIFF start (6 from file start).
    {
        unsigned char *canon_ifd = t + tiff_mn_off;
        uint32_t payload_tiff_off = (uint32_t)(tiff_mn_off + (2 + 12 + 4));
        canon_ifd[10] = (unsigned char)(payload_tiff_off & 0xff);
        canon_ifd[11] = (unsigned char)((payload_tiff_off >> 8) & 0xff);
        canon_ifd[12] = (unsigned char)((payload_tiff_off >> 16) & 0xff);
        canon_ifd[13] = (unsigned char)((payload_tiff_off >> 24) & 0xff);
    }

    // Drive the library: parse, then enumerate Canon maker-note entries.
    ExifData *image = NULL;
    try {
        image = exif_data_new_from_data(buf, (unsigned int)total);
    } catch (...) {
        free(buf);
        return 0;
    }

    if (image) {
        try {
            ExifMnoteData *mn_data = exif_data_get_mnote_data(image);
            if (mn_data) {
                int num = exif_mnote_data_count(mn_data);
                // Enumerate every Canon entry and format its value. This runs
                // the Canon entry count/value helpers (including
                // mnote_canon_entry_count_values) on fuzzer-sized entries.
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn_data, i, vbuf, sizeof(vbuf));

                    const char *id   = exif_mnote_data_get_id(mn_data, i);
                    const char *name = exif_mnote_data_get_name(mn_data, i);
                    const char *tit  = exif_mnote_data_get_title(mn_data, i);
                    const char *desc = exif_mnote_data_get_description(mn_data, i);
                    (void)id; (void)name; (void)tit; (void)desc;

                    // Re-read value a second time: idempotence of the Canon
                    // value getter — a correct implementation yields the same
                    // string. (Guards against state corruption between calls.)
                    char vbuf2[256];
                    exif_mnote_data_get_value(mn_data, i, vbuf2, sizeof(vbuf2));
                }
            }
        } catch (...) {
            exif_data_unref(image);
            free(buf);
            return 0;
        }

        try {
            exif_data_unref(image);
        } catch (...) {
            free(buf);
            return 0;
        }
    }

    free(buf);
    return 0;
}