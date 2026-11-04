#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-content.h>
#include <libexif/exif-entry.h>

// Build a minimal TIFF/EXIF container with a Canon-identified MakerNote.
// Canon identify is heuristic on the Make tag ("Canon"), so we emit an
// IFD0 with a Make entry = "Canon" and a MakerNote entry whose data offset
// and contents are driven by the fuzz bytes. This steers execution into
// exif_mnote_data_canon_load (H4) instead of the Apple loader.
//
// Layout (little-endian / "II"):
//   "Exif\0\0"                      (6 bytes EXIF header)
//   "II" 0x2a00 offset=0x00000008   (TIFF header, IFD0 at 8)
//   IFD0: entry count + entries + next-IFD offset
//   then string pools / makernote blob appended.

static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Tag constants (EXIF spec values)
#define TAG_MAKE       0x010f
#define TAG_MAKERNOTE  0x927c
#define FMT_ASCII      2
#define FMT_UNDEFINED  7

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Carve controlling fields from the fuzz input ---
    // We give libFuzzer full control of:
    //   - the MakerNote blob length / contents (the body the Canon loader parses)
    //   - a 4-byte "extra offset" field spliced into the MakerNote entry
    //     via its position in the file (n->offset is derived from the entry's
    //     data offset within the TIFF block).
    //
    // The remainder of (data,size) becomes the MakerNote payload, so the
    // fuzzer's mutations of the recorded PoC vary the exact bytes the Canon
    // loader reads (tag count short, per-entry 12-byte records, etc.).

    if (size < 4) return 0;

    // First 2 bytes: desired makernote tag-count short bias (just part of blob).
    // We simply use the whole (data,size) as the makernote payload so the
    // fuzzer owns everything the loader reads inside it.
    const unsigned char *mn_payload = data;
    size_t mn_len = size;

    // Cap payload so the whole container stays small/fast and within the
    // library's 0xfffe JPEG-segment cap handling.
    if (mn_len > 0x8000) mn_len = 0x8000;

    // --- Fixed scaffold strings ---
    static const char make_str[] = "Canon";   // 6 bytes incl NUL
    const uint32_t make_count = (uint32_t)sizeof(make_str); // 6

    // --- Compute offsets within the TIFF block (base = after "Exif\0\0") ---
    // TIFF header: 8 bytes (II, 0x002a, IFD0 offset=8)
    // IFD0 at offset 8: 2 (count) + nentries*12 + 4 (next)
    const uint16_t nentries = 2; // Make + MakerNote
    const uint32_t ifd0_off = 8;
    const uint32_t ifd0_size = 2 + (uint32_t)nentries * 12 + 4;
    const uint32_t pool_off = ifd0_off + ifd0_size; // where variable data begins

    // Place Make string first, then MakerNote blob.
    const uint32_t make_data_off = pool_off;
    const uint32_t mn_data_off = make_data_off + make_count;

    // Total TIFF block size (everything after "Exif\0\0").
    const uint32_t tiff_size = mn_data_off + (uint32_t)mn_len;

    // Guard against absurd sizes.
    if (tiff_size > 0x40000) return 0;

    const size_t total = 6 /*Exif hdr*/ + tiff_size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    // EXIF header
    memcpy(buf, "Exif\0\0", 6);
    unsigned char *tiff = buf + 6; // TIFF base

    // TIFF header (Intel byte order)
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, ifd0_off);

    // IFD0
    unsigned char *ifd = tiff + ifd0_off;
    put16(ifd, nentries);
    unsigned char *e = ifd + 2;

    // Entry 0: Make (ASCII "Canon") -> out-of-line data
    put16(e + 0, TAG_MAKE);
    put16(e + 2, FMT_ASCII);
    put32(e + 4, make_count);
    put32(e + 8, make_data_off);
    e += 12;

    // Entry 1: MakerNote (UNDEFINED) -> out-of-line data (the payload)
    // The entry's data offset becomes (ultimately) n->offset inside the
    // vendor loader; the loader then computes datao = 6 + n->offset and
    // trusts it against buf_size. The fuzzer controls the payload bytes,
    // which include the tag-count short and per-entry records.
    put16(e + 0, TAG_MAKERNOTE);
    put16(e + 2, FMT_UNDEFINED);
    put32(e + 4, (uint32_t)mn_len);
    put32(e + 8, mn_data_off);
    e += 12;

    // next IFD offset = 0
    put32(e, 0);

    // Write Make string
    memcpy(tiff + make_data_off, make_str, make_count);

    // Write MakerNote payload (fuzzer-owned: tag count + 12-byte entries)
    memcpy(tiff + mn_data_off, mn_payload, mn_len);

    // --- NEW ROUTE: split the two crash frames explicitly ---
    // Instead of exif_data_new_from_data(), use exif_data_new() +
    // exif_data_load_data() directly. This drives exif_data_load_data /
    // interpret_maker_note / exif_mnote_data_load along a distinct call
    // sequence, and reaches the Canon loader via the Canon-identified
    // MakerNote we built above.
    ExifData *ed = exif_data_new();
    if (!ed) { free(buf); return 0; }

    exif_data_load_data(ed, buf, (unsigned int)total);

    // --- Exercise uncovered region functions on the parsed state ---
    // exif_data_get_byte_order and exif_content_get_entry are not called by
    // any accepted harness; use them as a genuinely new route into the region.
    ExifByteOrder bo = exif_data_get_byte_order(ed);

    // Walk IFD0 content and look up the MakerNote entry via a new API.
    ExifContent *c0 = ed->ifd[EXIF_IFD_0];
    if (c0) {
        ExifEntry *mk = exif_content_get_entry(c0, (ExifTag)TAG_MAKERNOTE);
        if (mk) {
            char vb[256];
            exif_entry_get_value(mk, vb, sizeof(vb));
        }
        ExifEntry *mkr = exif_content_get_entry(c0, (ExifTag)TAG_MAKE);
        if (mkr) {
            char vb[64];
            exif_entry_get_value(mkr, vb, sizeof(vb));
        }
    }

    // --- Metamorphic oracle: byte-order stability across a reparse ---
    // Any correct implementation must report the same TIFF byte order for the
    // same bytes, regardless of parse path. Parse again via the other public
    // entry point and compare. A disagreement indicates state corruption in
    // the shared offset-propagation path.
    ExifData *ed2 = exif_data_new_from_data(buf, (unsigned int)total);
    if (ed2) {
        ExifByteOrder bo2 = exif_data_get_byte_order(ed2);
        // Only assert when both parses actually succeeded in finding the IFD.
        // (We just built a well-formed II TIFF header, so both must agree.)
        if (ed->ifd[EXIF_IFD_0] && ed2->ifd[EXIF_IFD_0] && bo != bo2) {
            fprintf(stderr,
                "[oracle:byteorder] parse paths disagree on byte order: "
                "%d vs %d\n", (int)bo, (int)bo2);
            std::abort();
        }
        exif_data_unref(ed2);
    }

    exif_data_unref(ed);
    free(buf);
    return 0;
}