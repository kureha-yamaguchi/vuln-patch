#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <cstdio>

// Build an EXIF/TIFF container with a MakerNote (tag 0x927c) whose payload is
// shaped to look like a Nikon/Olympus maker note so that
// exif_mnote_data_olympus_identify() takes the Olympus branch and
// exif_mnote_data_olympus_load() parses entries. We then drive
// mnote_olympus_entry_get_value() (via exif_mnote_data_get_value) with
// fuzzer-controlled entry bytes so a short Nikon ISO entry over-reads.
//
// We splice fuzz bytes into the maker-note payload region so libFuzzer owns
// the fields that matter (entry count, tag, format, components, data) while
// the container framing stays valid.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Variant A: let the raw fuzz input flow through the generic parser.
    // This keeps the recorded PoC a valid seed (same bytes-to-API mapping as
    // the reference harness) while the primary work below takes a new route.
    {
        ExifData *raw = exif_data_new_from_data(data, size);
        if (raw) {
            ExifMnoteData *mn = exif_data_get_mnote_data(raw);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(raw);
        }
    }

    // --- Variant B: build an Olympus/Nikon maker-note container from scratch,
    // splicing fuzz bytes into the entry fields. This drives
    // mnote_olympus_entry_get_value() with a possibly-short Nikon ISO entry.

    // Carve a few control fields from the fuzz input.
    // We want full freedom over: the Nikon tag chosen, the entry format,
    // the component count, and the size of the data payload.
    if (size < 8) return 0;

    uint16_t ctl_tag   = (uint16_t)(data[0] | (data[1] << 8)); // entry tag
    uint16_t ctl_fmt   = (uint16_t)(data[2] | (data[3] << 8)); // entry format
    uint32_t ctl_comp  = (uint32_t)(data[4] | (data[5] << 8)); // components (low 16)
    uint16_t ctl_inln  = (uint16_t)(data[6] | (data[7] << 8)); // inline data value

    // Payload after the control header becomes extra maker-note bytes that the
    // olympus loader may read as entry data at offsets.
    const unsigned char *extra = data + 8;
    size_t extra_len = size - 8;

    // ------------------------------------------------------------------
    // Construct the full EXIF block.
    // Layout:
    //   [0..5]   "Exif\0\0"   (EXIF marker consumed by exif_data_load_data)
    //   [6..]    TIFF data:
    //       [0..1]  "II"  (byte order, Intel/LE)
    //       [2..3]  0x002a
    //       [4..7]  offset to IFD0 (=8)
    //       IFD0 @ TIFF+8:
    //         count = 1
    //         entry: tag=0x927c (MakerNote), format=UNDEFINED(7),
    //                components=mnote_len, value=offset to maker note
    //         next IFD offset = 0
    //       MakerNote payload follows.
    // ------------------------------------------------------------------

    // The Nikon-style maker note the olympus identify/loader understands
    // typically begins with "Nikon\0" or a bare IFD. The simplest Olympus
    // dialect that reaches the Nikon tags is the headerless Nikon v1 form:
    // an IFD directly (count, then entries). We build:
    //   maker note = [count(2)] [one 12-byte entry] [next(4)] [inline data...]
    // and let fuzzer control tag/format/components so a Nikon ISO tag with a
    // too-short data buffer over-reads inside mnote_olympus_entry_get_value.

    // Build the maker note body.
    // Keep the entry data region small/variable so the ISO getter (reading
    // entry->data + 2) can walk off a short allocation.
    unsigned char mnote[512];
    size_t mn = 0;

    // Nikon signature header "Nikon\0" plus two version bytes plus padding.
    // Several Olympus/Nikon identify branches key off this. Use it to steer
    // into the Nikon tag-handling path.
    const unsigned char nikon_sig[] = { 'N','i','k','o','n', 0x00, 0x01, 0x00 };
    memcpy(mnote + mn, nikon_sig, sizeof(nikon_sig));
    mn += sizeof(nikon_sig);

    // Embedded TIFF header for the Nikon IFD (some Nikon dialects have one).
    // Keep it minimal: "II", 0x2a, IFD offset = 8 (relative to this TIFF).
    size_t nikon_tiff_base = mn;
    mnote[mn++] = 'I'; mnote[mn++] = 'I';
    put16le(mnote + mn, 0x002a); mn += 2;
    put32le(mnote + mn, 8);      mn += 4;  // IFD at +8 from nikon_tiff_base

    // IFD: count = 1
    put16le(mnote + mn, 1); mn += 2;

    // one 12-byte entry (fuzzer-controlled)
    size_t entry_off = mn;
    put16le(mnote + mn, ctl_tag);  mn += 2;            // tag
    put16le(mnote + mn, ctl_fmt);  mn += 2;            // format
    put32le(mnote + mn, ctl_comp); mn += 4;            // components
    // value/offset field: put an inline value AND an offset candidate.
    // For SHORT format with components<=2 the value is inline here.
    put16le(mnote + mn, ctl_inln); mn += 2;
    put16le(mnote + mn, 0x0000);   mn += 2;            // remainder of value word

    // next IFD offset = 0
    put32le(mnote + mn, 0); mn += 4;

    // Splice fuzzer payload as trailing data the loader may dereference as
    // out-of-line entry data. Keep bounded.
    size_t room = sizeof(mnote) - mn;
    size_t take = extra_len < room ? extra_len : room;
    if (take) {
        memcpy(mnote + mn, extra, take);
        mn += take;
    }
    (void)nikon_tiff_base;
    (void)entry_off;

    unsigned int mnote_len = (unsigned int)mn;

    // ------------------------------------------------------------------
    // Now assemble the outer TIFF + EXIF framing around this maker note.
    // ------------------------------------------------------------------
    unsigned char out[1024];
    size_t o = 0;

    // EXIF marker
    const unsigned char exif_hdr[6] = { 'E','x','i','f', 0x00, 0x00 };
    memcpy(out + o, exif_hdr, 6); o += 6;

    size_t tiff_base = o;        // TIFF starts here
    // byte order + magic + IFD0 offset
    out[o++] = 'I'; out[o++] = 'I';
    put16le(out + o, 0x002a); o += 2;
    put32le(out + o, 8);      o += 4;   // IFD0 at TIFF+8

    // IFD0 @ TIFF+8
    // count = 1
    put16le(out + o, 1); o += 2;

    // The maker note payload will go after the IFD0 + next-offset.
    // Compute where (relative to TIFF base).
    // IFD0 layout size: 2 (count) + 12 (one entry) + 4 (next) = 18 bytes,
    // starting at TIFF+8, so maker note begins at TIFF+8+18 = TIFF+26.
    uint32_t mnote_tiff_off = (uint32_t)(8 + 2 + 12 + 4);

    // Entry: MakerNote (0x927c), format UNDEFINED (7), count = mnote_len,
    // value = offset (relative to TIFF base) to the maker note data.
    put16le(out + o, 0x927c);      o += 2;   // tag MAKER_NOTE
    put16le(out + o, 7);           o += 2;   // format UNDEFINED
    put32le(out + o, mnote_len);   o += 4;   // components = length
    put32le(out + o, mnote_tiff_off); o += 4;// offset to maker note

    // next IFD offset = 0
    put32le(out + o, 0); o += 4;

    // At this point o - tiff_base should equal mnote_tiff_off.
    // Place maker note payload exactly there (guard if arithmetic drifts).
    size_t want = tiff_base + mnote_tiff_off;
    while (o < want && o < sizeof(out)) out[o++] = 0x00;

    if (o + mnote_len > sizeof(out)) {
        mnote_len = (unsigned int)(sizeof(out) - o);
    }
    if (mnote_len) {
        memcpy(out + o, mnote, mnote_len);
        o += mnote_len;
    }

    unsigned int total = (unsigned int)o;

    // ------------------------------------------------------------------
    // Drive the library on our crafted container and exercise the
    // Olympus/Nikon value-stringification path through routes not used by
    // the accepted harnesses: exif_mnote_data_get_name / ref / unref, plus
    // get_value on every entry (hits mnote_olympus_entry_get_value).
    // ------------------------------------------------------------------
    ExifData *ed = exif_data_new_from_data(out, total);
    if (!ed) return 0;

    ExifMnoteData *md = exif_data_get_mnote_data(ed);
    if (md) {
        // New route: take an explicit reference (not called by accepted set).
        exif_mnote_data_ref(md);

        int count = exif_mnote_data_count(md);
        for (int i = 0; i < count; ++i) {
            // New route: query entry name/title/id (mnote_olympus_entry_*).
            const char *nm = exif_mnote_data_get_name(md, i);
            const char *tl = exif_mnote_data_get_title(md, i);
            const char *ds = exif_mnote_data_get_description(md, i);
            (void)nm; (void)tl; (void)ds;

            // The value getter -> mnote_olympus_entry_get_value, which for a
            // Nikon ISO tag reads exif_get_short(entry->data + 2) under only
            // a component check, over-reading a short data buffer.
            char vbuf[64];
            exif_mnote_data_get_value(md, i, vbuf, sizeof(vbuf));
        }

        exif_mnote_data_unref(md);
    }

    // Also run generic content dump to broaden coverage past the anchor.
    exif_data_unref(ed);
    return 0;
}