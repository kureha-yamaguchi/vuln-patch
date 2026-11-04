#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Little-endian helpers (Fuji MakerNote is always INTEL order; we also build
// the TIFF container in INTEL order to keep offsets consistent).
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
    // Carve the controlling fields explicitly from the fuzz bytes. Give the
    // fuzzer the full range of each: do not clamp them to "safe" values.
    //
    //  byte 0..1  : mnote_entry_offset  (where the MakerNote tag's data lives,
    //               becomes n->offset inside the loader after TIFF parsing)
    //  byte 2..5  : embedded 4-byte intra-note offset spliced at datao+8,
    //               i.e. exif_get_long(buf + datao + 8) in fuji_load
    //  byte 6..7  : Fuji tag count (c) written into the note
    //  byte 8     : how many 12-byte note entry slots to physically emit
    //  byte 9..   : raw payload bytes appended after the note header area
    if (size < 10)
        return 0;

    const uint16_t mnote_entry_off = (uint16_t)(data[0] | (data[1] << 8));
    const uint32_t embedded_off =
        (uint32_t)(data[2] | (data[3] << 8) | (data[4] << 16) |
                   ((uint32_t)data[5] << 24));
    const uint16_t fuji_tagcount = (uint16_t)(data[6] | (data[7] << 8));
    const uint8_t  emit_entries = data[8];
    const uint8_t *payload = data + 9;
    const size_t   payload_len = size - 9;

    // ---------------------------------------------------------------------
    // Build the MakerNote payload itself (this is the buffer the Fuji loader
    // treats as `buf` with offset n->offset). Layout:
    //    "FUJIFILM" (8 bytes)
    //    [4-byte embedded offset] at bytes 8..11  (buf + datao + 8 region when
    //       datao == n->offset; here we place it so the identify + load logic
    //       sees a Fuji header, and the embedded offset is attacker-controlled)
    //    [2-byte tag count]
    //    [emit_entries * 12 bytes of entry records]
    //    [trailing fuzz payload]
    // ---------------------------------------------------------------------
    std::vector<uint8_t> note;
    const char magic[8] = {'F', 'U', 'J', 'I', 'F', 'I', 'L', 'M'};
    note.insert(note.end(), magic, magic + 8);

    // bytes 8..11: the 4-byte intra-note offset that fuji_load adds:
    //   datao += exif_get_long(buf + datao + 8, INTEL)
    // We place it right after the magic so that for n->offset == 0 it sits at
    // datao+? -- the fuzzer mutates both this and mnote_entry_off so the real
    // (datao+8) read location varies; we just supply a controllable field.
    for (int i = 0; i < 4; ++i)
        note.push_back((uint8_t)((embedded_off >> (8 * i)) & 0xff));

    // tag count short at offset 12
    note.push_back((uint8_t)(fuji_tagcount & 0xff));
    note.push_back((uint8_t)((fuji_tagcount >> 8) & 0xff));

    // Emit some 12-byte entry slots (contents from the fuzz payload so the
    // per-entry format/components arithmetic is attacker-driven).
    for (uint8_t e = 0; e < emit_entries; ++e) {
        for (int b = 0; b < 12; ++b) {
            size_t idx = (size_t)e * 12 + b;
            note.push_back(idx < payload_len ? payload[idx] : 0x00);
        }
    }

    // Append remaining raw payload so the loader has extra bytes to (mis)read.
    note.insert(note.end(), payload, payload + payload_len);

    // Pad to a sane minimum so TIFF entry construction is well-formed.
    while (note.size() < 32)
        note.push_back(0x00);

    const uint32_t note_len = (uint32_t)note.size();

    // ---------------------------------------------------------------------
    // Build the surrounding EXIF/TIFF/IFD0 container (INTEL byte order).
    //
    //   "Exif\0\0"                         6 bytes  (ExifHeader)
    //   TIFF header: "II" 0x2a00 ifd0off   8 bytes  (ifd0off = 8)
    //   IFD0: count=1, one entry (MakerNote tag 0x927c),
    //         next-IFD = 0
    //   MakerNote data blob = `note`
    //
    // The MakerNote entry's value offset points at the note blob; that value
    // (relative to the TIFF base) becomes data->priv->offset_mnote, forwarded
    // to exif_mnote_data_set_offset() and thus to n->offset. We additionally
    // bias it by the fuzzer-controlled mnote_entry_off so n->offset itself is
    // attacker-chosen and may be inconsistent with buf_size.
    // ---------------------------------------------------------------------
    const size_t exif_hdr = 6;
    const size_t tiff_base = exif_hdr;      // TIFF starts here ("II...")
    const size_t tiff_hdr_len = 8;          // II,2a00,ifd0off
    const size_t ifd0_off = 8;              // relative to tiff_base
    const size_t ifd0_abs = tiff_base + ifd0_off;

    // IFD0: 2 (count) + 12 (one entry) + 4 (next ifd) = 18 bytes
    const size_t ifd0_len = 2 + 12 + 4;
    const size_t note_abs = ifd0_abs + ifd0_len;   // note data placed after IFD

    std::vector<uint8_t> buf;
    buf.resize(note_abs + note_len, 0);

    // EXIF header
    const char eh[6] = {'E', 'x', 'i', 'f', 0, 0};
    memcpy(buf.data(), eh, 6);

    // TIFF header (INTEL)
    buf[tiff_base + 0] = 'I';
    buf[tiff_base + 1] = 'I';
    put16(buf, tiff_base + 2, 0x002a);
    put32(buf, tiff_base + 4, (uint32_t)ifd0_off);

    // IFD0
    put16(buf, ifd0_abs + 0, 1);  // one directory entry

    // Entry 0: MakerNote tag 0x927c, format UNDEFINED(7), components=note_len,
    //          value offset = note data location relative to TIFF base,
    //          biased by the fuzzer-controlled offset.
    size_t ent = ifd0_abs + 2;
    put16(buf, ent + 0, 0x927c);                       // EXIF_TAG_MAKER_NOTE
    put16(buf, ent + 2, 7);                             // FORMAT_UNDEFINED
    put32(buf, ent + 4, note_len);                      // components == bytes
    // value offset is relative to the TIFF base (d+6 region); offset_mnote is
    // derived from this. Fold in the fuzzer's value so n->offset is unclamped.
    uint32_t val_off = (uint32_t)(note_abs - tiff_base) + mnote_entry_off;
    put32(buf, ent + 8, val_off);

    // next IFD = 0
    put32(buf, ifd0_abs + 2 + 12, 0);

    // MakerNote data blob
    memcpy(buf.data() + note_abs, note.data(), note_len);

    // ---------------------------------------------------------------------
    // Drive the real public API: this parses the TIFF, reaches
    // interpret_maker_note -> exif_mnote_data_fuji_identify -> fuji_new ->
    // exif_mnote_data_set_offset(n->offset = offset_mnote) ->
    // exif_mnote_data_load -> exif_mnote_data_fuji_load, where datao =
    // 6 + n->offset and datao += exif_get_long(buf+datao+8) with only
    // CHECKOVERFLOW guards against buf_size -- the H5 sibling site.
    // ---------------------------------------------------------------------
    ExifData *ed = exif_data_new_from_data(buf.data(), (unsigned int)buf.size());
    if (ed) {
        // Exercise the loaded MakerNote state through sibling APIs, driving the
        // Fuji-parsed entries through value extraction before teardown.
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }

        // Re-serialise to exercise the save path over Fuji-loaded entries.
        unsigned char *out = NULL;
        unsigned int outlen = 0;
        exif_data_save_data(ed, &out, &outlen);
        if (out) free(out);

        exif_data_fix(ed);
        exif_data_unref(ed);
    }

    return 0;
}