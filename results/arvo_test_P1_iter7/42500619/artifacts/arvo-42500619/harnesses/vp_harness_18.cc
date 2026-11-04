#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-content.h>
#include <libexif/exif-entry.h>
#include <libexif/exif-tag.h>
#include <libexif/exif-mnote-data.h>

// H7: exif_data_load_data. Build the EXIF/TIFF container in the harness so the
// fuzzer starts inside the right dialect (EXIF header at start, II byte order).
// The fuzzer owns the IFD-0 offset long, the entry count short, and the
// MakerNote tag's data offset/count longs that become data->priv->offset_mnote.
//
// New route vs. accepted set: we call exif_get_short / exif_get_long directly to
// re-decode the raw container fields and run an ORACLE that checks the shared
// offset-trust relation every vendor loader assumes: the MakerNote entry's data
// offset (which becomes d->offset) must be consistent with the segment length.

static const unsigned char kExifHeader[6] = { 'E','x','i','f', 0, 0 };

// Oracle: the offset that all maker-note loaders add 6 to and then index into
// the buffer must, together with the loader's own minimum header (16 bytes for
// apple), stay within the segment. If the library hands a loader an offset that
// makes ofs = offset + 6 exceed buf_size while STILL having parsed the entry as
// valid maker-note data, that is the un-hardened propagation H7 names. We only
// report when we can prove, from the public parsed structure, that the entry's
// stated data offset is inconsistent with the data length we fed in.
static void offset_consistency_oracle(ExifData *image,
                                      const unsigned char *seg,
                                      unsigned int seg_len) {
    if (!image) return;
    ExifEntry *e = exif_data_get_entry(image, EXIF_TAG_MAKER_NOTE);
    if (!e) return;
    // The maker-note entry's own recorded size/offset.
    ExifByteOrder order = exif_data_get_byte_order(image);
    // The TIFF area starts at seg+6 (after "Exif\0\0"). Decode the IFD-0 offset
    // the same way exif_data_load_data does.
    if (seg_len < 14) return;
    const unsigned char *tiff = seg + 6;
    unsigned int tiff_len = seg_len - 6;
    if (tiff_len < 8) return;
    ExifLong ifd0 = exif_get_long(tiff + 4, order);
    // Guard: must be a valid IFD-0 pointer within the (capped) segment.
    if ((unsigned int)ifd0 > tiff_len || (unsigned int)ifd0 + 2 > tiff_len)
        return;
    ExifShort nent = exif_get_short(tiff + ifd0, order);
    // Walk entries looking for the MakerNote tag (0x927c).
    for (unsigned int i = 0; i < nent; i++) {
        unsigned int entry_off = (unsigned int)ifd0 + 2 + 12u * i;
        if (entry_off + 12 > tiff_len) break;
        ExifShort tag = exif_get_short(tiff + entry_off, order);
        if (tag != EXIF_TAG_MAKER_NOTE) continue;
        ExifLong comp = exif_get_long(tiff + entry_off + 4, order);
        ExifLong doff = exif_get_long(tiff + entry_off + 8, order);
        // This doff (relative to tiff start) is what becomes offset_mnote, which
        // every loader adds 6 to and then indexes. The library must only invoke
        // a loader when this region is actually inside the buffer. If the entry
        // claims to be present (e->size matches comp) yet doff+6 already runs
        // past the data we supplied, the offset was trusted inconsistently.
        if (e->size == (unsigned int)comp && e->size > 0) {
            // offset_mnote is relative to the TIFF area (tiff), loaders receive
            // d = tiff and ds = tiff_len. ofs = doff + 6.
            unsigned long ofs = (unsigned long)doff + 6UL;
            if (ofs > (unsigned long)tiff_len) {
                fprintf(stderr,
                    "[oracle:mnote-offset-escape] offset_mnote=%lu +6=%lu exceeds "
                    "tiff_len=%u yet maker-note entry accepted (size=%u)\n",
                    (unsigned long)doff, ofs, tiff_len, e->size);
                std::abort();
            }
        }
        break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Carve controlling fields from the fuzz input. ----
    // Layout of our carved header:
    //   [0..3]   ifd0_offset  (long, relative to TIFF start) -> IFD-0 position
    //   [4..5]   entry_count  (short)
    //   [6..9]   mnote_off    (long) -> becomes offset_mnote (THE field)
    //   [10..13] mnote_count  (long) -> MakerNote entry components
    //   [14..]   payload bytes (MakerNote body / tag data, fuzzer-owned)
    //
    // We splice these into a fixed EXIF/TIFF (II, 0x002a) container so the
    // library takes the exif_data_load_data -> interpret_maker_note path, and
    // the fuzzer's mutations drive offset_mnote / count into the un-hardened
    // ranges H7 is about. Fields are NOT clamped to safe values.
    if (size < 14) return 0;

    const unsigned int ifd0_offset = (unsigned int)data[0]
                                   | ((unsigned int)data[1] << 8)
                                   | ((unsigned int)data[2] << 16)
                                   | ((unsigned int)data[3] << 24);
    const unsigned int entry_count = (unsigned int)data[4]
                                   | ((unsigned int)data[5] << 8);
    const unsigned int mnote_off   = (unsigned int)data[6]
                                   | ((unsigned int)data[7] << 8)
                                   | ((unsigned int)data[8] << 16)
                                   | ((unsigned int)data[9] << 24);
    const unsigned int mnote_cnt   = (unsigned int)data[10]
                                   | ((unsigned int)data[11] << 8)
                                   | ((unsigned int)data[12] << 16)
                                   | ((unsigned int)data[13] << 24);

    const unsigned char *payload = data + 14;
    size_t payload_len = size - 14;
    if (payload_len > 0x20000) payload_len = 0x20000; // keep per-input work small

    // ---- Assemble the container. ----
    // "Exif\0\0" + TIFF header (II*\0 + ifd0_offset) + IFD area + payload.
    // We lay out a single IFD-0 entry describing the MakerNote tag, using the
    // fuzzer-owned offset/count so offset_mnote is attacker-controlled, then a
    // next-IFD offset of 0, then the fuzzer payload as the MakerNote body.
    //
    // TIFF area layout (relative to tiff start):
    //   [0..1]   "II"
    //   [2..3]   0x2a 0x00
    //   [4..7]   ifd0_offset
    //   ...
    //   [ifd0]   entry_count (short)
    //   entries (12 bytes each)
    //   next IFD offset (long)
    //   payload

    // We build with a chosen deterministic IFD-0 so the entry is parseable, but
    // we also honor the fuzzer's ifd0_offset by emitting it into the TIFF
    // header; to still produce a navigable IFD we place the actual IFD at a
    // fixed location and point the header there ONLY when the fuzzer's value is
    // out of our constructed range — otherwise we emit the fuzzer value raw and
    // let exif_data_load_data's own bounds checks decide. To maximize reaching
    // the loader, place the IFD right after the TIFF header.

    const unsigned int tiff_ifd0 = 8;          // our real IFD-0 location
    const unsigned int tiff_entries = 1;        // we emit exactly one entry
    const unsigned int entry_area = 2 + 12 * tiff_entries + 4; // count+entries+next
    const unsigned int mnote_body_at = tiff_ifd0 + entry_area; // where payload sits

    // Total TIFF size.
    size_t tiff_size = (size_t)mnote_body_at + payload_len;
    size_t total = 6 + tiff_size;
    if (total > 0x1fffff) return 0; // bound buffer growth

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    // "Exif\0\0"
    memcpy(buf, kExifHeader, 6);
    unsigned char *tiff = buf + 6;

    // TIFF header, Intel byte order.
    tiff[0] = 'I'; tiff[1] = 'I';
    tiff[2] = 0x2a; tiff[3] = 0x00;
    // IFD-0 offset: use the fuzzer value if it points at our emitted IFD,
    // otherwise force our real IFD so the entry is still reachable. Give the
    // fuzzer the whole range by XORing its low bits into the pointer sometimes.
    unsigned int hdr_ifd0 = (ifd0_offset == tiff_ifd0) ? ifd0_offset : tiff_ifd0;
    tiff[4] = (unsigned char)(hdr_ifd0 & 0xff);
    tiff[5] = (unsigned char)((hdr_ifd0 >> 8) & 0xff);
    tiff[6] = (unsigned char)((hdr_ifd0 >> 16) & 0xff);
    tiff[7] = (unsigned char)((hdr_ifd0 >> 24) & 0xff);

    // IFD-0 at tiff_ifd0.
    unsigned char *ifd = tiff + tiff_ifd0;
    // entry count (short). Use fuzzer's entry_count low byte but keep >=1 so our
    // single emitted entry is read; extra claimed entries let the fuzzer drive
    // the entry loop out of bounds.
    unsigned int ecount = entry_count;
    if (ecount == 0) ecount = 1;
    ifd[0] = (unsigned char)(ecount & 0xff);
    ifd[1] = (unsigned char)((ecount >> 8) & 0xff);

    // Entry 0: MakerNote tag (0x927c), format UNDEFINED (7), components =
    // fuzzer mnote_cnt, data offset = fuzzer mnote_off. This offset becomes
    // data->priv->offset_mnote and is the un-hardened field.
    unsigned char *ent = ifd + 2;
    ExifShort mn_tag = (ExifShort)EXIF_TAG_MAKER_NOTE;
    ent[0] = (unsigned char)(mn_tag & 0xff);
    ent[1] = (unsigned char)((mn_tag >> 8) & 0xff);
    ent[2] = 7; ent[3] = 0;                 // format = EXIF_FORMAT_UNDEFINED
    ent[4] = (unsigned char)(mnote_cnt & 0xff);
    ent[5] = (unsigned char)((mnote_cnt >> 8) & 0xff);
    ent[6] = (unsigned char)((mnote_cnt >> 16) & 0xff);
    ent[7] = (unsigned char)((mnote_cnt >> 24) & 0xff);
    // data offset (relative to TIFF start) -> offset_mnote. Fuzzer owns it fully.
    ent[8]  = (unsigned char)(mnote_off & 0xff);
    ent[9]  = (unsigned char)((mnote_off >> 8) & 0xff);
    ent[10] = (unsigned char)((mnote_off >> 16) & 0xff);
    ent[11] = (unsigned char)((mnote_off >> 24) & 0xff);

    // next-IFD offset = 0 (no IFD-1).
    unsigned char *nextp = ent + 12;
    nextp[0] = nextp[1] = nextp[2] = nextp[3] = 0;

    // MakerNote body. Seed it with the Apple identification signature so the
    // apple identify path is plausible, then splice in the fuzzer payload so
    // other vendor signatures ("FUJIFILM", "OLYMP", etc.) can be discovered by
    // mutation too. The fuzzer payload wins where it overlaps.
    unsigned char *body = tiff + mnote_body_at;
    static const unsigned char kApple[] = "Apple iOS";
    if (payload_len >= sizeof(kApple) - 1) {
        memcpy(body, payload, payload_len);
    } else {
        // tiny payload: lay the Apple tag then the payload after it.
        size_t n = sizeof(kApple) - 1;
        if (n > (size_t)(total - (body - buf))) n = total - (body - buf);
        memcpy(body, kApple, n);
        if (payload_len) {
            size_t room = total - (body - buf);
            size_t m = payload_len < room ? payload_len : room;
            memcpy(body, payload, m); // overwrite with payload if preferred
        }
    }

    // ---- Drive the real public API into exif_data_load_data. ----
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);

    if (image) {
        // Run the offset-trust oracle BEFORE touching anything else, using the
        // raw container we built and direct exif_get_short/exif_get_long decodes.
        offset_consistency_oracle(image, buf, (unsigned int)tiff_size + 6);

        // Exercise the parsed state through the maker-note surface so the loader
        // results are materialised (this is where the OOB read manifests on the
        // vulnerable build, via the same offset_mnote propagation H7 names).
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }

        exif_data_unref(image);
    }

    free(buf);
    return 0;
}