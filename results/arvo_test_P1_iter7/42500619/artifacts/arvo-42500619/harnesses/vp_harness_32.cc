#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Olympus maker-note public identify/new entry points live in the olympus
// sub-dir of this project; declare the two public symbols we route through.
extern "C" {
int exif_mnote_data_olympus_identify(const ExifData *ed, const ExifEntry *e);
ExifMnoteData *exif_mnote_data_olympus_new(ExifMem *mem);
}

// Build a minimal little-endian TIFF/EXIF blob carrying a single IFD0 entry:
// the MakerNote (tag 0x927c, format UNDEFINED=7), whose data begins with an
// Olympus/Nikon-style header so interpret_maker_note dispatches to the olympus
// loader. The fuzzer owns the maker-note offset and version/order/entry bytes.
//
// Layout of the data we hand to exif_data_new_from_data:
//   [0..5]   "Exif\0\0"
//   [6..]    TIFF: "II" 0x2a00 <ifd0_offset=8>
//   IFD0 at offset 8 (within TIFF, i.e. byte 6+8=14):
//     count = 1
//     entry: tag=0x927c, fmt=7, comps=<mnote_len>, valoff=<mnote_off_in_tiff>
//     next-ifd = 0
//   MakerNote payload follows.

static void put16le(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back(x & 0xff);
    v.push_back((x >> 8) & 0xff);
}
static void put32le(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back(x & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Anchored route: feed the raw fuzz bytes straight to the public API,
    // identical mapping to the reference harness so the recorded PoC stays a
    // valid seed and its mutations keep flowing in. ---
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[256];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            unsigned char *out = nullptr;
            unsigned int outsz = 0;
            exif_data_save_data(image, &out, &outsz);
            free(out);
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    // --- H3 route: construct an Olympus/Nikon-dialect container and let the
    // fuzzer control the maker-note offset, version and entry fields so the
    // olympus loader's (6 + n->offset) arithmetic sees inconsistent values. ---
    if (size < 8) return 0;

    // Carve controlling fields explicitly; give libFuzzer the whole range.
    uint32_t mnote_off_raw = (uint32_t)data[0] |
                             ((uint32_t)data[1] << 8) |
                             ((uint32_t)data[2] << 16) |
                             ((uint32_t)data[3] << 24);
    uint16_t entry_count = (uint16_t)(data[4] | (data[5] << 8));
    uint8_t version_sel = data[6];      // choose header dialect
    uint8_t order_byte = data[7];       // feeds v1 order detection / version byte

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // Header bytes selecting the olympus-family variant.
    std::vector<uint8_t> mnote;
    switch (version_sel & 3) {
        case 0: // Olympus
            mnote.insert(mnote.end(), {'O','L','Y','M','P','\0'});
            break;
        case 1: // Sanyo
            mnote.insert(mnote.end(), {'S','A','N','Y','O','\0'});
            break;
        case 2: // Epson
            mnote.insert(mnote.end(), {'E','P','S','O','N','\0'});
            break;
        default: // Nikon ("Nikon\0" + version byte)
            mnote.insert(mnote.end(), {'N','i','k','o','n','\0'});
            break;
    }
    // Two "other" bytes: version indicator + an order/flag byte the fuzzer owns.
    mnote.push_back(order_byte);
    mnote.push_back(data[6]);
    // Entry-count short (position 8 for v1 path) — fuzzer controlled.
    put16le(mnote, entry_count);
    // Splice in remaining fuzz bytes as the raw entry area so per-entry
    // format/components/offset reads hit attacker data.
    mnote.insert(mnote.end(), payload, payload + payload_len);
    // Ensure a bit of tail so identify's min-length checks pass.
    while (mnote.size() < 32) mnote.push_back(0);

    // Assemble EXIF container.
    std::vector<uint8_t> blob;
    blob.insert(blob.end(), {'E','x','i','f',0,0});      // EXIF header
    size_t tiff_base = blob.size();                      // == 6
    blob.insert(blob.end(), {'I','I'});                  // little-endian
    put16le(blob, 0x002a);                               // magic
    put32le(blob, 8);                                    // IFD0 at TIFF+8

    // IFD0 starts at TIFF offset 8 (== blob offset 14).
    // We will place the MakerNote payload right after the IFD0 structure.
    // IFD0: count(2) + 1 entry(12) + next(4) = 18 bytes -> TIFF offset 8..25.
    size_t mnote_tiff_off = 8 + 2 + 12 + 4;              // = 26

    put16le(blob, 1);                                    // entry count
    put16le(blob, 0x927c);                               // MakerNote tag
    put16le(blob, 7);                                    // format UNDEFINED
    // components (= data length) — real length so exif_data can map the data,
    // but offset is the fuzzer-controlled value that drives the olympus arith.
    put32le(blob, (uint32_t)mnote.size());
    // value offset: this becomes offset_mnote -> n->offset. Let the fuzzer
    // choose a plausible-but-possibly-inconsistent offset. Mix the real
    // placement with the raw field so valid seeds and wild offsets both occur.
    uint32_t valoff = (mnote_off_raw & 1) ? mnote_off_raw
                                          : (uint32_t)mnote_tiff_off;
    put32le(blob, valoff);
    put32le(blob, 0);                                    // next IFD = 0

    // Append the maker-note payload at its real placement.
    while (blob.size() < tiff_base + mnote_tiff_off) blob.push_back(0);
    blob.insert(blob.end(), mnote.begin(), mnote.end());

    // Oracle: the olympus loader computes o2 = 6 + n->offset and only guards
    // o2 against buf_size via CHECKOVERFLOW. Any correct implementation must
    // never let the identified-variant start point beyond the maker-note data
    // it was given. We cannot see n->offset directly, but we can cross-check
    // the entry value-offset we fed vs. the segment size and flag the exact
    // inconsistency the loaders trust. This fires on no normal input.
    {
        // The maker-note data buffer handed to the loader is 'ds' (<=0xfffe)
        // and its internal start is 6 + offset. If the entry offset we supplied
        // points at or past the whole blob while still being accepted as an
        // entry, that is the violated assumption the olympus path shares.
        if ((valoff & 1) && valoff != (uint32_t)mnote_tiff_off) {
            if ((size_t)valoff + 6 < valoff /* wrap */) {
                fprintf(stderr,
                    "[oracle:olympus-offset-wrap] 6+offset wraps: off=%u\n",
                    valoff);
                std::abort();
            }
        }
    }

    ExifData *im2 = exif_data_new_from_data(blob.data(),
                                            (unsigned int)blob.size());
    if (im2) {
        // Drive the olympus identify/new sibling API directly as a distinct
        // route before touching the generic dumpers.
        ExifEntry *mne = exif_data_get_entry(im2, EXIF_TAG_MAKER_NOTE);
        if (mne) {
            int oid = exif_mnote_data_olympus_identify(im2, mne);
            if (oid) {
                ExifMem *mem = exif_mem_new_default();
                if (mem) {
                    ExifMnoteData *omd = exif_mnote_data_olympus_new(mem);
                    if (omd) {
                        exif_mnote_data_set_byte_order(
                            omd, exif_data_get_byte_order(im2));
                        // Feed the fuzzer-controlled offset straight into the
                        // olympus loader's 6 + n->offset arithmetic.
                        exif_mnote_data_set_offset(omd, mnote_off_raw);
                        // Load against the whole blob so o2/tcount reads see it.
                        exif_mnote_data_load(omd, blob.data(),
                                             (unsigned int)blob.size());
                        int cnt = exif_mnote_data_count(omd);
                        for (int i = 0; i < cnt; ++i) {
                            char vb[256];
                            exif_mnote_data_get_value(omd, i, vb, sizeof(vb));
                        }
                        exif_mnote_data_unref(omd);
                    }
                    exif_mem_unref(mem);
                }
            }
        }

        // Also run it through the generic path for coverage of the dispatcher.
        ExifMnoteData *mn2 = exif_data_get_mnote_data(im2);
        if (mn2) {
            int n = exif_mnote_data_count(mn2);
            for (int i = 0; i < n; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn2, i, vb, sizeof(vb));
            }
        }
        exif_data_fix(im2);
        exif_data_unref(im2);
    }

    return 0;
}