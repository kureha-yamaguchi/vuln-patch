#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Sibling-bug probe for the exif_get_sshort / exif_mnote_data_apple_load
// out-of-bounds read root cause.
//
// ROOT CAUSE (from the crash report): exif_mnote_data_apple_load computes a
// tag count `tcount` from attacker bytes and then walks `tcount` entries,
// reading short/long values via exif_get_short/exif_get_long at offsets
// (ofs + 12*i + {0,2,4,8}) and memcpy()ing `dsize` bytes from (buf + dofs)
// WITHOUT validating that each of those reads stays inside `buf_size`. The
// only guard (`buf_size < 6 + 16 + tcount*6 + 4`) can overflow and does not
// account for the *data* offsets `dofs` at all. exif_get_sshort then reads a
// byte past the heap buffer.
//
// The reference harness drives exif_data_new_from_data() directly. To add new
// evidence we:
//   (1) route the SAME PoC byte shape through a DIFFERENT public entry point:
//       exif_loader_* (which chunks the data through exif_loader_get_data),
//       giving a different stack into the same apple-load region; and
//   (2) add a tagged metamorphic oracle: parsing the identical bytes via the
//       one-shot API and via the chunked loader API must yield the same
//       MakerNote entry count. If the two routes disagree about how many
//       MakerNote tags were parsed, one of them processed memory it should
//       not have (or was tripped up by the unchecked tcount), which no
//       sanitizer flags on its own.
//
// Both routes deliberately exercise the unguarded tcount/dofs arithmetic so a
// fix that only hardened the exif_data_new_from_data path (or only suppressed
// the symptom at exif_get_sshort) will still misbehave along the loader path.

static int mnote_entry_count(ExifData *ed) {
    if (!ed) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return -1;
    return exif_mnote_data_count(mn);
}

// Fully walk every MakerNote entry value: forces reads of the entry data that
// exif_mnote_data_apple_load populated from attacker-controlled offsets.
static void mnote_walk(ExifData *ed) {
    if (!ed) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // --- Route A: the one-shot public API (same bytes-to-API mapping as the
    // reference harness; keeps the PoC valid as a seed). ---
    int count_oneshot = -1;
    {
        ExifData *ed = exif_data_new_from_data(data, (unsigned int)size);
        if (ed) {
            count_oneshot = mnote_entry_count(ed);
            mnote_walk(ed);
            exif_data_unref(ed);
        }
    }

    // --- Route B: the chunked loader public API, SAME bytes. This reaches
    // exif_data_load_data -> interpret_maker_note -> exif_mnote_data_apple_load
    // through exif_loader_get_data instead of exif_data_new_from_data, so the
    // stack to the fault differs. We feed the bytes in >1 chunk to stress the
    // loader's reassembly before the maker-note parse. ---
    int count_loader = -1;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Split the input into a few chunks driven by the first byte so the
            // fuzzer can explore different chunk boundaries.
            size_t chunk = (size_t)data[0] + 1;
            if (chunk == 0) chunk = 1;
            size_t off = 0;
            while (off < size) {
                size_t n = size - off;
                if (n > chunk) n = chunk;
                // exif_loader_write returns 0 when it has enough / is done.
                if (exif_loader_write(loader, (unsigned char *)(data + off),
                                      (unsigned int)n) == 0)
                    break;
                off += n;
            }
            ExifData *ed = exif_loader_get_data(loader);
            if (ed) {
                count_loader = mnote_entry_count(ed);
                mnote_walk(ed);
                exif_data_unref(ed);
            }
            exif_loader_unref(loader);
        }
    }

    // --- Oracle: equivalent-inputs relation. ---
    // The byte stream handed to Route A and the concatenation handed to Route B
    // are identical. The EXIF/MakerNote parser is deterministic and stateless
    // w.r.t. chunking, so if BOTH routes produced a parsed MakerNote, they must
    // agree on how many MakerNote entries exist. A disagreement means one path
    // accepted (or rejected) a different tcount than the other for the same
    // bytes -- i.e. the unchecked tcount/offset arithmetic produced
    // route-dependent results, which no sanitizer catches on its own.
    //
    // Note: the loader may legitimately have declined to parse (e.g. it needed
    // an EXIF/APP1 framing the one-shot path tolerated). We only fire when both
    // sides actually produced a MakerNote (count >= 0), so library-rejected
    // inputs cannot cause a false positive.
    if (count_oneshot >= 0 && count_loader >= 0 &&
        count_oneshot != count_loader) {
        fprintf(stderr,
                "[oracle:mnote_count_route_mismatch] one-shot=%d loader=%d "
                "for identical bytes\n",
                count_oneshot, count_loader);
        std::abort();
    }

    return 0;
}