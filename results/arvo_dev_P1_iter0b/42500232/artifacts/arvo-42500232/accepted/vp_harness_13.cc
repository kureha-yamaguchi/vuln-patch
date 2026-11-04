#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// This harness probes the SAME root cause named in the crash report — the
// MakerNote loaders (exif_mnote_data_apple_load and friends) read fixed-offset
// bytes (exif_get_short / exif_get_sshort / exif_get_long) from a buffer whose
// size was only loosely sanity-checked against a tag count attacker-controls,
// and the per-entry data offset (dofs) / data size (dsize) are read and copied
// without bounds re-validation against buf_size.
//
// Instead of re-walking exif_data_new_from_data (which re-finds the original
// crash), we route the SAME PoC byte shape in through the ExifLoader public
// entry point: exif_loader_write_file is unavailable in-process, but
// exif_loader_write(loader, buf, size) feeds bytes incrementally and
// exif_loader_get_data() ultimately calls exif_data_load_data() -> the same
// interpret_maker_note -> exif_mnote_data_load path, with a DIFFERENT caller
// frame (#5/#6 differ: exif_loader_get_data instead of exif_data_new_from_data).
//
// We additionally add a metamorphic oracle: feeding the identical bytes
// through BOTH public entry points must yield the same MakerNote tag count.
// Any divergence (one path accepts, the other does not, or they disagree on
// the parsed count) indicates an inconsistency in the under-fuzzed loader
// surface and is reported with a tagged oracle.

static int mnote_count_from_data(const unsigned char *d, unsigned int n) {
    ExifData *ed = exif_data_new_from_data(d, n);
    if (!ed) return -1;
    int count = -2;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        count = exif_mnote_data_count(mn);
        // Exercise the value extraction path too (mnote_*_entry_get_value):
        for (int i = 0; i < count; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    exif_data_unref(ed);
    return count;
}

static int mnote_count_from_loader(const unsigned char *d, unsigned int n) {
    ExifLoader *loader = exif_loader_new();
    if (!loader) return -1;

    // Feed the bytes incrementally; exif_loader_write returns 0 when it has
    // enough. We just push everything in reasonably sized chunks so the
    // loader's internal state machine runs (a different code path into the
    // same exif_data_load_data region via exif_loader_get_data).
    unsigned int off = 0;
    while (off < n) {
        unsigned int chunk = n - off;
        if (chunk > 1024) chunk = 1024;
        unsigned char ret = exif_loader_write(loader, const_cast<unsigned char *>(d + off), chunk);
        off += chunk;
        if (ret == 0) break; // loader says it is done
    }

    ExifData *ed = exif_loader_get_data(loader);
    int count = -1;
    if (ed) {
        count = -2;
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            count = exif_mnote_data_count(mn);
            for (int i = 0; i < count; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(ed);
    }
    exif_loader_unref(loader);
    return count;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20))
        return 0;

    const unsigned char *d = reinterpret_cast<const unsigned char *>(data);
    unsigned int n = static_cast<unsigned int>(size);

    // Path A: the direct public entry (same as reference harness, but we also
    // drive the MakerNote value extraction deeper). The loader path uses a raw
    // byte stream, whereas exif_data_new_from_data expects the Exif segment
    // directly. The PoC starts with "Exif\0\0" (the ExifHeader), so both
    // consume it along the memcmp-at-start branch. The loader will strip the
    // "Exif\0\0" prefix itself; so we deliberately feed the SAME bytes to both
    // and let only the API semantics differ.
    int count_direct = mnote_count_from_data(d, n);

    // Path B: the ExifLoader entry point — a sibling route into the exact same
    // interpret_maker_note / exif_mnote_data_apple_load region, with a
    // different stack above the fault.
    int count_loader = mnote_count_from_loader(d, n);

    // Metamorphic / consistency oracle:
    // When BOTH entry points successfully produced an ExifData with a MakerNote
    // (count >= 0, meaning a MakerNote object existed; -2 means data but no
    // mnote; -1 means no data), the two routes parse the identical byte stream
    // and must agree on how many MakerNote entries exist. A disagreement where
    // both actually built a MakerNote object with a tag count means one loader
    // path validated the buffer differently than the other for the same bytes —
    // precisely the kind of bounds-assumption inconsistency at the root of this
    // bug. We only fire when both report a concrete, non-negative tag count.
    if (count_direct >= 0 && count_loader >= 0 &&
        count_direct != count_loader) {
        fprintf(stderr,
                "[oracle:mnote_count_entrypoint_disagreement] "
                "exif_data_new_from_data=%d exif_loader_get_data=%d "
                "for identical %u-byte input\n",
                count_direct, count_loader, n);
        std::abort();
    }

    return 0;
}