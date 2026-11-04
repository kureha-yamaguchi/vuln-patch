#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Sibling-bug harness for the exif_get_sshort / exif_mnote_data_apple_load
// heap-buffer-overflow family.
//
// Root cause (from the crash report): exif_mnote_data_apple_load trusts the
// in-band offsets/counts (d->offset, tcount, and the per-entry data offset
// computed from exif_get_long) and then reads via exif_get_short /
// exif_get_long (which call exif_get_sshort) and memcpy WITHOUT verifying
// the buffer actually contains those bytes. The faulting READ of size 1 in
// exif_get_sshort is just the innermost manifestation of "we indexed buf at
// an offset derived from attacker data without a bounds check".
//
// The original set already walked the exif_data_new_from_data path and found
// the crash in exif_get_sshort. To add NEW evidence we:
//   (1) route the SAME PoC byte shape through a DIFFERENT public entry point
//       -- exif_loader_get_data() -- which feeds exif_data_load_data via a
//       completely different stack (incremental loader buffering) rather than
//       the one-shot exif_data_new_from_data. A fix applied only on the
//       new_from_data path, or a different offset/length bookkeeping in the
//       loader, can surface a sibling fault here.
//   (2) after a successful parse, drive the parsed MakerNote state through the
//       value-extraction API (exif_mnote_data_get_value) and add a tagged
//       metamorphic oracle: re-parsing the identical bytes through the
//       one-shot API must yield the same MakerNote entry count. Any divergence
//       means the two load paths disagree about how much of the attacker
//       buffer is valid -- exactly the bookkeeping the reported bug abuses --
//       and is reported where no sanitizer would fire.

static int mnote_entry_count(ExifData *ed) {
    if (!ed) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return -2;
    return exif_mnote_data_count(mn);
}

static void drain_mnote(ExifData *ed) {
    if (!ed) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---------------------------------------------------------------
    // Path A: the incremental loader. Feed the SAME (data,size) bytes --
    // no re-encoding, no length prefix -- but chunked, so the data reaches
    // exif_data_load_data through exif_loader_get_data instead of
    // exif_data_new_from_data. Different buffering/offset bookkeeping, same
    // under-checked apple-mnote parser underneath.
    // ---------------------------------------------------------------
    ExifData *via_loader = nullptr;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Feed in a couple of chunks to exercise the loader's internal
            // size accounting (the first byte selects a split point).
            size_t split = (size_t)data[0] % (size + 1);
            if (split > 0)
                exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)split);
            if (split < size)
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data + split),
                                  (unsigned int)(size - split));
            via_loader = exif_loader_get_data(loader);
            exif_loader_unref(loader);
        }
    }
    int count_loader = mnote_entry_count(via_loader);
    drain_mnote(via_loader);

    // ---------------------------------------------------------------
    // Path B: the one-shot public API on the identical bytes (the PoC's
    // native mapping). This is the reference path; we keep it both so the
    // seeded PoC still drives the region and so we can cross-check the two
    // independent parses.
    // ---------------------------------------------------------------
    ExifData *via_oneshot = exif_data_new_from_data(data, (unsigned int)size);
    int count_oneshot = mnote_entry_count(via_oneshot);
    drain_mnote(via_oneshot);

    // ---------------------------------------------------------------
    // Oracle: both entry points parse the exact same bytes. If BOTH produced
    // a MakerNote block, the number of MakerNote entries they recovered must
    // agree -- the count is a pure function of the input bytes, independent
    // of whether the data arrived in one write or several. A mismatch means
    // the two paths disagree about how much of the attacker-controlled buffer
    // is addressable/valid, which is precisely the offset/length confusion the
    // exif_mnote_data_apple_load overflow exploits. No sanitizer checks this.
    // ---------------------------------------------------------------
    if (count_loader >= 0 && count_oneshot >= 0 &&
        count_loader != count_oneshot) {
        fprintf(stderr,
                "[oracle:mnote_count_divergence] loader=%d oneshot=%d "
                "(same bytes, two load paths disagree on MakerNote entry count)\n",
                count_loader, count_oneshot);
        std::abort();
    }

    if (via_loader) {
        exif_data_fix(via_loader);
        exif_data_unref(via_loader);
    }
    if (via_oneshot) {
        exif_data_fix(via_oneshot);
        exif_data_unref(via_oneshot);
    }

    return 0;
}