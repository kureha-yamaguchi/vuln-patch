#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// RAR5 signature; lets the fuzzer start inside the rar5 dialect even if the
// first mutation bytes diverge.
static const unsigned char kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

struct MemBuf {
    const uint8_t *buf;
    size_t len;
    size_t pos;
};

// Read callback that hands out the archive in modest chunks, so the reader
// has to re-request, exercising the read-ahead / consume machinery.
static ssize_t mem_read(struct archive *a, void *cd, const void **block) {
    (void)a;
    MemBuf *m = reinterpret_cast<MemBuf *>(cd);
    if (m->pos >= m->len) {
        *block = nullptr;
        return 0;
    }
    size_t remaining = m->len - m->pos;
    size_t chunk = remaining > 4096 ? 4096 : remaining;
    *block = m->buf + m->pos;
    m->pos += chunk;
    return (ssize_t)chunk;
}

// Seek callback — registering one takes a route that the generic
// archive_read_open()-only harnesses do not take, while still driving the
// same rar5 solid-archive uncompress chain.
static la_int64_t mem_seek(struct archive *a, void *cd, la_int64_t off,
                           int whence) {
    (void)a;
    MemBuf *m = reinterpret_cast<MemBuf *>(cd);
    la_int64_t base;
    switch (whence) {
        case SEEK_SET: base = 0; break;
        case SEEK_CUR: base = (la_int64_t)m->pos; break;
        case SEEK_END: base = (la_int64_t)m->len; break;
        default: return -1;
    }
    la_int64_t np = base + off;
    if (np < 0) return -1;
    if (np > (la_int64_t)m->len) np = (la_int64_t)m->len;
    m->pos = (size_t)np;
    return np;
}

static int mem_close(struct archive *a, void *cd) {
    (void)a;
    (void)cd;
    return ARCHIVE_OK;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build the container in-harness: prepend the RAR5 signature so the
    // format detector locks onto rar5 immediately, then splice the fuzz bytes
    // (same raw bytes-to-API mapping as the reference harness — no length
    // prefix, no re-encoding) as the body carrying HEAD_MAIN (solid/volume),
    // HEAD_FILE and the compressed block whose stream emits a filter
    // descriptor (block_start / block_length / type owned by the fuzzer).
    //
    // If the fuzzed input already begins with the signature, don't duplicate
    // it — pass it through verbatim so a well-formed PoC stays well-formed.
    std::vector<uint8_t> input;
    bool has_sig = (size >= sizeof(kRar5Sig) &&
                    memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);
    if (has_sig) {
        input.assign(data, data + size);
    } else {
        input.reserve(sizeof(kRar5Sig) + size);
        input.insert(input.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
        input.insert(input.end(), data, data + size);
    }

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // Restrict to rar5 so mutation effort concentrates on the filter path
    // (do_uncompress_file -> apply_filters -> run_filter -> run_delta_filter)
    // rather than being spread across every format.
    archive_read_support_format_rar5(a);
    archive_read_support_filter_all(a);

    MemBuf m = { input.data(), input.size(), 0 };

    // New route: open with explicit read/close callbacks AND a seek callback,
    // via archive_read_set_seek_callback + archive_read_open2 — a public entry
    // combination no accepted harness uses for this region.
    archive_read_set_seek_callback(a, mem_seek);

    int r;
    try {
        r = archive_read_open2(a, &m,
                               /*open*/ nullptr,
                               mem_read,
                               /*skip*/ nullptr,
                               mem_close);
    } catch (...) {
        archive_read_free(a);
        return 0;
    }

    if (r != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry;
    int headers = 0;
    try {
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
            if (++headers > 64)
                break;

            // Drive the uncompress chain through archive_read_data_block()
            // (-> __archive_read_data_block / rar5_read_data) instead of the
            // archive_read_data() buffer API the accepted harnesses use. For
            // a solid archive, advancing to the next header also forces
            // rar5_read_data_skip over the previous file, re-entering
            // do_uncompress_file / apply_filters / run_filter — the delta
            // filter branch fires here when the stream defines FILTER_DELTA.
            const void *block;
            size_t blen;
            la_int64_t boff;
            int dr;
            int iters = 0;
            while ((dr = archive_read_data_block(a, &block, &blen, &boff))
                       == ARCHIVE_OK) {
                if (++iters > 4096)
                    break;
            }
            if (dr == ARCHIVE_FATAL)
                break;
        }
    } catch (...) {
        archive_read_free(a);
        return 0;
    }

    archive_read_free(a);
    return 0;
}