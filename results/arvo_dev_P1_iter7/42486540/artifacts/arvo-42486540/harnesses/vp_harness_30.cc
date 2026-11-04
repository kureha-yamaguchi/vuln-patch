#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// The EnCase hash DB format: the opener reads a header at a fixed offset
// (1152 bytes) and then records are 18-byte binary entries. encase_get_entry
// is reached via tsk_hdb_lookup_str through the opener's vtable.
//
// We build an EnCase DB file in a temp file (the hashdb API requires a file
// path / FILE*), splice the fuzz bytes into the record region, and drive a
// lookup. The fuzzer owns the record bytes and count so it can make the
// 18-byte record parsing walk past where the DB bounds assume data exists.

// EnCase magic signature. The EnCase hash DB begins with a header; the
// detector checks for the "HASH" style magic at the top of the file. We emit a
// plausible header so the opener classifies the file as EnCase format.
static const unsigned char ENCASE_MAGIC[8] = {
    0x48, 0x41, 0x53, 0x48, 0x0d, 0x0a, 0xff, 0x00  // "HASH\r\n\xff\0"
};

// Header region is 1152 bytes for EnCase databases.
static const size_t ENCASE_HEADER_SIZE = 1152;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a little payload to form records.
    if (size < 4)
        return 0;

    // Carve a record count / record bytes from the fuzz input. The fuzzer
    // owns everything after the first byte, which selects how many bytes of
    // record region we splice. This lets the fuzzer create truncated or
    // overlong record regions that the 18-byte record walk trusts.
    size_t payload_len = size - 1;
    const uint8_t *payload = data + 1;

    // Build the in-memory file image: [1152-byte header][fuzzed record region]
    size_t total = ENCASE_HEADER_SIZE + payload_len;
    unsigned char *buf = (unsigned char *) malloc(total);
    if (buf == nullptr)
        return 0;
    memset(buf, 0, ENCASE_HEADER_SIZE);

    // Magic at the start so the opener takes the EnCase branch.
    memcpy(buf, ENCASE_MAGIC, sizeof(ENCASE_MAGIC));

    // Splice fuzzed record bytes after the header.
    memcpy(buf + ENCASE_HEADER_SIZE, payload, payload_len);

    // The hashdb API needs a file path. Write to a temp file quickly.
    char tmpl[] = "/tmp/encase_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(buf);
        return 0;
    }

    ssize_t w = write(fd, buf, total);
    free(buf);
    if (w != (ssize_t) total) {
        close(fd);
        unlink(tmpl);
        return 0;
    }
    close(fd);

#ifdef TSK_WIN32
    // Not expected in OSS-Fuzz Linux build; skip.
    unlink(tmpl);
    return 0;
#else
    // Build a wide-char path (TSK uses TSK_TCHAR which is char on POSIX).
    TSK_TCHAR *path = (TSK_TCHAR *) tmpl;

    // Open the hash DB through the public API; this dispatches to the EnCase
    // opener via the vtable when the magic matches.
    TSK_HDB_INFO *hdb = tsk_hdb_open(path, TSK_HDB_OPEN_NONE);
    if (hdb != nullptr) {
        // Derive an MD5 hash string from the first 16 bytes of the payload so
        // that strcasecmp against the parsed 18-byte records may match and the
        // loop advances through records (exercising the record walk further).
        char hash_str[33];
        const uint8_t *hsrc = payload;
        size_t hsrc_len = payload_len;
        for (int i = 0; i < 16; i++) {
            uint8_t b = (i < (int) hsrc_len) ? hsrc[i] : 0;
            static const char hx[] = "0123456789abcdef";
            hash_str[i * 2]     = hx[(b >> 4) & 0xf];
            hash_str[i * 2 + 1] = hx[b & 0xf];
        }
        hash_str[32] = '\0';

        // Drive the lookup. This reaches encase_get_entry through the opener's
        // get_entry vtable slot, walking the 18-byte binary records whose bytes
        // and count the fuzzer controls.
        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                           nullptr, nullptr);

        tsk_hdb_close(hdb);
    }

    unlink(tmpl);
    return 0;
#endif
}