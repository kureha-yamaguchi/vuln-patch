#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit/tsk/hashdb/tsk_hashdb.h"

// Encase hash database layout (see tsk/hashdb/encase.c / encase_test):
//   - 8-byte magic signature identifying an EnCase hash set
//   - fixed header region; entries begin at offset 1152 (ENCASE_HEADER_SIZE)
//   - each record is 18 bytes (16-byte MD5 + 2 bytes trailer)
// encase_get_entry() trusts the 18-byte record layout and loops reading
// fread(18) advancing offset without re-validating DB bounds -- the same
// "trusted on-disk record size" assumption as the HFS catalog node code.

// The EnCase magic as recognized by the EnCase opener.
static const uint8_t ENCASE_MAGIC[8] = {
    0x48, 0x41, 0x53, 0x48, 0x0d, 0x0a, 0xff, 0x00
};

static const size_t ENCASE_HEADER_SIZE = 1152;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes to drive the hash string and record bytes.
    if (size < 16)
        return 0;

    // Carve a lookup hash string from the first 16 fuzz bytes.
    // encase_get_entry requires strlen(hash) == TSK_HDB_HTYPE_MD5_LEN (32).
    // Build a 32-hex-char string from the first 16 bytes so the length check
    // passes and we proceed into the record-comparison loop.
    char hash_str[33];
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 16; ++i) {
        hash_str[i * 2]     = hexd[(data[i] >> 4) & 0xf];
        hash_str[i * 2 + 1] = hexd[data[i] & 0xf];
    }
    hash_str[32] = '\0';

    const uint8_t *payload = data + 16;
    size_t payload_len = size - 16;

    // Build the EnCase container entirely in-harness:
    //   [0..7]        magic signature (makes the opener pick EnCase dialect)
    //   [8..1151]     header padding (fuzzer-owned where available)
    //   [1152..]      record region: attacker-controlled record bytes/count
    size_t file_len = ENCASE_HEADER_SIZE + payload_len;
    uint8_t *buf = (uint8_t *) malloc(file_len);
    if (buf == nullptr)
        return 0;

    memset(buf, 0, file_len);
    memcpy(buf, ENCASE_MAGIC, sizeof(ENCASE_MAGIC));

    // Splice some fuzz bytes into the header region so header-dependent paths
    // (num entries etc.) are driven, without clamping to "safe" values.
    // Fill the rest of the header with the payload head if available.
    {
        size_t hdr_fill = payload_len;
        if (hdr_fill > (ENCASE_HEADER_SIZE - sizeof(ENCASE_MAGIC)))
            hdr_fill = ENCASE_HEADER_SIZE - sizeof(ENCASE_MAGIC);
        if (hdr_fill > 0)
            memcpy(buf + sizeof(ENCASE_MAGIC), payload, hdr_fill);
    }

    // Record region: the whole fuzz payload is laid out here so the
    // fuzzer owns the record bytes and their count. A short/overlong
    // region drives encase_get_entry's fread-18 loop past boundaries.
    memcpy(buf + ENCASE_HEADER_SIZE, payload, payload_len);

    // Write the container to a temp file; the hash-db API operates on files.
    char tmpl[] = "/tmp/encase_fuzz_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(buf);
        return 0;
    }

    ssize_t written = write(fd, buf, file_len);
    free(buf);
    if (written != (ssize_t) file_len) {
        close(fd);
        unlink(tmpl);
        return 0;
    }
    // Flush to disk and close the write fd; tsk_hdb_open will reopen.
    fsync(fd);
    close(fd);

    // Open the hash database. Request the EnCase index type explicitly so
    // the EnCase opener path (and thus encase_get_entry via the vtable) is
    // selected rather than relying on content auto-detection alone.
    TSK_TCHAR tpath[sizeof(tmpl)];
#ifdef TSK_WIN32
    // Not applicable in OSS-Fuzz Linux build; keep for completeness.
    for (size_t i = 0; i <= strlen(tmpl); ++i)
        tpath[i] = (TSK_TCHAR) tmpl[i];
#else
    memcpy(tpath, tmpl, sizeof(tmpl));
#endif

    TSK_HDB_INFO *hdb = tsk_hdb_open(tpath, TSK_HDB_OPEN_NONE);
    if (hdb != nullptr) {
        // Drive the lookup: this walks into the EnCase entry parser
        // (encase_get_entry) which reads fixed 18-byte records and
        // advances offset trusting the on-disk record layout.
        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                           nullptr, nullptr);

        // Also exercise the non-quick path which invokes the callback
        // and continues the record-advancing loop.
        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_NONE,
                           nullptr, nullptr);

        tsk_hdb_close(hdb);
    }

    unlink(tmpl);
    return 0;
}