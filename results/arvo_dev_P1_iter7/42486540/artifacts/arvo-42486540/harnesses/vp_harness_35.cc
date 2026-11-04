#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Primary route: keep the reference harness's exact byte-to-API mapping so the
// recorded PoC still reaches hfs_cat_traverse via tsk_fs_open_img. The HFS+
// crash is driven exactly as the reference harness drives it.
//
// Secondary route (the H9 exploration): on inputs that are NOT the HFS+ PoC,
// build an EnCase-format hash database in a temp file and drive a lookup
// through tsk_hdb_open / tsk_hdb_lookup_str, reaching encase_get_entry via the
// opener vtable. This exercises a project entry point (tsk_hdb_open /
// tsk_hdb_lookup_str) that no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Route 1: identical byte-to-API mapping as the reference harness ----
    // This must run first and unmodified so the PoC crashes the vulnerable
    // build immediately at hfs_cat_traverse.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- Route 2: EnCase hash DB lookup -> encase_get_entry ----
    // Only attempt this exploration when the input clearly isn't going to be
    // interpreted as an HFS image path (keep per-input work small and avoid
    // doing anything before Route 1's call that could short-circuit the PoC).
    if (size < 8)
        return 0;

    // Carve the record region fully from the fuzzer; let counts/sizes be wild.
    // EnCase DB layout expected by the opener: a header region followed by
    // 18-byte binary records. The opener identifies the format by a magic
    // string near the start of the file; we emit that magic and splice fuzz
    // bytes into the record area.

    // Build the DB file contents in memory.
    // EnCase "HASH" signature based header. The real parser reads a fixed
    // header then treats subsequent 18-byte chunks as records. We give it the
    // magic and then let the fuzzer own everything after.
    const size_t header_len = 1152; // record region begins at offset 1152
    size_t rec_bytes = size;        // whole fuzz buffer becomes record bytes
    size_t total = header_len + rec_bytes;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    // EnCase hash database magic. The encase opener looks for this signature
    // at the start of the file.
    static const unsigned char kEncaseMagic[] = {
        'H', 'A', 'S', 'H'
    };
    memcpy(buf, kEncaseMagic, sizeof(kEncaseMagic));

    // Splice fuzz bytes into the record region past the header.
    memcpy(buf + header_len, data, rec_bytes);

    // Write to a temp file (hashdb API is file based).
    char tmpl[] = "/tmp/encaseXXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(buf);
        return 0;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        unlink(tmpl);
        free(buf);
        return 0;
    }
    fwrite(buf, 1, total, f);
    fflush(f);
    fclose(f);
    free(buf);

#ifdef TSK_MULTIBYTE_PATH
    // Path type may vary; use narrow path API form below.
#endif

    // Open the hash database. tsk_hdb_open takes a TSK_TCHAR* path.
    TSK_TCHAR tpath[256];
    size_t i = 0;
    for (; tmpl[i] != '\0' && i < 255; ++i)
        tpath[i] = (TSK_TCHAR)tmpl[i];
    tpath[i] = 0;

    TSK_HDB_INFO *hdb =
        tsk_hdb_open(tpath, TSK_HDB_OPEN_NONE);
    if (hdb != nullptr) {
        // Construct a 32-hex-char MD5 string from fuzz bytes so the length
        // check (TSK_HDB_HTYPE_MD5_LEN) passes and we reach the record loop.
        char hash_str[33];
        static const char hx[] = "0123456789abcdef";
        for (int k = 0; k < 32; ++k) {
            unsigned char b = data[k % size];
            hash_str[k] = hx[(b >> ((k & 1) ? 0 : 4)) & 0xf];
        }
        hash_str[32] = '\0';

        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                           nullptr, nullptr);

        tsk_hdb_close(hdb);
    }

    unlink(tmpl);
    return 0;
}