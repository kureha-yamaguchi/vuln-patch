#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Write a temp Encase hash database built from the fuzz bytes, then open it
// via the public hash-db API and perform a lookup, driving encase_get_entry
// through the opener vtable. This is a NEW route into the sibling parser.
static void exercise_encase(const uint8_t *data, size_t size) {
    // Encase DB: header region of 1152 bytes, then 18-byte binary records.
    // Build a file where the header makes the library pick the Encase format,
    // and splice fuzz bytes into the record region so record count / contents
    // are attacker-controlled.
    char path[] = "/tmp/encase_fuzz_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
        return;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        unlink(path);
        return;
    }

    // Encase header magic lives near the start of the file. Known marker used
    // by TSK's encase detector; emit it so the format is recognised. Fill the
    // 1152-byte header region.
    static const unsigned char encase_magic[8] =
        { 'H', 'A', 'S', 'H', 0x0d, 0x0a, 0xff, 0x00 };

    unsigned char header[1152];
    memset(header, 0, sizeof(header));
    memcpy(header, encase_magic, sizeof(encase_magic));

    // Splice some fuzz bytes into the header so header-derived fields vary.
    size_t hcopy = size < sizeof(header) - sizeof(encase_magic)
                       ? size
                       : sizeof(header) - sizeof(encase_magic);
    if (hcopy)
        memcpy(header + sizeof(encase_magic), data, hcopy);
    // Restore magic (fuzz bytes started after it, so this is safe, but be sure).
    memcpy(header, encase_magic, sizeof(encase_magic));

    fwrite(header, 1, sizeof(header), f);

    // Record region: attacker-owned bytes and count. Give libFuzzer the full
    // range of record bytes (do not pad to multiples of 18).
    if (size)
        fwrite(data, 1, size, f);

    fclose(f);

    // Open the hash database and perform a lookup, reaching encase_get_entry.
    TSK_TCHAR tpath[sizeof(path) + 1];
    for (size_t i = 0; i < sizeof(path); ++i)
        tpath[i] = (TSK_TCHAR)path[i];

    TSK_HDB_INFO *hdb = tsk_hdb_open(tpath, TSK_HDB_OPEN_NONE);
    if (hdb) {
        // Build a 32-char MD5 hash string from the fuzz bytes so the lookup
        // passes the length check and reaches the record comparison loop.
        char hash_str[TSK_HDB_HTYPE_MD5_LEN + 1];
        const char *hexd = "0123456789abcdef";
        for (int i = 0; i < TSK_HDB_HTYPE_MD5_LEN; ++i) {
            uint8_t b = (size > 0) ? data[i % size] : 0;
            hash_str[i] = hexd[b & 0x0f];
        }
        hash_str[TSK_HDB_HTYPE_MD5_LEN] = '\0';

        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK, nullptr, nullptr);

        tsk_hdb_close(hdb);
    } else {
        tsk_error_reset();
    }

    unlink(path);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) New route: drive the same bytes through the Encase hash-db parser
    //    (encase_get_entry via tsk_hdb_lookup_str). On the fixed build this
    //    runs to completion and the fuzzer explores from here.
    exercise_encase(data, size);

    // 2) Keep the reference harness's exact byte-to-API mapping so the recorded
    //    PoC still reaches the vulnerable HFS catalog traversal.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
        fs->close(fs);
    }
    img->close(img);
    return 0;
}