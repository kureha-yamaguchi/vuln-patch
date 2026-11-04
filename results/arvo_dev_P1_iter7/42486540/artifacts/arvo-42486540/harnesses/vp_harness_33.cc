#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Primary route: reproduce the recorded PoC exactly the way the reference
// harness does (bytes -> mem_img -> tsk_fs_open_img autodetect -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse). This keeps the PoC valid.
//
// Secondary exploration (H9): drive the SAME fuzz bytes through the Encase
// hash-database opener/lookup path (tsk_hdb_open / tsk_hdb_lookup_str), which
// reaches encase_get_entry via the opener vtable. That path is not exercised
// by any accepted harness.

static void explore_hashdb(const uint8_t *data, size_t size) {
    // Build an Encase-format hash DB in a temp file. The Encase format is
    // detected by a magic header; we splice fuzz bytes into the record region
    // so the fuzzer owns the 18-byte-record contents and count.
    //
    // We keep this cheap and bounded so the primary route still runs fast.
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

    // Encase header magic. The first bytes identify the format to the opener.
    // We write a plausible Encase signature region (1152-byte header area in
    // the real format) then the attacker-controlled record bytes.
    static const unsigned char encase_magic[] = {
        'H', 'A', 'S', 'H', 0x0d, 0x0a, 0xff, 0x00
    };
    fwrite(encase_magic, 1, sizeof(encase_magic), f);

    // Pad header region to offset 1152 where records begin.
    const size_t header_end = 1152;
    unsigned char zero = 0;
    for (size_t i = sizeof(encase_magic); i < header_end; ++i)
        fwrite(&zero, 1, 1, f);

    // Record region: fuzzer owns the bytes (truncated/overlong allowed).
    if (size > 0)
        fwrite(data, 1, size, f);

    fflush(f);
    fclose(f);

    TSK_HDB_INFO *hdb = tsk_hdb_open((TSK_TCHAR *)path,
                                     TSK_HDB_OPEN_NONE);
    if (hdb != nullptr) {
        // Carve a hash string from the fuzz bytes (Encase expects an MD5-length
        // hex string). Build a 32-char hex string so the length check passes
        // and encase_get_entry's record loop is entered.
        char hash_str[33];
        static const char hexdig[] = "0123456789abcdef";
        for (int i = 0; i < 32; ++i) {
            unsigned char b = (size > 0) ? data[i % size] : 0;
            hash_str[i] = hexdig[(b >> ((i & 1) * 4)) & 0xf];
        }
        hash_str[32] = '\0';

        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                           nullptr, nullptr);

        tsk_hdb_close(hdb);
    }

    unlink(path);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Secondary route first: explore the Encase hashdb path with the same
    //     fuzz bytes. On the fixed build (where the HFS crash is gone) this
    //     keeps running and the fuzzer explores encase_get_entry. ---
    explore_hashdb(data, size);

    // --- Primary route: EXACTLY the reference harness byte-to-API mapping,
    //     so the recorded PoC still reaches hfs_cat_traverse. ---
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