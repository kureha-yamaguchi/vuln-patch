#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H9 route: reach encase_get_entry via the Encase hash-DB lookup path
// (tsk_hdb_open -> tsk_hdb_lookup_str -> encase_get_entry vtable).
// We build an Encase-format DB file on disk from fuzzer-controlled bytes
// so the fuzzer starts inside the right dialect, and drive a lookup through
// the real public hash-DB API. This exercises the trusted-on-disk-record-size
// assumption that is the sibling of the hfs_cat_traverse root cause.
//
// But the PoC for the recorded crash is an HFS+ image fed to tsk_fs_open_img;
// so we ALSO keep the reference harness's byte-to-API mapping intact and run
// it first, ensuring the recorded PoC still reaches the anchored crash site.

static void run_hashdb_encase_route(const uint8_t *data, size_t size) {
    // Build an Encase hash database on disk.
    // Encase format: 1152-byte header region, then 18-byte binary records.
    // Fuzzer owns the record region bytes and implicitly the record count
    // (via file length). We deliberately do NOT clamp sizes so that a
    // truncated/overlong record region reaches encase_get_entry.

    char tmpl[] = "/tmp/encase_fuzz_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        unlink(tmpl);
        return;
    }

    // Encase header magic. The real encase opener checks for a specific
    // signature; we emit a plausible 1152-byte header and splice fuzz bytes
    // into it so the opener may take the encase branch.
    unsigned char header[1152];
    memset(header, 0, sizeof(header));
    // Common Encase/EnCase signature bytes at the start (best-effort).
    static const unsigned char enc_magic[] = { 'H', 'A', 'S', 'H', 0x0d, 0x0a, 0xff, 0x00 };
    memcpy(header, enc_magic, sizeof(enc_magic));

    // Splice some fuzz bytes into the header so header-dependent fields vary.
    size_t hdr_fuzz = size < (sizeof(header) - sizeof(enc_magic))
                          ? size
                          : (sizeof(header) - sizeof(enc_magic));
    if (hdr_fuzz > 0)
        memcpy(header + sizeof(enc_magic), data, hdr_fuzz);

    fwrite(header, 1, sizeof(header), f);

    // Record region: the rest of the fuzz bytes, verbatim. Length is not a
    // multiple of 18 on purpose — that is the controlling condition for the
    // trusted-record-size assumption in encase_get_entry.
    if (size > 0)
        fwrite(data, 1, size, f);

    fclose(f);

    TSK_TCHAR *db_path = (TSK_TCHAR *) tmpl;

    TSK_HDB_INFO *hdb = tsk_hdb_open(db_path, TSK_HDB_OPEN_NONE);
    if (hdb != NULL) {
        // Drive a lookup. The hash string must be a valid-length MD5 string
        // or encase_get_entry rejects early; use a deterministic value.
        const char *hash_str = "00112233445566778899AABBCCDDEEFF";
        tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                           NULL, NULL);
        tsk_hdb_close(hdb);
    }

    unlink(tmpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- New route first: drive the same bytes through the Encase hash-DB
    //     lookup path so the fixed build explores encase_get_entry. ---
    run_hashdb_encase_route(data, size);

    // --- Keep the reference harness's byte-to-API mapping EXACTLY so the
    //     recorded PoC still reproduces the anchored crash on the vuln build. ---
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