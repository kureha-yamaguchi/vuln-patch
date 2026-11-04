#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// The primary job of this harness is to drive the recorded PoC bytes through
// exactly the same byte-to-API mapping as the reference harness, so the PoC
// still reproduces the known crash path (tsk_fs_open_img -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse).
//
// In addition, when the input is prefixed with a small marker it exercises a
// SIBLING route into the Encase hash-database parser (encase_get_entry) via
// the public tsk_hdb lookup API -- a path no accepted harness reaches.

static const uint8_t ENCASE_MARKER[4] = {'E', 'N', 'C', 'A'};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    // ---- Sibling route: Encase hash DB parser (encase_get_entry) -----------
    // Only taken when the input begins with our marker, so the recorded PoC
    // (which does not) always takes the HFS route below unchanged.
    if (size > 4 && memcmp(data, ENCASE_MARKER, 4) == 0) {
        const uint8_t *body = data + 4;
        size_t body_size = size - 4;

        // Build an Encase hash database file on disk. The Encase format in
        // TSK uses a 1152-byte header; the record region follows. The fuzzer
        // owns the record bytes and their length (possibly truncated/overlong
        // relative to the 18-byte record stride that encase_get_entry trusts).
        char tmpl[] = "/tmp/encase_fuzz_XXXXXX";
        int fd = mkstemp(tmpl);
        if (fd < 0)
            return 0;

        // Encase header magic: TSK recognizes Encase files by a specific
        // signature at the start of the file. Emit a plausible 1152-byte
        // header then splice the fuzz-owned record bytes after it.
        unsigned char header[1152];
        memset(header, 0, sizeof(header));
        // Encase signature "HASH\x0d\x0a\xff\x00" style magic used by TSK.
        static const unsigned char kEncaseSig[8] =
            {'H', 'A', 'S', 'H', 0x0d, 0x0a, 0xff, 0x00};
        memcpy(header, kEncaseSig, sizeof(kEncaseSig));

        FILE *f = fdopen(fd, "wb");
        if (!f) {
            close(fd);
            unlink(tmpl);
            return 0;
        }
        fwrite(header, 1, sizeof(header), f);
        fwrite(body, 1, body_size, f);
        fclose(f);

        // Open the hash DB through the public API; this dispatches to the
        // Encase opener and its lookup vtable.
        TSK_TCHAR tpath[512];
        snprintf(tpath, sizeof(tpath), "%s", tmpl);

        TSK_HDB_INFO *hdb = tsk_hdb_open(tpath, TSK_HDB_OPEN_NONE);
        if (hdb != NULL) {
            // A valid MD5 hash string (32 hex chars). encase_get_entry
            // requires strlen(hash)==TSK_HDB_HTYPE_MD5_LEN, so provide one.
            // Carve the first bytes of the body to drive which record region
            // is searched, but keep a well-formed MD5 string.
            char hash_str[33];
            for (int i = 0; i < 32; ++i) {
                uint8_t v = (i < (int)body_size) ? body[i] : (uint8_t)i;
                hash_str[i] = "0123456789abcdef"[v & 0x0f];
            }
            hash_str[32] = '\0';

            tsk_hdb_lookup_str(hdb, hash_str, TSK_HDB_FLAG_QUICK,
                               NULL, NULL);

            tsk_hdb_close(hdb);
        }

        unlink(tmpl);
        return 0;
    }

    // ---- Primary route: identical byte-to-API mapping as reference harness --
    // This preserves the recorded PoC trigger exactly: the whole buffer is the
    // in-memory image, opened with auto-detect which routes into hfs_open and
    // the vulnerable catalog traversal.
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