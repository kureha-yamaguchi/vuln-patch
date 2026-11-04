#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: hfs_find_highest_inum.
//
// Anchor: drive the recorded PoC bytes through the EXACT same byte-to-API
// mapping as the reference harness -- the whole buffer becomes an in-memory
// image, opened with TSK_FS_TYPE_DETECT at offset 0. Autodetect walks every
// filesystem opener including hfs_open, which calls hfs_find_highest_inum,
// which calls hfs_cat_traverse (the crash site). This reproduces the anchor.
//
// Explore: after the anchored open, drive the same parsed filesystem state
// through additional entry points no accepted harness in this set calls --
// tsk_fs_dir_open_meta on fuzzer-chosen inode numbers (which reaches
// hfs_dir_open_meta -> hfs_cat_traverse along a DIFFERENT traversal entry),
// and tsk_fs_file_open_meta -- so that on the fixed build (where the known
// crash is gone) the fuzzer explores these sibling routes into the region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- ANCHOR: identical byte-to-API mapping as the reference harness.
    // The whole (data,size) buffer IS the image; autodetect at offset 0.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // ---- EXPLORE route 1: directory enumeration through hfs_dir_open_meta.
        // Drive the parsed catalog B-tree state through the directory-walk
        // traversal entry (a different caller of hfs_cat_traverse). Carve a
        // candidate inode number from the fuzz bytes and give the fuzzer the
        // whole range so it is not clamped to a safe value.
        TSK_INUM_T carved =
            (TSK_INUM_T)data[0] | ((TSK_INUM_T)data[1] << 8) |
            ((TSK_INUM_T)data[2] << 16) | ((TSK_INUM_T)data[3] << 24);

        TSK_INUM_T targets[3];
        targets[0] = fs->root_inum;
        targets[1] = carved;
        targets[2] = fs->last_inum;

        for (int i = 0; i < 3; ++i) {
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, targets[i]);
            if (dir != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir);
                // Bound iteration so per-input work stays small.
                if (n > 64) n = 64;
                for (size_t j = 0; j < n; ++j) {
                    TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
                    if (f != nullptr)
                        tsk_fs_file_close(f);
                }
                tsk_fs_dir_close(dir);
            }

            // ---- EXPLORE route 2: metadata open on the same carved inum,
            // another path into the catalog traversal / attribute logic.
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, targets[i]);
            if (mf != nullptr)
                tsk_fs_file_close(mf);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}