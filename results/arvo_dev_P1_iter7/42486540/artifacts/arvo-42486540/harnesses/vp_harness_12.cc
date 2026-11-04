#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the PoC bytes into hfs_find_highest_inum -> hfs_cat_traverse
// exactly as the reference harness does for the anchor, then explore a
// second route into the same region: open the image with the explicit
// HFS type (TSK_FS_TYPE_HFS_DETECT) which still forwards through
// tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum, and then
// drive directory traversal (hfs_dir_open_meta via tsk_fs_dir_open_meta)
// which is a DIFFERENT caller of hfs_cat_traverse than the highest-inum
// scan. This opens a route no accepted harness has taken (explicit HFS
// type dispatch) while keeping the PoC byte-to-API mapping intact.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: same byte-to-API mapping as the reference harness ---
    // (data, size) passed verbatim to mem_open, then tsk_fs_open_img at
    // offset 0 with auto-detect. This reproduces the PoC's own path into
    // hfs_find_highest_inum / hfs_cat_traverse.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            // Auto-detect: tsk_fs_open_img_decrypt iterates FS_OPENERS and
            // calls hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                // Drive the SAME catalog nodes through the directory
                // traversal caller of hfs_cat_traverse (hfs_dir_open_meta),
                // a different code path than the highest-inum scan.
                TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
                if (dir != nullptr) {
                    size_t n = tsk_fs_dir_getsize(dir);
                    for (size_t i = 0; i < n; ++i) {
                        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                        if (f != nullptr)
                            tsk_fs_file_close(f);
                    }
                    tsk_fs_dir_close(dir);
                }
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // --- EXPLORE: NEW ROUTE via explicit HFS type dispatch ---
    // Re-open the same bytes but force the explicit HFS branch in
    // tsk_fs_open_img_decrypt (TSK_FS_TYPE_HFS_DETECT instead of DETECT),
    // which calls hfs_open with test=0. This is a distinct dispatch path
    // into hfs_find_highest_inum / hfs_cat_traverse that auto-detect mode
    // (test=1) does not exercise identically.
    {
        TSK_IMG_INFO *img2 = mem_open(data, size);
        if (img2 != nullptr) {
            TSK_FS_INFO *fs2 =
                tsk_fs_open_img(img2, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs2 != nullptr) {
                // Also walk a metadata inode lookup, which routes through
                // hfs_cat_get_record_offset -> hfs_cat_traverse, yet
                // another caller reading the same node record offsets.
                TSK_FS_FILE *mf =
                    tsk_fs_file_open_meta(fs2, nullptr, fs2->root_inum);
                if (mf != nullptr)
                    tsk_fs_file_close(mf);
                fs2->close(fs2);
            }
            img2->close(img2);
        }
    }

    return 0;
}