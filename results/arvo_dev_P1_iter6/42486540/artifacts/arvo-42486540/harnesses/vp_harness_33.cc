#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive (data,size) straight into the open chain
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
//   -> hfs_find_highest_inum -> hfs_cat_traverse
//
// Exact same bytes-to-API mapping as the reference harness: the whole
// (data,size) buffer is handed to mem_open() and then tsk_fs_open_img()
// is called with offset 0 and TSK_FS_TYPE_DETECT. This makes the recorded
// PoC a valid seed and reproduces the anchored crash path.
//
// Exploration beyond the reference harness:
//   * After a successful auto-detect open, we ALSO drive the same parsed
//     filesystem state through hfs_find_highest_inum's sibling consumers:
//     tsk_fs_dir_open_meta on fs->root_inum (reaches hfs_dir_open_meta,
//     another caller of hfs_cat_traverse), enumerate it, and open each
//     child's metadata via tsk_fs_file_open_meta. These are region
//     functions (hfs_dir_open_meta / hfs_cat_traverse via the directory
//     walk) not exercised on this code's open path by the reference
//     harness, which only calls tsk_fs_fls.
//   * We additionally try an explicit HFS-typed open on the same bytes
//     (TSK_FS_TYPE_HFS_DETECT) so the non-DETECT branch of
//     tsk_fs_open_img_decrypt that dispatches straight to hfs_open is
//     driven too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // -------- anchor: identical byte-to-API mapping to reference harness --------
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // --- exploration 1: directory-walk consumers of hfs_cat_traverse ---
        // Reaches hfs_dir_open_meta -> hfs_cat_traverse, a different
        // traversal entry point than hfs_find_highest_inum.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // bound the walk so each input stays fast
            if (n > 64) n = 64;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr) {
                    if (f->meta != nullptr) {
                        TSK_FS_FILE *mf =
                            tsk_fs_file_open_meta(fs, nullptr, f->meta->addr);
                        if (mf != nullptr)
                            tsk_fs_file_close(mf);
                    }
                    tsk_fs_file_close(f);
                }
            }
            tsk_fs_dir_close(dir);
        }

        fs->close(fs);
    }

    // --- exploration 2: explicit HFS dispatch (non-DETECT branch) ---
    // Same bytes, but forces tsk_fs_open_img_decrypt's TSK_FS_TYPE_ISHFS
    // path straight into hfs_open with test=0.
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs2 != nullptr) {
        tsk_fs_dir_walk(fs2, fs2->root_inum,
                        TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, nullptr);
        fs2->close(fs2);
    }

    img->close(img);
    return 0;
}