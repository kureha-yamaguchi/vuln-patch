#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: drive the PoC bytes straight into hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse via the public tsk_fs_open_img entry, exactly as the
// reference harness feeds the PoC, but EXPLORE the region through a different
// public type-selection path (explicit TSK_FS_TYPE_HFS_DETECT) and a different
// set of post-open calls (metadata/dir lookups) that drive the same catalog
// traversal through hfs_dir_open_meta rather than the fls recursive walk.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Primary anchored route: same byte-to-API mapping as the reference
    // harness (whole buffer, offset 0), but select HFS explicitly so the
    // open dispatches straight into hfs_open -> hfs_find_highest_inum ->
    // hfs_cat_traverse instead of iterating every opener in auto-detect.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // Explore: drive the already-parsed catalog through the directory /
        // metadata lookup paths (different callers of hfs_cat_traverse) rather
        // than the recursive fls walk the reference harness uses.
        TSK_INUM_T root = fs->root_inum;

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            for (size_t i = 0; i < n && i < 64; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Also exercise metadata open directly for a few inums; this walks
        // the catalog B-tree via hfs_cat_get_record_offset / hfs_cat_traverse.
        for (TSK_INUM_T a = fs->first_inum;
             a <= fs->last_inum && a < fs->first_inum + 32; ++a) {
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, a);
            if (mf != nullptr)
                tsk_fs_file_close(mf);
        }

        fs->close(fs);
    } else {
        // If explicit HFS selection rejected the image, fall back to the exact
        // reference mapping (auto-detect) so the recorded PoC still reaches the
        // catalog traversal and we stay anchored to the known site.
        TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs2 != nullptr) {
            tsk_fs_fls(fs2, TSK_FS_FLS_FULL, fs2->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs2->close(fs2);
        }
    }

    img->close(img);
    return 0;
}