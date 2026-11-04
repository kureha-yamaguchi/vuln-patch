#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// The reference harness feeds (data, size) straight into mem_open and then
// tsk_fs_open_img(img, 0, FSTYPE). The recorded PoC is an HFS+ image whose
// catalog node overruns. To keep the PoC a valid seed we must pass the exact
// same bytes to the exact same API with the exact same offset. We therefore
// drive the UNMODIFIED (data, size) through tsk_fs_open_img in autodetect mode
// first (this reproduces the anchor and exercises the HFS wrapper recursion
// path inside hfs_open when the input carries an HFS wrapper), and then, as
// exploration, walk the resulting filesystem through directory-open APIs that
// no accepted harness reached for this route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---- ANCHOR: same byte-to-API mapping as the reference harness ----
    // Pass the raw bytes, same offset (0), autodetect so hfs_open is tried and
    // the HFS-wrapped HFS+ recursion branch in hfs_open can fire for any input
    // whose outer MDB has signature HFS_VH_SIG_HFS and an HFS+ embed word.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // ---- EXPLORE: drive the opened catalog through directory enumeration,
        // reaching hfs_dir_open_meta -> hfs_cat_traverse on a path distinct
        // from hfs_find_highest_inum. These APIs are new routes for this set. ----
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Bound the walk so each input stays cheap.
            if (n > 4096)
                n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f == nullptr)
                    continue;
                // touch attribute metadata to push the traversal deeper
                int na = tsk_fs_file_attr_getsize(f);
                if (na > 0) {
                    (void) tsk_fs_file_attr_get_idx(f, 0);
                }
                tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Also drive a metadata-file open on a couple of inum values carved
        // from the fuzz bytes, exercising tsk_fs_file_open_meta (a different
        // consumer path into the catalog B-tree).
        TSK_INUM_T inum = fs->root_inum;
        if (size >= 4) {
            inum = (TSK_INUM_T)data[0] |
                   ((TSK_INUM_T)data[1] << 8) |
                   ((TSK_INUM_T)data[2] << 16) |
                   ((TSK_INUM_T)data[3] << 24);
        }
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (mf != nullptr) {
            tsk_fs_file_close(mf);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}