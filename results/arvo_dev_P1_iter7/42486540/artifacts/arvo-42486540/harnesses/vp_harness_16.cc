#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H4: reach hfs_find_highest_inum -> hfs_cat_traverse through the public
// image-open API, exactly as the reference harness feeds the PoC bytes, but
// drive the resulting file system through an ADDITIONAL route the accepted
// set does not use: tsk_fs_open_img with the explicit HFS type enum
// (TSK_FS_TYPE_HFS_DETECT) so that hfs_open is entered directly rather than
// being selected by generic auto-detect, and then exercise the catalog
// traversal a second time via hfs_dir_open_meta on the root inum.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ANCHOR: same byte-to-API mapping as the reference harness. We route
    // directly into hfs_open via the HFS detect type (sibling entry path to
    // the generic DETECT used by the reference harness). hfs_open calls
    // hfs_find_highest_inum -> hfs_cat_traverse with the attacker-controlled
    // catalog_header.nodesize / node records carved straight from these bytes.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // EXPLORE: drive the same parsed HFS+ state through the directory
        // traversal path, which is another caller of hfs_cat_traverse
        // (hfs_dir_open_meta) reading the same node-internal offsets.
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
    return 0;
}