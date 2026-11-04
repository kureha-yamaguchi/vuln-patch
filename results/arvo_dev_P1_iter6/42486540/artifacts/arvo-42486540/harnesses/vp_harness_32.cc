#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC through the exact anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//   hfs_find_highest_inum -> hfs_cat_traverse
//
// The reference harness maps bytes to the API as:
//   img = mem_open(data, size); fs = tsk_fs_open_img(img, 0, FSTYPE);
// We keep that mapping EXACTLY (whole buffer is the HFS+ image, offset 0,
// TSK_FS_TYPE_DETECT so autodetect calls hfs_open with test=1), and add a
// NEW ROUTE afterward: once the volume opens we enumerate the catalog via
// the directory-walk entry point (tsk_fs_dir_open_meta) which re-drives
// hfs_cat_traverse through hfs_dir_open_meta -- a call path the plain
// fls-based reference harness does not take in this ordering, plus a
// metamorphic oracle on the reported directory size.

static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T inum) {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr)
        return;

    size_t n = tsk_fs_dir_getsize(dir);

    // metamorphic / consistency oracle: every index in [0, n) must yield
    // a file (the library just told us there are n entries).
    for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
            fprintf(stderr,
                "[oracle:dir_get_null] getsize=%zu but get(%zu)==NULL\n",
                n, i);
            std::abort();
        }
        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img;
    TSK_FS_INFO *fs;

    // 1) EXACT reference byte-to-API mapping: whole buffer is the image.
    img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // 2) Anchor path: autodetect -> hfs_open -> hfs_find_highest_inum ->
    //    hfs_cat_traverse.  Offset 0, type DETECT: same as reference.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // 3) NEW ROUTE: re-drive the same (already-parsed) catalog B-tree
        //    through the directory-enumeration entry point, which reaches
        //    hfs_cat_traverse via hfs_dir_open_meta.
        explore_dir(fs, fs->root_inum);

        // Also exercise the metadata-directory inums if plausible, which
        // can hit different catalog records / index nodes.
        explore_dir(fs, fs->first_inum);
        explore_dir(fs, fs->last_inum);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}