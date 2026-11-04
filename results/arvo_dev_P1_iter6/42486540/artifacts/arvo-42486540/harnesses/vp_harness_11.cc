#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive (data,size) through the exact PoC byte-to-API mapping used by the
// reference harness (mem_open -> tsk_fs_open_img at offset 0 with autodetect),
// which routes into hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
// Then EXPLORE: after the anchored autodetect open, re-open the SAME bytes
// through the type-specific HFS opener path (a different entry into
// tsk_fs_open_img_decrypt's dispatch) and drive the resulting filesystem
// through directory enumeration (hfs_dir_open_meta via tsk_fs_dir_open_meta),
// a route the anchor path does not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Anchor: exact reference mapping. Whole buffer is the image. ---
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // This is the PoC-crashing call: autodetect reaches hfs_open ->
    // hfs_find_highest_inum -> hfs_cat_traverse on the fuzzer-owned image.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive directory enumeration -> hfs_dir_open_meta -> hfs_cat_traverse
        // via a different caller than hfs_find_highest_inum.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            for (size_t i = 0; i < n && i < 64; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }
        fs->close(fs);
    }

    // --- Explore: re-open the SAME bytes forcing the HFS-specific dispatch
    // branch of tsk_fs_open_img_decrypt (type-chosen, test=0), a different
    // call path into hfs_open than autodetect's test=1. ---
    TSK_FS_INFO *fs2 = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs2 != nullptr) {
        // Enumerate its root too, exercising hfs_dir_open_meta on this path.
        TSK_FS_DIR *dir2 = tsk_fs_dir_open_meta(fs2, fs2->root_inum);
        if (dir2 != nullptr) {
            size_t n2 = tsk_fs_dir_getsize(dir2);
            for (size_t i = 0; i < n2 && i < 64; ++i) {
                TSK_FS_FILE *f2 = tsk_fs_dir_get(dir2, i);
                if (f2 != nullptr)
                    tsk_fs_file_close(f2);
            }
            tsk_fs_dir_close(dir2);
        }
        fs2->close(fs2);
    }

    img->close(img);
    return 0;
}