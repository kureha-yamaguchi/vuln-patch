#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6: tsk_fs_open_img_decrypt autodetect loop.
//
// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded PoC
// still crashes the vulnerable build at hfs_cat_traverse: the raw (data,size)
// bytes are passed straight into mem_open() and then into
// tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT).
//
// The NEW route this harness opens: instead of forcing the HFS opener directly
// (FSTYPE==HFS), we go through TSK_FS_TYPE_DETECT, which exercises
// tsk_fs_open_img_decrypt's autodetect dispatch loop -- the shared gate that
// blindly calls every FS opener (ntfs_open, fatfs_open, ext2fs_open, ffs_open,
// yaffs2_open, hfs_open, iso9660_open, apfs_open_auto_detect) on arbitrary
// bytes. The HFS branch of that loop funnels into the unchecked catalog
// traversal. On the fixed build, where the known crash is gone, the whole
// harness runs and the fuzzer explores the detect dispatch from there,
// including walking any FS that opens successfully.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img;
    TSK_FS_INFO *fs;

    // Same as reference harness: raw bytes -> in-memory image, no re-encoding,
    // no length prefix, no consumed prefix.
    img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // NEW ROUTE: drive the autodetect dispatch loop in
    // tsk_fs_open_img_decrypt via TSK_FS_TYPE_DETECT. This reaches hfs_open
    // (and hence hfs_find_highest_inum -> hfs_cat_traverse) through the
    // detection gate rather than the type-specific branch, while every other
    // opener in the loop is also driven over the same fuzzed bytes.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // If detection succeeded (any FS), drive it a little deeper so the
        // route stays real on the fixed build: enumerate the root directory,
        // which for HFS funnels back through hfs_dir_open_meta ->
        // hfs_cat_traverse along a distinct catalog-walk path.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Bound the walk so per-input work stays small/fast.
            if (n > 64)
                n = 64;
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