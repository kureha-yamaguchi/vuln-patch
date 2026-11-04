#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // H7 route: whole-image auto-detect. tsk_fs_open_img with TSK_FS_TYPE_DETECT
    // runs every opener (ntfs_open, fatfs_open, ext2fs_open, ffs_open,
    // yaffs2_open, hfs_open, iso9660_open, apfs_open_auto_detect) on the SAME
    // raw bytes. The PoC (HFS+ catalog) still reaches hfs_open -> hfs_cat_traverse
    // exactly as the reference harness did, while fuzzer mutations that flip the
    // volume magic steer the same bytes into a sibling opener that walks its own
    // trust-the-header structures.
    TSK_FS_INFO *fs = nullptr;
    try {
        fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    } catch (...) {
        img->close(img);
        return 0;
    }

    if (fs != nullptr) {
        // Drive the detected filesystem a bit further so the new route does real
        // work on the FIXED build (directory + metadata walk of the opened fs).
        try {
            TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
            if (dir != nullptr) {
                size_t n = tsk_fs_dir_getsize(dir);
                if (n > 1024) n = 1024;
                for (size_t i = 0; i < n; ++i) {
                    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                    if (f != nullptr)
                        tsk_fs_file_close(f);
                }
                tsk_fs_dir_close(dir);
            }
        } catch (...) {
            fs->close(fs);
            img->close(img);
            return 0;
        }
        fs->close(fs);
    }

    img->close(img);
    return 0;
}