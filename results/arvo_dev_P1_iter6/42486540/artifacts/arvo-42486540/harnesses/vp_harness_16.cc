#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive (data,size) through the exact PoC byte-to-API mapping
// (mem_open + tsk_fs_open_img with TSK_FS_TYPE_DETECT), which reaches
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// New route beyond the reference harness: after the autodetect open
// (the anchor path), we additionally drive the SAME bytes into the HFS
// opener directly with an explicit HFS filesystem type, exercising the
// non-detect branch of tsk_fs_open_img_decrypt that the reference
// harness never takes. hfs_find_highest_inum is reached again through
// a different call-site decision in tsk_fs_open_img_decrypt.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) Anchor: exact reference mapping, autodetect mode.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img == nullptr)
            return 0;

        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != nullptr) {
            // Drive the parsed state the way the reference harness does
            // so the fixed build explores further from here.
            tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs->close(fs);
        }
        img->close(img);
    }

    // 2) Exploration: same bytes, explicit HFS type. This forces
    //    tsk_fs_open_img_decrypt down the TSK_FS_TYPE_ISHFS branch
    //    (test=0), a different call path into hfs_open ->
    //    hfs_find_highest_inum -> hfs_cat_traverse that the generic
    //    reference harness (detect mode) does not take.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img == nullptr)
            return 0;

        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
        if (fs != nullptr) {
            tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs->close(fs);
        }
        img->close(img);
    }

    return 0;
}