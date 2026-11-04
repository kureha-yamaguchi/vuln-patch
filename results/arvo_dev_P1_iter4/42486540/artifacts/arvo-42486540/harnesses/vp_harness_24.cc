#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6: autodetect dispatch route into hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse.  We keep the reference harness's byte-to-API mapping
// EXACTLY (raw (data,size) handed to mem_open, then tsk_fs_open_img at
// offset 0), so the recorded PoC still drives the known catalog traversal.
// We diverge by using TSK_FS_TYPE_DETECT (the autodetect loop that calls
// every FS opener including hfs_open) and, on the fixed build where the
// crash is gone, by walking the opened filesystem through directory
// enumeration APIs (hfs_dir_open_meta etc.) that no accepted harness drives.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img;
    TSK_FS_INFO *fs;

    // Same byte-to-API mapping as the reference harness: the raw fuzz bytes
    // ARE the image, no prefix consumed, no re-encoding.
    img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // EXPLORE: drive the identical bytes through the autodetect dispatcher
    // (TSK_FS_TYPE_DETECT), which blindly calls hfs_open during the opener
    // loop and reaches hfs_cat_traverse via hfs_find_highest_inum -- a
    // distinct public entry compared with a fixed FSTYPE.  This is the H6
    // gate: no validation of catalog structure before the HFS branch fires.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // On the FIXED build the open-time traversal no longer crashes, so
        // the harness keeps running and explores additional routes into the
        // same region: directory enumeration re-enters hfs_cat_traverse
        // through hfs_dir_open_meta with its own callback and record-offset
        // arithmetic (sibling hypothesis H3), and metadata lookups go
        // through hfs_cat_get_record_offset (H2).

        // 1) Directory walk from root inode -- drives hfs_dir_open_meta.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Keep per-input work bounded so the fuzzer stays fast.
            if (n > 1024)
                n = 1024;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
                if (file != nullptr) {
                    // Touch attributes; forces the catalog record parsing
                    // paths that share the same offset/length assumptions.
                    int acnt = tsk_fs_file_attr_getsize(file);
                    if (acnt > 64)
                        acnt = 64;
                    for (int a = 0; a < acnt; ++a) {
                        (void) tsk_fs_file_attr_get_idx(file, a);
                    }
                    tsk_fs_file_close(file);
                }
            }
            tsk_fs_dir_close(dir);
        }

        // 2) Metadata open of a few inode numbers -- another consumer of the
        //    catalog B-tree traversal (hfs_cat_get_record_offset).
        for (TSK_INUM_T inum = fs->first_inum;
             inum <= fs->first_inum + 8 && inum <= fs->last_inum; ++inum) {
            TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
            if (mf != nullptr)
                tsk_fs_file_close(mf);
        }

        // 3) Recursive full listing -- the reference harness's walk, kept so
        //    the same bytes still exercise the recursive directory traversal.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}