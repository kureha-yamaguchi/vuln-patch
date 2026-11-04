#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6: tsk_fs_open_img_decrypt autodetect loop.
// Keep the reference harness byte-to-API mapping EXACTLY: raw (data,size)
// into mem_open, then tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT).
// The HFS opener runs during autodetection and reaches hfs_cat_traverse
// (via hfs_open -> hfs_find_highest_inum) exactly as in the PoC.
//
// Exploration / new route (runs on the FIXED build where the open no longer
// crashes): drive the same opened fs through directory-metadata enumeration
// (tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse) and through
// per-entry metadata opens, which no accepted harness reaches via this
// autodetect entry path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img;
    TSK_FS_INFO *fs;

    // Same byte mapping as the reference harness. Do not re-encode.
    img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ANCHOR: identical call as the reference harness. The recorded PoC
    // crashes here on the vulnerable build during HFS autodetection.
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // ---- EXPLORATION: new route into the same region ----
        // Walk directory metadata starting from the root inode. This drives
        // hfs_dir_open_meta, which independently calls hfs_cat_traverse with
        // its own callback and the same record-offset arithmetic.
        TSK_INUM_T root = fs->root_inum;

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            // Bound work so the fuzzer stays fast.
            if (n > 4096) n = 4096;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f == nullptr)
                    continue;

                // Re-open this entry's metadata by inode address; this again
                // funnels catalog lookups through hfs_cat_get_record_offset
                // -> hfs_cat_traverse on a distinct code path.
                if (f->meta != nullptr) {
                    TSK_INUM_T addr = f->meta->addr;
                    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, addr);
                    if (mf != nullptr) {
                        int cnt = tsk_fs_file_attr_getsize(mf);
                        if (cnt > 64) cnt = 64;
                        for (int a = 0; a < cnt; ++a) {
                            (void) tsk_fs_file_attr_get_idx(mf, a);
                        }
                        tsk_fs_file_close(mf);
                    }
                }
                tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Also drive a path-to-inum resolution, another consumer of the
        // catalog B-tree traversal.
        TSK_INUM_T out = 0;
        (void) tsk_fs_path2inum(fs, "/", &out, nullptr);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}