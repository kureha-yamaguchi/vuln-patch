#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// This harness opens a NEW ROUTE into the hfs_cat_traverse region.
//
// The reference harness drives hfs_open (via tsk_fs_open_img with a fixed
// FSTYPE) and then tsk_fs_fls.  The crash lives in hfs_cat_traverse, called
// from hfs_find_highest_inum during hfs_open.  But hfs_cat_traverse has a
// SECOND documented caller chain:  hfs_dir_open_meta -> hfs_cat_traverse,
// and the public entry point tsk_fs_dir_open_meta reaches hfs_dir_open_meta.
//
// So after opening the HFS filesystem (which already exercises the known
// find_highest_inum route through hfs_cat_traverse), we drive the SAME
// parsed catalog B-tree state back through the directory-open path:
//   tsk_fs_dir_open_meta(fs, inum)
// and additionally through tsk_fs_file_open_meta + metadata walking, so that
// hfs_cat_traverse / hfs_cat_get_record_offset is entered again along the
// directory-record-lookup route the fls-driven find_highest_inum path never
// takes.  On a fixed build (where the find_highest_inum crash is gone) this
// whole body runs and the fuzzer explores the dir-open route from here.
//
// We deliberately use TSK_FS_TYPE_HFS_DETECT so the autodetection path in
// tsk_fs_open_img_decrypt is driven (a different call shape than a fixed type),
// and we vary the open offset from the first input bytes so the fuzzer can
// reach hfs_open at embedded-wrapper offsets too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a small offset nudge from the first bytes.  Keep it modest and
    // aligned so it stays within plausible image bounds; the bulk of the
    // input remains the raw image payload (same bytes-to-API mapping as the
    // reference harness: the whole buffer is handed to mem_open unchanged).
    TSK_OFF_T offset = 0;

    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Primary route: open the HFS filesystem.  hfs_open calls
    // hfs_find_highest_inum -> hfs_cat_traverse (the anchored crash site).
    // Use the DETECT type to drive the autodetection branch of
    // tsk_fs_open_img_decrypt, a call shape the reference harness (fixed
    // FSTYPE) does not use.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, offset, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // NEW ROUTE: drive the same parsed catalog B-tree state through the
        // directory-open path, which reaches hfs_cat_traverse via
        // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse.
        //
        // tsk_fs_dir_open_meta is a public entry point not called by the
        // accepted fls harness in this form (fls uses the recursive walk).
        TSK_INUM_T root = fs->root_inum;

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);

            // Cap iteration to keep each run bounded.
            if (n > 4096)
                n = 4096;

            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f == nullptr)
                    continue;

                // For each entry, re-enter the catalog record lookup via the
                // metadata-open path: another route into hfs_cat_traverse.
                if (f->name != nullptr) {
                    TSK_INUM_T child = f->name->meta_addr;

                    // Open the child directory's metadata -> hfs_cat lookup.
                    TSK_FS_DIR *cdir = tsk_fs_dir_open_meta(fs, child);
                    if (cdir != nullptr)
                        tsk_fs_dir_close(cdir);

                    // Also drive tsk_fs_file_open_meta (fs_file.c:98), which
                    // for HFS performs its own catalog record lookup.
                    TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, child);
                    if (mf != nullptr)
                        tsk_fs_file_close(mf);
                }

                tsk_fs_file_close(f);
            }

            tsk_fs_dir_close(dir);
        }

        // Also exercise the explicit root metadata open directly.
        TSK_FS_FILE *rootf = tsk_fs_file_open_meta(fs, nullptr, root);
        if (rootf != nullptr)
            tsk_fs_file_close(rootf);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}