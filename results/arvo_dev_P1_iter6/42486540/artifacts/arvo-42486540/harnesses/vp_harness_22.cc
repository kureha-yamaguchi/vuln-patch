#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the PoC bytes into hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse through the SAME anchor path as the reference harness,
// then open a NEW route into the region by also driving the same parsed
// state through the explicit HFS opener and a directory-walk entry
// (tsk_fs_dir_open_meta) that the reference harness does not exercise
// before the metadata-dir resolution in hfs_open completes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: exact byte-to-API mapping of the reference harness ---
    // mem_open(data, size); tsk_fs_open_img(img, 0, <hfs-detecting type>)
    // This is the call that reproduces the recorded crash on the vulnerable
    // build (PoC fed verbatim, offset 0, no prefix consumed, no re-encode).
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            // Use the explicit HFS detect type: this reaches hfs_open the
            // same way autodetect does for an HFS+ signature, but via the
            // TSK_FS_TYPE_ISHFS branch of tsk_fs_open_img_decrypt rather
            // than the autodetect loop -- a different call path into the
            // same crash frame (hfs_find_highest_inum -> hfs_cat_traverse).
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
            if (fs != nullptr) {
                // NEW ROUTE: if the volume opened, drive the same catalog
                // B-tree through the directory-walk entry point
                // (tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
                // hfs_cat_traverse) which the plain fls path does not take
                // before enumeration. This exercises the index-node offset
                // logic on a second traversal entry.
                TSK_FS_DIR *dir =
                    tsk_fs_dir_open_meta(fs, fs->root_inum);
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
            img->close(img);
        }
    }

    // --- Secondary pass: the autodetect path, identical byte mapping ---
    // This re-enters hfs_open via the TSK_FS_TYPE_DETECT opener loop
    // (tsk_fs_open_img_decrypt), the autodetect route, so the fuzzer can
    // explore both entry paths from mutations of the same PoC.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs =
                tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            if (fs != nullptr) {
                tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                           TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    return 0;
}