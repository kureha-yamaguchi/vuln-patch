#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact anchor path
// (tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//  hfs_find_highest_inum -> hfs_cat_traverse) using the SAME byte-to-API
// mapping as the reference harness, then EXPLORE a new route after the
// anchor by re-opening the same image through a different public entry
// point (hfs_dir_open_meta via tsk_fs_dir_open_meta) that also lands in
// hfs_cat_traverse via a different traversal caller.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- ANCHOR: identical byte-to-API mapping as the reference harness. ---
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Same call the reference harness makes: whole buffer is the image,
    // offset 0, autodetect type. This reaches hfs_open -> hfs_find_highest_inum
    // -> hfs_cat_traverse exactly like the PoC.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

    if (fs != nullptr) {
        // --- EXPLORE: a route the reference harness does not take. ---
        // Drive the same parsed volume into the directory-walk traversal
        // path (hfs_dir_open_meta via tsk_fs_dir_open_meta), another caller
        // of hfs_cat_traverse that trusts the same catalog header fields.
        // Carve the starting inum from the fuzz bytes so libFuzzer can steer
        // it over the full range (do not clamp to a safe value).
        TSK_INUM_T inum = fs->root_inum;
        if (size >= 8) {
            uint64_t raw = 0;
            memcpy(&raw, data, 8);
            // Blend fuzzer-chosen inum with the valid root so the walk still
            // usually enters the catalog B-tree traversal.
            inum = (TSK_INUM_T)(raw ^ (uint64_t)fs->root_inum);
        }

        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            for (size_t i = 0; i < n && i < 64; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Also drive the root directory walk directly (another traversal).
        TSK_FS_DIR *rootdir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (rootdir != nullptr) {
            size_t n = tsk_fs_dir_getsize(rootdir);
            for (size_t i = 0; i < n && i < 64; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(rootdir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(rootdir);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}