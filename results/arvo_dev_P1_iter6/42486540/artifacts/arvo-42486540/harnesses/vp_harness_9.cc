#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Callback for the volume-system part walk: for every partition slot found,
// try to open an HFS filesystem at that part's byte offset.  This drives the
// same fuzz bytes into hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// through a NEW route (tsk_vs_open / tsk_vs_part_walk) that the existing
// harness set does not exercise.
static TSK_WALK_RET_ENUM
part_act(TSK_VS_INFO *a_vs, const TSK_VS_PART_INFO *a_part, void *a_ptr)
{
    if (a_vs == nullptr || a_part == nullptr)
        return TSK_WALK_CONT;

    TSK_OFF_T byte_off = (TSK_OFF_T)a_part->start * a_vs->block_size;

    TSK_FS_INFO *fs =
        tsk_fs_open_img(a_vs->img_info, byte_off, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Drive the parsed filesystem further: reach into the catalog walk
        // again via directory enumeration at the last inum (a value that
        // hfs_find_highest_inum computed from the trusted volume header).
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->last_inum);
        if (dir != nullptr)
            tsk_fs_dir_close(dir);
        fs->close(fs);
    }

    return TSK_WALK_CONT;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Library init once.
    static bool initialized = false;
    if (!initialized) {
        // nothing special required for TSK; placeholder for one-time setup
        initialized = true;
    }

    if (size < 512)
        return 0;

    // Same bytes-to-API mapping as the reference harness: wrap the raw
    // fuzz bytes in an in-memory image.  The fuzzer owns the whole image.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- NEW ROUTE: volume-system container walk ----
    // Attempt to interpret the image as a partitioned volume.  If it parses,
    // walk each partition and open an HFS filesystem at the partition offset.
    // This reaches hfs_open / hfs_find_highest_inum / hfs_cat_traverse via a
    // container entry point (tsk_vs_open + tsk_vs_part_walk) not covered by
    // any accepted harness.
    TSK_VS_INFO *vs = tsk_vs_open(img, 0, TSK_VS_TYPE_DETECT);
    if (vs != nullptr) {
        tsk_vs_part_walk(vs, 0, vs->part_count ? (vs->part_count - 1) : 0,
            (TSK_VS_PART_FLAG_ENUM)(TSK_VS_PART_FLAG_ALLOC |
                                    TSK_VS_PART_FLAG_UNALLOC |
                                    TSK_VS_PART_FLAG_META),
            part_act, nullptr);
        tsk_vs_close(vs);
    }

    // ---- ANCHOR PATH: direct whole-image filesystem open ----
    // Exactly the reference harness's bytes-to-API mapping: pass (data,size)
    // via the in-memory image to tsk_fs_open_img at offset 0 with autodetect.
    // This reproduces the PoC's own route into hfs_open ->
    // hfs_find_highest_inum -> hfs_cat_traverse.
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Exercise the directory-open path on the fallback/last inum computed
        // from the trusted volume header, re-entering the catalog B-tree walk.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->last_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            for (size_t i = 0; i < n && i < 4; ++i) {
                TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
                if (file != nullptr)
                    tsk_fs_file_close(file);
            }
            tsk_fs_dir_close(dir);
        }
        fs->close(fs);
    }

    img->close(img);
    return 0;
}