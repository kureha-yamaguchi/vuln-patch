#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Walk a detected filesystem a little, mirroring what fls does, so that on the
// FIXED build (where the anchored HFS crash is gone) the fuzzer still has real
// work to explore through whichever opener auto-detect selected.
static void explore_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;
    try {
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            if (n > 64)
                n = 64;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }
    } catch (...) {
        // library may throw; swallow so an escaping exception is not a fault.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---- ANCHOR: identical byte-to-API mapping as the reference harness. ----
    // The whole (data,size) buffer is the raw image; auto-detect picks the
    // opener. For the recorded PoC this reaches hfs_open -> hfs_find_highest_inum
    // -> hfs_cat_traverse exactly as in the reference target. The fuzzer's
    // mutations can flip the volume magic / boot-sector bytes so a DIFFERENT
    // opener (ntfs_open / fatfs_open / iso9660_open / ext2fs_open / ...) consumes
    // the same bytes and walks its own on-disk structures (the H7 route).
    TSK_IMG_INFO *img = nullptr;
    try {
        img = mem_open(data, size);
    } catch (...) {
        return 0;
    }
    if (img == nullptr)
        return 0;

    try {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != nullptr) {
            // Same deep drive the reference harness performs.
            tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            // Extra route: exercise the directory-open / dir-get path directly.
            explore_fs(fs);
            fs->close(fs);
        }
    } catch (...) {
        try { img->close(img); } catch (...) {}
        return 0;
    }

    // ---- EXPLORE: a SECOND auto-detect open at a non-zero offset carved from
    // the input. This drives the SAME bytes through tsk_fs_open_img_decrypt's
    // opener loop again but starting the parse at an attacker-chosen offset,
    // which lets mutations steer which dialect's header lands at the image base
    // and reach sibling openers' "trust-the-header-size" code. ----
    try {
        TSK_OFF_T off = 0;
        if (size >= 8) {
            uint64_t v = 0;
            for (int i = 0; i < 8; ++i)
                v = (v << 8) | data[i];
            // Keep the offset inside the image so detection reads real bytes.
            off = (TSK_OFF_T)(v % (uint64_t)size);
            // Align to 512-byte sector boundaries, as real volume layouts are.
            off &= ~((TSK_OFF_T)511);
        }
        if (off > 0 && off < (TSK_OFF_T)size) {
            TSK_FS_INFO *fs2 = tsk_fs_open_img(img, off, TSK_FS_TYPE_DETECT);
            if (fs2 != nullptr) {
                explore_fs(fs2);
                fs2->close(fs2);
            }
        }
    } catch (...) {
        try { img->close(img); } catch (...) {}
        return 0;
    }

    try {
        img->close(img);
    } catch (...) {
    }
    return 0;
}