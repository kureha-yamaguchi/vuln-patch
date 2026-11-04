#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Exercise directory walking on a successfully-opened fs, driving the parsed
// state through additional public API call paths (open_meta, dir_get, file
// attr queries) before/alongside the anchored open path.
static void explore_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Drive hfs_dir_open_meta / tsk_fs_dir_open_meta via the public dir API.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Limit iteration to keep runs bounded.
        if (n > 4096) n = 4096;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f == nullptr)
                continue;

            // Query attributes through the public file API.
            int na = tsk_fs_file_attr_getsize(f);
            for (int a = 0; a < na; ++a) {
                (void) tsk_fs_file_attr_get_idx(f, a);
            }

            // Re-open the same metadata address through the public meta opener,
            // exercising hfs_dir_open_meta / tsk_fs_file_open_meta paths.
            if (f->meta != nullptr) {
                TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, f->meta->addr);
                if (mf != nullptr)
                    tsk_fs_file_close(mf);
            }

            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
    }

    // Also drive the generic recursive walk used by the reference harness.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping EXACTLY: the whole
    // input buffer becomes the in-memory image. This makes the recorded PoC a
    // valid seed.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // EXPLORE BEFORE ANCHOR: run the same bytes through sibling filesystem
    // openers via the public tsk_fs_open_img API with explicit FS types.
    // These reach the same tsk_fs_open_img_decrypt dispatch region along
    // different call paths that the generic reference harness does not take.
    static const TSK_FS_TYPE_ENUM kTypes[] = {
        TSK_FS_TYPE_ISO9660_DETECT,
        TSK_FS_TYPE_EXT_DETECT,
        TSK_FS_TYPE_FFS_DETECT,
        TSK_FS_TYPE_NTFS_DETECT,
        TSK_FS_TYPE_FAT_DETECT,
        TSK_FS_TYPE_YAFFS2_DETECT,
    };

    for (size_t i = 0; i < sizeof(kTypes) / sizeof(kTypes[0]); ++i) {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, kTypes[i]);
        if (fs != nullptr) {
            explore_fs(fs);
            fs->close(fs);
        }
        tsk_error_reset();
    }

    // Exercise the decrypt entry point (sibling public API) with a password
    // carved from the input, driving tsk_fs_open_img_decrypt directly.
    {
        char pass[16];
        size_t pl = size < sizeof(pass) - 1 ? size : sizeof(pass) - 1;
        if (pl > 0)
            memcpy(pass, data, pl);
        pass[pl] = '\0';
        TSK_FS_INFO *fs =
            tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_APFS_DETECT, pass);
        if (fs != nullptr) {
            explore_fs(fs);
            fs->close(fs);
        }
        tsk_error_reset();
    }

    // ANCHOR: the explicit HFS open path that reaches hfs_open ->
    // hfs_find_highest_inum -> hfs_cat_traverse, the crash region.
    {
        TSK_FS_INFO *hfs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
        if (hfs != nullptr) {
            explore_fs(hfs);
            hfs->close(hfs);
        }
        tsk_error_reset();
    }

    // Finally, the exact reference mapping (auto-detect) so the PoC reproduces
    // along the originally-reported auto-detection path too.
    {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
        if (fs != nullptr) {
            explore_fs(fs);
            fs->close(fs);
        }
        tsk_error_reset();
    }

    img->close(img);
    return 0;
}