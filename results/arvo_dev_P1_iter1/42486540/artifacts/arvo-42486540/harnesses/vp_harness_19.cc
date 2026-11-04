#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_DETECT
#endif

// Walk a directory tree (bounded), exercising hfs_dir_open_meta /
// tsk_fs_dir_open_meta / tsk_fs_file_open_meta on the parsed FS object.
// This drives the same parsed state through sibling entry points before
// (and after) the anchored traversal that produced the known crash.
static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
    if (fs == nullptr || depth > 3)
        return;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr) {
        tsk_error_reset();
        return;
    }

    size_t cnt = tsk_fs_dir_getsize(dir);
    if (cnt > 64)
        cnt = 64;

    for (size_t i = 0; i < cnt; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
            tsk_error_reset();
            continue;
        }

        // Exercise attribute enumeration on each entry.
        int nattr = tsk_fs_file_attr_getsize(f);
        for (int a = 0; a < nattr && a < 8; ++a) {
            const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(f, a);
            (void)attr;
        }

        // Recurse into subdirectories by metadata address.
        if (f->meta != nullptr &&
            f->meta->type == TSK_FS_META_TYPE_DIR &&
            f->meta->addr != inum) {
            TSK_INUM_T child = f->meta->addr;
            tsk_fs_file_close(f);
            explore_dir(fs, child, depth + 1);
            continue;
        }

        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    TSK_IMG_INFO *img;

    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: the raw buffer becomes a memory image.
    img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- EXPLORE BEFORE ANCHOR ----
    // Drive the same bytes through sibling filesystem openers first, so that
    // on the fixed build (where the known crash is gone) coverage of these
    // alternate parse paths counts as new, and on the vulnerable build these
    // run before the anchored HFS traversal.
    {
        TSK_FS_INFO *iso = iso9660_open(img, 0, TSK_FS_TYPE_ISO9660_DETECT, 1);
        if (iso != nullptr) {
            explore_dir(iso, iso->root_inum, 0);
            iso->close(iso);
        } else {
            tsk_error_reset();
        }
    }
    {
        TSK_FS_INFO *ext = ext2fs_open(img, 0, TSK_FS_TYPE_EXT_DETECT, 1);
        if (ext != nullptr) {
            explore_dir(ext, ext->root_inum, 0);
            ext->close(ext);
        } else {
            tsk_error_reset();
        }
    }
    {
        TSK_FS_INFO *ffs = ffs_open(img, 0, TSK_FS_TYPE_FFS_DETECT, 1);
        if (ffs != nullptr) {
            explore_dir(ffs, ffs->root_inum, 0);
            ffs->close(ffs);
        } else {
            tsk_error_reset();
        }
    }

    // ---- ANCHOR ----
    // Open HFS directly. hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
    // is the exact crash call chain. test=1 matches the autodetect path that
    // produced the recorded PoC.
    {
        TSK_FS_INFO *hfs = hfs_open(img, 0, TSK_FS_TYPE_HFS_DETECT, 1);
        if (hfs != nullptr) {
            // Drive deeper into the catalog B-tree via the directory walker,
            // which re-enters hfs_cat_traverse through hfs_dir_open_meta ->
            // a different call path into the touched region than
            // hfs_find_highest_inum.
            explore_dir(hfs, hfs->root_inum, 0);
            hfs->close(hfs);
        } else {
            tsk_error_reset();
        }
    }

    // ---- ALSO via the generic public entry point (what the PoC used) ----
    {
        TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
        if (fs != nullptr) {
            tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                       TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
            fs->close(fs);
        } else {
            tsk_error_reset();
        }
    }

    img->close(img);
    return 0;
}