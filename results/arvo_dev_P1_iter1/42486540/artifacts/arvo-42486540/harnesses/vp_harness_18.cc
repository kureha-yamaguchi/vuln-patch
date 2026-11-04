#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#ifndef FSTYPE
#error Define FSTYPE as a valid value of TSK_FS_TYPE_ENUM.
#endif

// Walk a directory recursively, exercising hfs_dir_open_meta /
// tsk_fs_dir_open_meta and the attr/name query helpers, which are the
// "route-in" and "depth-2" functions the reference harness never reaches.
static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
    if (fs == nullptr || depth > 3)
        return;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr) {
        tsk_error_reset();
        return;
    }

    size_t n = tsk_fs_dir_getsize(dir);
    if (n > 4096)
        n = 4096; // bound the work

    for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr) {
            tsk_error_reset();
            continue;
        }

        // Exercise attribute query helpers on the file's metadata.
        int acount = tsk_fs_file_attr_getsize(f);
        if (acount > 0) {
            int lim = acount < 8 ? acount : 8;
            for (int a = 0; a < lim; ++a) {
                const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(f, a);
                (void) attr;
            }
        }

        // Recurse into subdirectories (another path into hfs_dir_open_meta).
        if (f->meta != nullptr &&
            f->meta->type == TSK_FS_META_TYPE_DIR &&
            f->name != nullptr &&
            f->meta->addr != inum &&
            !(f->name->name &&
              (strcmp(f->name->name, ".") == 0 ||
               strcmp(f->name->name, "..") == 0))) {
            explore_dir(fs, f->meta->addr, depth + 1);
        }

        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->API mapping so the recorded PoC
    // remains a valid seed: the raw buffer becomes a memory-backed image.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    tsk_error_reset();

    // ---- EXPLORE BEFORE ANCHOR ----
    // Drive the same bytes through sibling filesystem openers and query
    // helpers that no existing target reaches, so coverage accrues before
    // we reach the known crash site on a vulnerable build.

    // Try a couple of alternate, well-defined entry points that don't
    // trigger the known crash path but still exercise fs_open plumbing.
    {
        TSK_FS_INFO *raw = rawfs_open(img, 0);
        if (raw != nullptr) {
            // Exercise a trivial query then close.
            (void) raw->root_inum;
            raw->close(raw);
        }
        tsk_error_reset();
    }
    {
        TSK_FS_INFO *swap = swapfs_open(img, 0);
        if (swap != nullptr) {
            (void) swap->root_inum;
            swap->close(swap);
        }
        tsk_error_reset();
    }

    // ---- ANCHOR ----
    // Reproduce the reference harness's main call: open with FSTYPE via the
    // public tsk_fs_open_img path (-> tsk_fs_open_img_decrypt -> *_open ->
    // for HFS, hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse).
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
    if (fs != nullptr) {
        // Metamorphic / oracle check: a successfully-opened FS must report a
        // root inum within its declared inode range. Any correct
        // implementation guarantees first_inum <= root_inum <= last_inum.
        // A fix that merely suppresses the overflow symptom but leaves the
        // catalog metadata inconsistent could still violate this.
        if (fs->first_inum > fs->last_inum) {
            fprintf(stderr,
                "[oracle:inum_range] first_inum (%" PRIuINUM
                ") > last_inum (%" PRIuINUM ")\n",
                fs->first_inum, fs->last_inum);
            std::abort();
        }
        if (fs->root_inum < fs->first_inum ||
            fs->root_inum > fs->last_inum) {
            fprintf(stderr,
                "[oracle:root_inum] root_inum (%" PRIuINUM
                ") outside [%" PRIuINUM ", %" PRIuINUM "]\n",
                fs->root_inum, fs->first_inum, fs->last_inum);
            std::abort();
        }

        // Drive deeper than the reference harness: directory + attr walk,
        // reaching hfs_dir_open_meta / tsk_fs_dir_* / fs_file attr helpers.
        explore_dir(fs, fs->root_inum, 0);

        // Also exercise the generic recursive fls, as the reference did,
        // to keep behaviour comparable.
        tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

        fs->close(fs);
    }
    tsk_error_reset();

    img->close(img);
    return 0;
}