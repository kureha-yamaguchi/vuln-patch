#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// FSTYPE is normally provided via -DFSTYPE by the build; the reference harness
// requires it. For the HFS route we want autodetect so hfs_open is reached via
// the FS_OPENERS loop in tsk_fs_open_img_decrypt.
#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_DETECT
#endif

// Exercise the full directory-walk path (hfs_dir_open_meta ->
// hfs_cat_traverse) and the catalog-lookup path on an opened fs.
static void explore_fs(TSK_FS_INFO *fs) {
    if (fs == nullptr)
        return;

    // Route 1: full recursive listing (same as reference harness tail).
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    // Route 2: directly open the root metadata directory. This drives
    // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse, a
    // distinct caller of the traversal than hfs_find_highest_inum.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 4096)
            n = 4096;
        for (size_t i = 0; i < n; ++i) {
            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
            if (f != nullptr) {
                // Touch metadata-driven attribute enumeration, another
                // consumer of catalog records.
                int na = tsk_fs_file_attr_getsize(f);
                if (na > 0)
                    (void) tsk_fs_file_attr_get_idx(f, 0);
                tsk_fs_file_close(f);
            }
        }
        tsk_fs_dir_close(dir);
    }

    // Route 3: metadata open by a few low inode numbers to drive the
    // catalog traversal with different needle keys (hfs_cat_get_record_offset
    // path on HFS+).
    for (TSK_INUM_T a = 2; a <= 6; ++a) {
        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, a);
        if (f != nullptr)
            tsk_fs_file_close(f);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: feed the PoC bytes to the API EXACTLY like the reference
    // harness does: mem_open(data, size) then tsk_fs_open_img(img, 0, FSTYPE).
    // No prefix consumption, no re-encoding.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
            if (fs != nullptr) {
                explore_fs(fs);
                fs->close(fs);
            }
            img->close(img);
        }
    }

    // ---- EXPLORE (H4): HFS-wrapped HFS+ recursion path.
    // Re-open the SAME bytes but force the HFS-detect opener and try a set of
    // non-zero wrapper offsets, so hfs_open is invoked at an attacker-chosen
    // inner offset and may recurse into the embedded HFS+ catalog traversal
    // along a branch the plain autodetect-at-offset-0 path does not take.
    //
    // We do not rewrite the PoC bytes; instead we vary the OFFSET argument
    // (which hfs_open uses as the base for the embedded volume and for the
    // superblock read). The fuzzer's mutations of the leading bytes feed the
    // wrapper fields (drAlBlSt / drAlBlkSiz / drEmbed*) that hfs_open reads,
    // and a nonzero base offset exercises the recursive re-open branch.
    if (size >= 8) {
        // Derive a handful of candidate offsets from the fuzz bytes so the
        // library parses a volume header at an attacker-influenced location.
        TSK_OFF_T offs[3];
        offs[0] = (TSK_OFF_T)(data[0]) * 512;
        offs[1] = (TSK_OFF_T)((data[1] | (data[2] << 8)) & 0xffff) * 512;
        offs[2] = (TSK_OFF_T)(data[3] & 0x3f) * 4096;

        for (int k = 0; k < 3; ++k) {
            TSK_OFF_T off = offs[k];
            if (off <= 0 || (size_t)off >= size)
                continue;

            TSK_IMG_INFO *img2 = mem_open(data, size);
            if (img2 == nullptr)
                continue;

            // Force the HFS opener specifically (drives hfs_open directly,
            // which may itself recurse via the embedded-HFS+ branch).
            TSK_FS_INFO *fs2 =
                tsk_fs_open_img(img2, off, TSK_FS_TYPE_HFS_DETECT);
            if (fs2 != nullptr) {
                explore_fs(fs2);
                fs2->close(fs2);
            }
            img2->close(img2);
        }
    }

    return 0;
}