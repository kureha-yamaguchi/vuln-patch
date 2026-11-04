#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a plausible volume header worth of bytes.
    if (size < 64)
        return 0;

    // Anchor: feed the raw bytes to the mem image exactly as the reference
    // harness does -- no re-encoding, no length prefix. This keeps the
    // recorded PoC a valid seed.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Carve a few controlling scalars from the tail of the input so the
    // fuzzer can steer the inum targets / dir addresses we drive below
    // without clamping them to "safe" values. These select which metadata
    // address we ask the catalog B-tree to resolve, exercising the same
    // node-parsing (record-offset / num_rec vs nodesize) assumptions that
    // hfs_cat_traverse / hfs_cat_get_record_offset make, but reached via a
    // different public entry point than the fls walk.
    TSK_INUM_T carved_addr = 0;
    {
        const uint8_t *p = data + (size - 8);
        carved_addr = ((TSK_INUM_T)p[0]) |
                      ((TSK_INUM_T)p[1] << 8) |
                      ((TSK_INUM_T)p[2] << 16) |
                      ((TSK_INUM_T)p[3] << 24) |
                      ((TSK_INUM_T)p[4] << 32) |
                      ((TSK_INUM_T)p[5] << 40) |
                      ((TSK_INUM_T)p[6] << 48) |
                      ((TSK_INUM_T)p[7] << 56);
    }

    // Explicit HFS detect route. hfs_open auto-calls hfs_find_highest_inum,
    // which calls hfs_cat_traverse -- this is the anchor crash site and it
    // triggers here on the vulnerable build (the recorded PoC lands here).
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // On the FIXED build, control reaches here because the open-time
        // crash is gone. Now take a DIFFERENT route into the same shared
        // node-parsing region than the fls-based harnesses:
        //   tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_traverse
        // driven at an attacker-carved directory address.

        // 1) Root directory enumeration via dir_open_meta (sibling caller of
        //    hfs_cat_traverse through the directory path).
        TSK_FS_DIR *root_dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (root_dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(root_dir);

            // Metamorphic / consistency oracle: tsk_fs_dir_getsize() reports
            // a count; every index < that count must be retrievable. Any
            // correct implementation that advertises N entries must return a
            // non-null file for each in-range index (fs_dir_get only fails on
            // out-of-range). A disagreement here signals the catalog node
            // parser produced an entry count inconsistent with the backing
            // storage -- a wrong-output sibling of the OOB read.
            size_t retrievable = 0;
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(root_dir, i);
                if (f != nullptr) {
                    retrievable++;
                    tsk_fs_file_close(f);
                }
            }
            if (n != 0 && retrievable != n) {
                fprintf(stderr,
                        "[oracle:dir_size_vs_get] getsize=%zu retrievable=%zu\n",
                        n, retrievable);
                std::abort();
            }

            tsk_fs_dir_close(root_dir);
        }

        // 2) Directory enumeration at the fuzzer-carved address. This forces
        //    hfs_dir_open_meta/hfs_cat_traverse to resolve an attacker-chosen
        //    CNID through the catalog B-tree -- exercising the per-node
        //    record-offset / num_rec vs nodesize indexing from a path the
        //    find_highest_inum fix does not cover. Do NOT clamp carved_addr.
        TSK_FS_DIR *carved_dir = tsk_fs_dir_open_meta(fs, carved_addr);
        if (carved_dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(carved_dir);
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(carved_dir, i);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(carved_dir);
        }

        // 3) Metadata open at the carved inum -- drives the catalog record
        //    lookup (hfs_cat_get_record_offset) for an arbitrary CNID,
        //    another caller of the same node parser.
        TSK_FS_FILE *mfile = tsk_fs_file_open_meta(fs, nullptr, carved_addr);
        if (mfile != nullptr)
            tsk_fs_file_close(mfile);

        fs->close(fs);
    }

    img->close(img);
    return 0;
}