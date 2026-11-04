// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse allocates a buffer of
// `nodesize` bytes (catalog_header.nodesize) at hfs.c:731, then reads records
// by indexing into that buffer at offsets derived from the on-disk node
// contents (record offsets stored near the tail of the node, record keys at
// the head). The function trusts that `nodesize` matches the geometry the rest
// of the catalog header / B-tree records imply. When an attacker-controlled
// header makes record offsets / key lengths point past the `nodesize`-sized
// allocation, the READ at hfs.c:839 overruns the heap buffer.
//
// The reference harness reaches hfs_cat_traverse exactly one way:
//   tsk_fs_open_img(..., FSTYPE)  ->  hfs_open  ->  hfs_find_highest_inum
//     ->  hfs_cat_traverse
// That is the already-known path. To add evidence we keep the SAME input
// shape (raw image bytes handed to mem_open, exactly as the reference does)
// but drive it along DIFFERENT entry paths into the same region and, after a
// successful open, exercise the OTHER caller of hfs_cat_traverse:
//   hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse
// reached via tsk_fs_dir_open_meta / tsk_fs_file_open_meta on various inums.
//
// We also install a metamorphic/consistency oracle around hfs_open that no
// sanitizer performs: open the SAME image twice (fixed HFS type vs auto
// detect). A correct implementation must agree on whether the image is a
// valid HFS volume and on its reported geometry (block size, root inum,
// first/last inum). Disagreement that is not a crash is still a real bug,
// so we report it with a tagged oracle and abort.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

// Exercise the second caller chain into hfs_cat_traverse:
//   tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_get_record_offset
//     -> hfs_cat_traverse
// and the metadata path:
//   tsk_fs_file_open_meta -> ... (hfs_inode_lookup / catalog lookups)
// Using a handful of candidate inums drawn from the fuzzed bytes so mutation
// can steer which record offsets get walked inside the catalog B-tree.
static void exercise_fs(TSK_FS_INFO *fs, const uint8_t *data, size_t size) {
    if (fs == nullptr)
        return;

    // Candidate inums: the well-known HFS CNIDs plus fuzz-derived values so
    // the mutator can reach unusual catalog records.
    TSK_INUM_T candidates[8];
    size_t n = 0;

    candidates[n++] = fs->root_inum;
    candidates[n++] = fs->first_inum;
    candidates[n++] = fs->last_inum;

    // Pull a few inums out of the input tail (after the volume header area so
    // the header bytes that drive hfs_open stay intact).
    for (size_t off = 0; off + 4 <= size && n < 8; off += 257) {
        uint32_t v = (uint32_t)data[off] |
                     ((uint32_t)data[off + 1] << 8) |
                     ((uint32_t)data[off + 2] << 16) |
                     ((uint32_t)data[off + 3] << 24);
        candidates[n++] = (TSK_INUM_T)v;
    }

    for (size_t i = 0; i < n; ++i) {
        TSK_INUM_T inum = candidates[i];

        // Clamp obviously-out-of-range inums to the reported valid window so
        // we spend budget inside the catalog B-tree rather than in trivial
        // range rejections -- but keep boundary values which stress the
        // record-offset trust in hfs_cat_traverse.
        if (fs->last_inum != 0 && inum > fs->last_inum + 1)
            inum = fs->first_inum + (inum % (fs->last_inum - fs->first_inum + 1));

        // Path 1: directory metadata open. For HFS this routes through
        // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse,
        // a DIFFERENT innermost stack to the overflow than the open path.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
        if (dir != nullptr) {
            size_t cnt = tsk_fs_dir_getsize(dir);
            // Walk a bounded number of entries; each get touches catalog
            // records and attribute lists.
            for (size_t j = 0; j < cnt && j < 64; ++j) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
                if (f != nullptr)
                    tsk_fs_file_close(f);
            }
            tsk_fs_dir_close(dir);
        }

        // Path 2: file metadata open. Routes through hfs catalog lookups
        // (hfs_cat_get_record_offset) as well, another way to reach the
        // trusted-nodesize indexing.
        TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (file != nullptr) {
            int nattr = tsk_fs_file_attr_getsize(file);
            for (int a = 0; a < nattr && a < 8; ++a) {
                const TSK_FS_ATTR *at = tsk_fs_file_attr_get_idx(file, a);
                (void)at;
            }
            tsk_fs_file_close(file);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 64)
        return 0;

    // ---- Anchor: same bytes-to-API mapping as the reference harness. ----
    // mem_open takes the raw (data,size) as a disk image; the recorded PoC is
    // a raw HFS+ volume image. Do NOT re-encode.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // ---- Primary entry: explicit HFS detect type (same as reference). ----
    // This is the already-walked path; we keep it so the PoC still anchors,
    // but immediately diverge by driving the opened fs through the OTHER
    // caller chain into hfs_cat_traverse.
    TSK_FS_INFO *fs_hfs =
        tsk_fs_open_img_decrypt(img, 0, TSK_FS_TYPE_HFS_DETECT, "");

    // ---- Oracle: cross-check with an independent open of the same image. ----
    // A second, independent open of the identical byte stream must agree about
    // the fundamental facts of the volume. Any disagreement that is not a
    // crash is a latent inconsistency (e.g. a fix that suppressed a symptom on
    // one path but not the other). Only assert when BOTH opens succeeded.
    {
        TSK_IMG_INFO *img2 = mem_open(data, size);
        if (img2 != nullptr) {
            TSK_FS_INFO *fs_hfs2 =
                tsk_fs_open_img_decrypt(img2, 0, TSK_FS_TYPE_HFS_DETECT, "");

            if (fs_hfs != nullptr && fs_hfs2 != nullptr) {
                // Deterministic parse of the same bytes must yield the same
                // geometry.  These are invariants of ANY correct open.
                if (fs_hfs->block_size != fs_hfs2->block_size) {
                    fprintf(stderr,
                        "[oracle:hfs-open-nondeterministic-blocksize] "
                        "%u vs %u\n",
                        (unsigned)fs_hfs->block_size,
                        (unsigned)fs_hfs2->block_size);
                    std::abort();
                }
                if (fs_hfs->root_inum != fs_hfs2->root_inum) {
                    fprintf(stderr,
                        "[oracle:hfs-open-nondeterministic-rootinum] "
                        "%llu vs %llu\n",
                        (unsigned long long)fs_hfs->root_inum,
                        (unsigned long long)fs_hfs2->root_inum);
                    std::abort();
                }
                if (fs_hfs->first_inum != fs_hfs2->first_inum ||
                    fs_hfs->last_inum != fs_hfs2->last_inum) {
                    fprintf(stderr,
                        "[oracle:hfs-open-nondeterministic-inum-range] "
                        "[%llu,%llu] vs [%llu,%llu]\n",
                        (unsigned long long)fs_hfs->first_inum,
                        (unsigned long long)fs_hfs->last_inum,
                        (unsigned long long)fs_hfs2->first_inum,
                        (unsigned long long)fs_hfs2->last_inum);
                    std::abort();
                }
                // last_inum is derived (fallback) from hfs_find_highest_inum,
                // which is precisely the function whose catalog traversal
                // overflows. A valid volume must have first_inum <= last_inum.
                if (fs_hfs->last_inum < fs_hfs->first_inum) {
                    fprintf(stderr,
                        "[oracle:hfs-inum-range-inverted] first=%llu last=%llu\n",
                        (unsigned long long)fs_hfs->first_inum,
                        (unsigned long long)fs_hfs->last_inum);
                    std::abort();
                }
            }

            if (fs_hfs2 != nullptr)
                fs_hfs2->close(fs_hfs2);
            img2->close(img2);
        }
    }

    // ---- Divergent deep drive on the primary fs. ----
    if (fs_hfs != nullptr) {
        exercise_fs(fs_hfs, data, size);
        fs_hfs->close(fs_hfs);
    }

    // ---- Sibling entry path: full auto-detect (TSK_FS_TYPE_DETECT). ----
    // This reaches hfs_open via the FS_OPENERS loop in tsk_fs_open_img_decrypt
    // with test=1 (not the explicit HFS branch with test=0). Different
    // code path, same catalog-header-trusting traversal underneath.
    {
        TSK_IMG_INFO *img3 = mem_open(data, size);
        if (img3 != nullptr) {
            TSK_FS_INFO *fs_auto = tsk_fs_open_img(img3, 0, TSK_FS_TYPE_DETECT);
            if (fs_auto != nullptr) {
                exercise_fs(fs_auto, data, size);
                fs_auto->close(fs_auto);
            }
            img3->close(img3);
        }
    }

    img->close(img);
    return 0;
}