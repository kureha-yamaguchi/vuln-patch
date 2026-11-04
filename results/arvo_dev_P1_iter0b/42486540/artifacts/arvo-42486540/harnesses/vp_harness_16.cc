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

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// ---------------------------------------------------------------------------
// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// The original crash was reached through:
//     tsk_fs_open_img  ->  hfs_open  ->  hfs_find_highest_inum
//         ->  hfs_cat_traverse  (OOB read of catalog b-tree node)
//
// hfs_find_highest_inum is only ONE of three callers of hfs_cat_traverse.
// The other callers are hfs_cat_get_record_offset and hfs_dir_open_meta,
// which supply a *comparison callback* that walks index/leaf records and
// interprets record offsets and key lengths from the very same attacker
// controlled catalog node.  The root cause -- hfs_cat_traverse trusting
// the node's num_rec / record offsets / key lengths against the
// nodesize-sized buffer -- is identical, but the stack to the fault differs
// because the traversal descends through index records into leaf records
// (the find_highest_inum path only ever reads record 0 of the far-right
// leaf, so it exercises far fewer of the offset-trusting code paths).
//
// Rather than re-run the already-covered hfs_find_highest_inum path, this
// harness opens the SAME HFS image and then drives directory traversal via
// tsk_fs_dir_open_meta / tsk_fs_dir_get, which routes through
// hfs_dir_open_meta -> hfs_cat_traverse with a real search key.  This is a
// different entry path into the touched region, so the fault (if any) has a
// distinct innermost-caller stack than the recorded PoC.
//
// It also adds a tagged oracle on the reported inode range: hfs_open stores
// fs->last_inum (from hfs_find_highest_inum) and fs->first_inum.  Any correct
// implementation must keep first_inum <= last_inum and root_inum within the
// range; a fix that merely clamped the OOB read without validating the
// catalog could silently produce an inconsistent inode space.
// ---------------------------------------------------------------------------

static void run_dir_walk(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
    if (depth > 4)
        return;
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
    if (dir == nullptr)
        return;

    size_t n = tsk_fs_dir_getsize(dir);
    // Cap iteration so we don't spend forever, but still exercise many
    // records -> many record-offset / key-length reads in hfs_cat_traverse.
    size_t limit = n < 256 ? n : 256;
    for (size_t i = 0; i < limit; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr)
            continue;

        if (f->meta != nullptr) {
            // Recurse into sub-directories to drive deeper b-tree descent,
            // i.e. index-node record traversal in hfs_cat_traverse.
            if (f->name != nullptr && f->name->name != nullptr &&
                (f->meta->type == TSK_FS_META_TYPE_DIR) &&
                strcmp(f->name->name, ".") != 0 &&
                strcmp(f->name->name, "..") != 0) {
                TSK_INUM_T child = f->name->meta_addr;
                tsk_fs_file_close(f);
                run_dir_walk(fs, child, depth + 1);
                continue;
            }
        }
        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping intact so the
    // recorded PoC remains a valid seed: the raw (data, size) becomes the
    // backing store of an in-memory image.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Force HFS so we always exercise the touched region (the PoC is an HFS
    // image).  Using the explicit HFS type rather than DETECT also means the
    // traversal below runs with a confirmed hfs TSK_FS_INFO.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs == nullptr) {
        img->close(img);
        return 0;
    }

    // -----------------------------------------------------------------
    // Oracle: the inode range hfs_open derived (last_inum comes straight
    // from hfs_find_highest_inum, which is the crash caller) must be
    // internally consistent for any correct implementation.
    // -----------------------------------------------------------------
    {
        TSK_INUM_T first = fs->first_inum;
        TSK_INUM_T last = fs->last_inum;
        TSK_INUM_T root = fs->root_inum;

        if (first > last) {
            fprintf(stderr,
                "[oracle:hfs_inum_range] first_inum(%" PRIuINUM
                ") > last_inum(%" PRIuINUM ")\n", first, last);
            std::abort();
        }
        // root_inum should fall inside the advertised inode space.
        if (root < first || root > last) {
            fprintf(stderr,
                "[oracle:hfs_root_inum] root_inum(%" PRIuINUM
                ") outside [%" PRIuINUM ", %" PRIuINUM "]\n",
                root, first, last);
            std::abort();
        }
    }

    // -----------------------------------------------------------------
    // Sibling path: drive hfs_cat_traverse via directory metadata open
    // (hfs_dir_open_meta) instead of only hfs_find_highest_inum.  This
    // supplies a real search key and descends index/leaf records, hitting
    // the record-offset / key-length reads that the original PoC path did
    // not exercise.
    // -----------------------------------------------------------------
    run_dir_walk(fs, fs->root_inum, 0);

    // Also probe the metadata-directory inodes directly, in case the root
    // walk short-circuits; this exercises tsk_fs_file_open_meta ->
    // hfs catalog lookup -> hfs_cat_get_record_offset -> hfs_cat_traverse,
    // yet another caller of the touched function.
    {
        // Carve a small set of candidate inode numbers from the input tail
        // so mutations can steer which catalog records get looked up.
        const uint8_t *p = data;
        size_t avail = size;
        for (int k = 0; k < 8 && avail >= 4; ++k) {
            uint32_t raw = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
            p += 4;
            avail -= 4;

            TSK_INUM_T cand = (TSK_INUM_T)raw;
            if (cand < fs->first_inum || cand > fs->last_inum)
                continue;

            TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, cand);
            if (f != nullptr)
                tsk_fs_file_close(f);
        }
    }

    fs->close(fs);
    img->close(img);
    return 0;
}