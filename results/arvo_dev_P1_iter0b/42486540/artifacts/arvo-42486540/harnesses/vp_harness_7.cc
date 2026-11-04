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

// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse allocates a node
// buffer of size `nodesize = catalog_header.nodesize`, then walks B-tree
// records whose offsets are read out of that same node buffer. The bounds
// checks it makes (rec_off > nodesize) are insufficient / off-by-one for
// the subsequent byte reads, so attacker-controlled record offsets /
// key lengths let the record-walking code read past the end of the
// `node` allocation. The vulnerable traversal is triggered automatically
// by hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// The original set already walked hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse. To add new evidence we drive the SAME parsed HFS
// state through a DIFFERENT entry into hfs_cat_traverse:
//
//   hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse
//
// reached via the public tsk_fs_dir_open_meta() API. That gives a
// different innermost stack to the fault (a different callback / different
// needle-driven record walk), which is exactly the "different entry path
// into the touched code" that this analysis wants.
//
// We also add an [oracle] cross-check: every TSK_FS_FILE returned by
// walking the catalog directory must have a metadata address that lies
// within the file system's advertised inode range. hfs_find_highest_inum
// (the function that sits on the original crash stack) is what computes
// fs->last_inum; if the catalog traversal that the fix was supposed to
// harden hands back a CNID outside [first_inum, last_inum], that is a
// relation-violation no sanitizer reports and a sign the traversal's
// record parsing produced a corrupt entry.

static void check_dir_entries(TSK_FS_INFO *fs, TSK_INUM_T addr) {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
    if (dir == nullptr)
        return;

    size_t n = tsk_fs_dir_getsize(dir);
    // Cap iteration so we never loop forever on a corrupt (huge) count.
    size_t limit = n < 4096 ? n : 4096;

    for (size_t i = 0; i < limit; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f == nullptr)
            continue;

        if (f->meta != nullptr) {
            TSK_INUM_T a = f->meta->addr;
            // Oracle: a directory entry resolved through the HFS catalog
            // B-tree must carry an inode address inside the file system's
            // own advertised range. hfs_find_highest_inum sets last_inum;
            // a value outside the range means the record walk in
            // hfs_cat_traverse / hfs_cat_get_record_offset produced a
            // bogus entry rather than failing cleanly.
            if (a < fs->first_inum || a > fs->last_inum) {
                fprintf(stderr,
                    "[oracle:hfs_cat_inum_range] entry meta addr %"
                    PRIuINUM " outside fs range [%" PRIuINUM ", %"
                    PRIuINUM "]\n",
                    a, fs->first_inum, fs->last_inum);
                std::abort();
            }
        }

        tsk_fs_file_close(f);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: the whole buffer
    // is the raw disk image. This keeps the recorded PoC a valid seed.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Force the HFS opener directly (rather than TSK_FS_TYPE_DETECT), so
    // that hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse runs on
    // the PoC exactly as before, but we then diverge into a different
    // catalog-traversal entry point below.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // DIFFERENT ENTRY INTO THE REGION:
        // Open the root directory's metadata. For HFS this routes through
        // hfs_dir_open_meta -> hfs_cat_get_record_offset ->
        // hfs_cat_traverse, giving a distinct innermost stack to any
        // overflow in the shared node-record walking code.
        check_dir_entries(fs, fs->root_inum);

        // Also probe a couple of adjacent / low CNIDs, which exercise the
        // catalog B-tree key search (hfs_cat_get_record_offset -> needle
        // comparison in hfs_cat_traverse) with different keys. Each of
        // these forces a fresh node buffer allocation and record walk.
        TSK_INUM_T candidates[4];
        candidates[0] = fs->first_inum;
        candidates[1] = fs->root_inum + 1;
        candidates[2] = (fs->last_inum > 0) ? fs->last_inum : 0;
        candidates[3] = 2; // HFS catalog root CNID convention

        for (int i = 0; i < 4; ++i) {
            TSK_INUM_T a = candidates[i];
            if (a < fs->first_inum || a > fs->last_inum)
                continue;
            check_dir_entries(fs, a);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}