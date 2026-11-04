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

#include <stddef.h>
#include <stdint.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// ---------------------------------------------------------------------------
// Root-cause probe for the heap-buffer-overflow in hfs_cat_traverse().
//
// The crash report shows the READ-of-size-1 happening inside hfs_cat_traverse
// while the buffer that overflowed was tsk_malloc(nodesize) at hfs.c:731.
// The root cause: the catalog B-tree node-walk trusts record offsets / key
// lengths / node sizes taken from the on-disk image and indexes the fixed
// nodesize buffer with them without bounding every access against nodesize.
//
// The original crash was reached through:
//     tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
//
// This harness drives the SAME parsed HFS state through a DIFFERENT entry
// into hfs_cat_traverse: the directory-walk path
//     tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_get_record_offset
//        -> hfs_cat_traverse
// and the file-metadata path
//     tsk_fs_file_open_meta -> ... -> hfs_cat_get_record_offset -> hfs_cat_traverse
//
// Both of these re-enter the catalog B-tree walk from a point AFTER hfs_open
// has already succeeded, with an attacker-supplied CNID rather than the
// highest-inum search. If the same unchecked-offset root cause is reachable
// here it produces a sibling crash whose innermost frame may be the same but
// whose call stack (and the key/needle that drives the index descent) differs.
//
// It also adds a lightweight oracle: for every directory entry we obtain from
// the HFS catalog, its reported inode (metadata address) must fall within the
// filesystem's advertised [first_inum, last_inum] range. hfs_find_highest_inum
// computes last_inum by walking the very same catalog; an entry whose CNID
// exceeds last_inum means the catalog walk disagrees with itself about the
// bounds of the catalog -- a correctness violation no sanitizer reports, and
// exactly the kind of inconsistency a symptom-only fix would leave behind.
// ---------------------------------------------------------------------------

static void walk_dir_recursive(TSK_FS_INFO *fs, TSK_INUM_T addr,
                               int depth, int *budget) {
    if (depth > 6 || *budget <= 0)
        return;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
    if (dir == nullptr)
        return;

    size_t cnt = tsk_fs_dir_getsize(dir);
    for (size_t i = 0; i < cnt; ++i) {
        if (--(*budget) <= 0)
            break;

        TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
        if (file == nullptr)
            continue;

        if (file->meta != nullptr) {
            TSK_INUM_T ea = file->meta->addr;

            // Oracle: any entry addr returned by the catalog walk must lie in
            // the filesystem's declared inode range.  last_inum is computed by
            // hfs_find_highest_inum (same catalog walk as the crash path); if
            // an entry exceeds it, the catalog traversal is internally
            // inconsistent about its own bounds.
            if (ea != 0 && (ea < fs->first_inum || ea > fs->last_inum)) {
                fprintf(stderr,
                    "[oracle:hfs_catalog_inum_range] entry addr %" PRIuINUM
                    " outside fs inum range [%" PRIuINUM ", %" PRIuINUM "]\n",
                    ea, fs->first_inum, fs->last_inum);
                std::abort();
            }

            // Re-enter the catalog walk for subdirectories via a different
            // CNID than hfs_find_highest_inum used.
            if (file->name != nullptr &&
                (file->meta->type == TSK_FS_META_TYPE_DIR) &&
                ea != addr && ea != fs->root_inum) {
                // Avoid "." / ".." self-recursion.
                if (!(file->name->name &&
                      (strcmp(file->name->name, ".") == 0 ||
                       strcmp(file->name->name, "..") == 0))) {
                    walk_dir_recursive(fs, ea, depth + 1, budget);
                }
            }
        }

        tsk_fs_file_close(file);
    }

    tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping intact so the recorded
    // PoC remains a valid seed: the whole input IS the raw disk image.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    // Force the HFS opener explicitly (sibling entry mode): instead of
    // TSK_FS_TYPE_DETECT which tries every fs, use HFS_DETECT so hfs_open and
    // thus hfs_find_highest_inum -> hfs_cat_traverse run on this input shape
    // deterministically.
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

    if (fs != nullptr) {
        // Validate the advertised inode range for sanity before trusting it in
        // the oracle.
        if (fs->last_inum >= fs->first_inum) {
            int budget = 4096;

            // Entry path 1: directory walk from the root inode.  This reaches
            // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse
            // with a concrete catalog key (needle), a DIFFERENT descent than
            // the highest-inum search performed during open.
            walk_dir_recursive(fs, fs->root_inum, 0, &budget);

            // Entry path 2: open specific metadata records directly.  This
            // drives tsk_fs_file_open_meta -> the HFS catalog lookup for a
            // range of attacker-influenced CNIDs, re-entering the B-tree walk
            // repeatedly with varied needles.
            TSK_INUM_T base = fs->first_inum;
            TSK_INUM_T end = fs->last_inum;
            if (end - base > 64)
                end = base + 64;  // bound iterations

            for (TSK_INUM_T inum = base; inum <= end; ++inum) {
                TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
                if (f != nullptr) {
                    if (f->meta != nullptr) {
                        TSK_INUM_T ea = f->meta->addr;
                        // Oracle: a successfully-opened metadata record must
                        // report back the inode we asked for (the catalog
                        // lookup resolved a key to this exact CNID).  A
                        // mismatch means the B-tree descent landed on the
                        // wrong record -- an off-by-record error consistent
                        // with the unchecked-offset root cause.
                        if (ea != inum) {
                            fprintf(stderr,
                                "[oracle:hfs_meta_addr_mismatch] requested %"
                                PRIuINUM " but got %" PRIuINUM "\n",
                                inum, ea);
                            std::abort();
                        }
                    }
                    tsk_fs_file_close(f);
                }
            }
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}