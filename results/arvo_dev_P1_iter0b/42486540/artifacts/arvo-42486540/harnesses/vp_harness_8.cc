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
//
// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse() sizes its node
// buffer from catalog_header.nodesize (tsk_malloc at hfs.c:731) and then
// reads/indexes into that buffer using offsets and record counts read from
// the on-disk node image, trusting them against the allocated nodesize.
// The faulting READ at hfs.c:839 is an in-node index computed from
// untrusted record offsets / num_rec that exceed the allocated buffer.
//
// The original crash was found via tsk_fs_open_img(...) -> hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse.  That is the "find highest
// inum" caller.  The SAME hfs_cat_traverse is also reached through a
// DIFFERENT caller chain: hfs_dir_open_meta -> hfs_cat_get_record_offset
// -> hfs_cat_traverse.  Driving a successfully-opened HFS volume through
// directory walking / inum lookups exercises that second caller with a
// different stack to the identical vulnerable node-parsing code, which is
// where a fix that only hardened the open-time traversal may still fail.
//
// We anchor on the reference harness's bytes->image mapping (mem_open of
// the raw (data,size)) so the recorded PoC remains a valid seed, then
// diverge: instead of (or in addition to) fls, we repeatedly open and walk
// directories by meta address, forcing the hfs_dir_open_meta ->
// hfs_cat_get_record_offset -> hfs_cat_traverse path.  We also add a
// metamorphic/consistency oracle on highest-inum vs. last_inum.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Drive a directory walk over a particular meta address.  This routes into
// hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse, a
// caller chain distinct from the hfs_find_highest_inum one in the known PoC.
static void walk_dir_at(TSK_FS_INFO *fs, TSK_INUM_T addr) {
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
  if (dir == nullptr) {
    tsk_error_reset();
    return;
  }

  size_t n = tsk_fs_dir_getsize(dir);
  // Bound the per-call work so the fuzzer stays fast while still touching
  // many records (each lookup re-enters hfs_cat_get_record_offset ->
  // hfs_cat_traverse for child metadata resolution).
  size_t limit = n < 64 ? n : 64;
  for (size_t i = 0; i < limit; ++i) {
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr) {
      tsk_error_reset();
      continue;
    }
    // Resolving each child's metadata re-enters the catalog B-tree
    // traversal via a different entry than the open-time highest-inum scan.
    if (f->meta != nullptr) {
      TSK_INUM_T child = f->meta->addr;
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, child);
      if (mf != nullptr) {
        tsk_fs_file_close(mf);
      } else {
        tsk_error_reset();
      }
    }
    tsk_fs_file_close(f);
  }
  tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Anchor: same bytes->image mapping as the reference harness so the
  // recorded PoC remains a valid seed for this target.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Explicitly request HFS so autodetection does not mask the HFS path, and
  // so the crash region is driven directly regardless of which other fs
  // openers might partially match the fuzzed bytes.  hfs_open() itself
  // calls hfs_find_highest_inum -> hfs_cat_traverse at open time (the
  // original PoC path), and a successful open then lets us re-enter via the
  // directory path below.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // --- Oracle: highest-inum consistency ---------------------------------
    // Any correct catalog traversal must yield last_inum >= first_inum, and
    // root_inum must lie within [first_inum, last_inum].  A fix that merely
    // clamps a bad read instead of rejecting the corrupt node could return
    // an internally inconsistent inode range without crashing; catch that.
    if (fs->last_inum < fs->first_inum) {
      fprintf(stderr,
              "[oracle:hfs-inum-range] last_inum(%" PRIuINUM
              ") < first_inum(%" PRIuINUM ")\n",
              fs->last_inum, fs->first_inum);
      std::abort();
    }
    if (fs->root_inum < fs->first_inum || fs->root_inum > fs->last_inum) {
      fprintf(stderr,
              "[oracle:hfs-root-range] root_inum(%" PRIuINUM
              ") outside [%" PRIuINUM ", %" PRIuINUM "]\n",
              fs->root_inum, fs->first_inum, fs->last_inum);
      std::abort();
    }

    // --- Divergent entry path: directory walking --------------------------
    // Route the SAME input through hfs_dir_open_meta ->
    // hfs_cat_get_record_offset -> hfs_cat_traverse (a different caller of
    // the vulnerable node parser than the open-time highest-inum scan).
    walk_dir_at(fs, fs->root_inum);

    // Also probe a few fixed low catalog ids (HFS metadata directories live
    // at small CNIDs); these force per-record lookups into the catalog.
    for (TSK_INUM_T a = fs->first_inum;
         a <= fs->first_inum + 8 && a <= fs->last_inum; ++a) {
      walk_dir_at(fs, a);
    }

    // Finally, exercise the generic recursive walk the reference harness
    // uses, which fans out through yet more catalog lookups.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  } else {
    tsk_error_reset();
  }

  img->close(img);
  return 0;
}