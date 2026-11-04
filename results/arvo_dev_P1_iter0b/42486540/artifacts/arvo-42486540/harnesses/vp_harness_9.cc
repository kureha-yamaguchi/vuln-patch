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

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// ---------------------------------------------------------------------------
// Root-cause summary
// ---------------------------------------------------------------------------
// hfs_cat_traverse() allocates `node` of size `nodesize` taken from
// catalog_header.nodesize, then reads/walks B-tree node records whose record
// offsets are read from *inside* the node buffer. The crash is a 1-byte READ
// past the end of that `node` heap buffer: the traversal trusts in-node
// offset/length fields without clamping them to `nodesize`.
//
// The ORIGINAL path into hfs_cat_traverse is via hfs_find_highest_inum() from
// hfs_open(). This harness deliberately AVOIDS re-walking that path as the sole
// behaviour. Instead it:
//
//   1) Opens the fs with explicit HFS type (so hfs_open still runs, keeping the
//      PoC a valid seed), then
//   2) Drives the SAME parsed HFS state through a DIFFERENT entry into
//      hfs_cat_traverse: directory metadata resolution (tsk_fs_dir_open_meta ->
//      hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse),
//      walking several inum values. This gives a different innermost stack to
//      the same root cause (record-offset mis-trust in cat traversal reached
//      via the catalog *lookup* path rather than the highest-inum scan).
//
//   3) Adds a tagged oracle: for any successfully opened directory, every
//      child entry's metadata address must fall within the filesystem's
//      declared inode range [first_inum, last_inum]. A correct catalog
//      traversal can never surface an inode number outside that range; if it
//      does, the catalog parser produced a nonsensical CNID (a symptom that
//      survives a fix which merely bounds-checks the buffer read but still
//      decodes garbage key data). No sanitizer checks this relation.
// ---------------------------------------------------------------------------

static void check_dir_inum_range(TSK_FS_INFO *fs, TSK_INUM_T addr) {
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
  if (dir == nullptr) {
    tsk_error_reset();
    return;
  }

  size_t n = tsk_fs_dir_getsize(dir);
  for (size_t i = 0; i < n; ++i) {
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr) {
      tsk_error_reset();
      continue;
    }

    if (f->name != nullptr) {
      TSK_INUM_T meta_addr = f->name->meta_addr;
      // Oracle: a child reported by a catalog directory walk must have an
      // inode number within the filesystem's declared range. HFS unused slots
      // legitimately report meta_addr == 0, so only flag strictly-nonzero
      // values that escape the range.
      if (meta_addr != 0 &&
          (meta_addr < fs->first_inum || meta_addr > fs->last_inum)) {
        fprintf(stderr,
                "[oracle:hfs_dir_inum_range] child inum %" PRIuINUM
                " outside fs range [%" PRIuINUM ", %" PRIuINUM
                "] in dir %" PRIuINUM "\n",
                meta_addr, fs->first_inum, fs->last_inum, addr);
        std::abort();
      }
    }

    tsk_fs_file_close(f);
  }

  tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: raw (data,size) -> image.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Explicit HFS type: still exercises hfs_open() (and thus the original
  // hfs_find_highest_inum -> hfs_cat_traverse path on the seed), but we then
  // diverge into the directory-lookup entry into the same catalog code.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // DIFFERENT entry into hfs_cat_traverse: directory metadata resolution.
    // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse,
    // giving a distinct innermost stack for the same root-cause region.

    // Root directory.
    check_dir_inum_range(fs, fs->root_inum);

    // Walk a spread of inum values across the declared range so the catalog
    // lookup path is exercised with many different keys (each performs its own
    // cat traversal with record-offset decoding).
    TSK_INUM_T lo = fs->first_inum;
    TSK_INUM_T hi = fs->last_inum;
    if (hi >= lo) {
      TSK_INUM_T span = hi - lo;
      const int kProbes = 24;
      for (int i = 0; i < kProbes; ++i) {
        TSK_INUM_T addr;
        if (span == 0)
          addr = lo;
        else
          addr = lo + (TSK_INUM_T)(((uint64_t)span * (uint64_t)i) / kProbes);
        check_dir_inum_range(fs, addr);
      }
    }

    // Also probe a handful of low fixed CNIDs that HFS uses for special
    // metadata directories (root=2, etc.), driving the same traversal again.
    const TSK_INUM_T fixed[] = {2, 3, 4, 5, 6, 15, 16, 18};
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); ++i) {
      check_dir_inum_range(fs, fixed[i]);
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}