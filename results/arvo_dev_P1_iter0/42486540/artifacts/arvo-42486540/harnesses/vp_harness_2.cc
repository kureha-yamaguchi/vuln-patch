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

// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// Root cause: hfs_cat_traverse() allocates a buffer of `nodesize` bytes
// (catalog_header.nodesize, attacker-controlled via the superblock) and then
// reads/indexes node records inside it. Record offsets, key lengths, and the
// walked node indices are all derived from on-disk, attacker-controlled fields
// that are only partially sanity-checked against `nodesize`/`totalNodes`.
// When those checks are insufficient, reads walk past the end of the
// `node` allocation -> heap-buffer-overflow READ.
//
// The original PoC reached hfs_cat_traverse through:
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
//     -> hfs_find_highest_inum -> hfs_cat_traverse
//
// This harness keeps the reference harness's exact bytes-to-API mapping
// (the fuzz bytes become the raw image via mem_open, no re-encoding), which
// keeps the recorded PoC a valid seed. It then EXPLORES around the anchor by:
//   * forcing the dedicated HFS open path (hfs_open directly through the
//     HFS_DETECT ftype), not just generic autodetect, and
//   * driving the opened filesystem through a *different* traversal that
//     re-enters hfs_cat_traverse via hfs_dir_open_meta / directory walks,
//     exercising the same node-walking logic along a path the fix may not
//     have hardened.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Exercise the catalog-node walking logic (hfs_cat_traverse) through
// additional directory / metadata paths once the fs is open.
static void explore_fs(TSK_FS_INFO *fs) {
  if (fs == nullptr)
    return;

  // Path 1: directory walk from the root inode. For HFS this drives
  // hfs_dir_open_meta -> hfs_cat_traverse (a different caller than the
  // hfs_find_highest_inum path that the original PoC hit).
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  // Path 2: open the root directory metadata directly, which also goes
  // through the catalog B-tree traversal and the record-offset lookups
  // (hfs_cat_get_record_offset -> hfs_cat_traverse).
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    // Cap iteration so we do not spin forever on corrupt sizes.
    if (n > 4096)
      n = 4096;
    for (size_t i = 0; i < n; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }

  // Path 3: open a couple of metadata entries by inode number. On HFS the
  // first/last-inode values come from hfs_find_highest_inum, which is the
  // very function that reached hfs_cat_traverse in the crash report.
  for (TSK_INUM_T inum = fs->first_inum;
       inum <= fs->last_inum && inum <= fs->first_inum + 8; ++inum) {
    TSK_FS_FILE *meta = tsk_fs_file_open_meta(fs, nullptr, inum);
    if (meta != nullptr)
      tsk_fs_file_close(meta);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping exactly: the fuzz
  // bytes ARE the disk image. This is what makes the recorded PoC a valid
  // seed for this harness.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: the dedicated HFS detect path. This is the direct route that the
  // PoC took (hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse). Using
  // the HFS-specific detect type forces hfs_open rather than relying on the
  // autodetect loop to pick HFS.
  {
    TSK_FS_INFO *fs =
        tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs != nullptr) {
      explore_fs(fs);
      fs->close(fs);
    }
  }

  // Also drive the generic autodetect path (as the reference harness does),
  // so mutations that no longer look like HFS but match another opener still
  // get exercised, and so the autodetect call sequence into hfs_open is
  // covered too.
  {
    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
      explore_fs(fs);
      fs->close(fs);
    }
  }

  img->close(img);
  return 0;
}