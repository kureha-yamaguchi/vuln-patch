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

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Sibling-bug harness for the heap-buffer-overflow in hfs_cat_traverse
// (tsk/fs/hfs.c:839). The root cause: hfs_cat_traverse allocates a node
// buffer of size `nodesize` (from catalog_header.nodesize) and then walks
// through B-tree records within that buffer, trusting on-disk offsets and
// record counts that may index past the allocated `nodesize` bytes.
//
// The crash was reached via:
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open
//     -> hfs_find_highest_inum -> hfs_cat_traverse
//
// No existing fuzz target reaches hfs_cat_traverse, so we open an HFS image
// directly from the fuzz input (anchoring the exact byte-to-API mapping used
// by the reference harness: mem_open(data,size) then tsk_fs_open_img) and
// then also EXPLORE sibling call paths into hfs_cat_traverse:
//   - hfs_dir_open_meta (via tsk_fs_dir_open_meta / fls)
//   - hfs_cat_get_record_offset (via metadata lookups / path2inum /
//     file_open_meta) which also drives record-offset traversal.
//
// Each path exercises the same under-validated node/record traversal that
// is the root cause, so any of them failing the same way is a sibling bug.

static void explore_fs(TSK_FS_INFO *fs, const uint8_t *data, size_t size) {
  if (fs == nullptr)
    return;

  // Path 1 (anchor-ish): recursive directory listing starting from root.
  // This drives hfs_dir_open_meta -> hfs_cat_traverse for many CNIDs.
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  // Path 2: directly open the root directory metadata, which also walks the
  // catalog B-tree through hfs_dir_open_meta -> hfs_cat_traverse.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    // Cap iteration to avoid timeouts while still touching record parsing.
    if (n > 4096)
      n = 4096;
    for (size_t i = 0; i < n; ++i) {
      TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }
    tsk_fs_dir_close(dir);
  }

  // Path 3: look up metadata for a range of inode numbers derived from the
  // fuzz input. hfs_dir_open_meta / hfs_cat_get_record_offset will traverse
  // the catalog B-tree for each, exercising hfs_cat_get_record_offset ->
  // hfs_cat_traverse record-offset handling.
  TSK_INUM_T base = fs->first_inum;
  // Derive a few candidate inums from the raw bytes so mutation can steer us.
  for (int k = 0; k < 8; ++k) {
    TSK_INUM_T target = base + (TSK_INUM_T)k;
    if (size >= (size_t)(4 * (k + 1))) {
      uint32_t v = (uint32_t)data[4 * k] |
                   ((uint32_t)data[4 * k + 1] << 8) |
                   ((uint32_t)data[4 * k + 2] << 16) |
                   ((uint32_t)data[4 * k + 3] << 24);
      target = fs->first_inum + (v % 0x20000u);
    }
    if (target < fs->first_inum || target > fs->last_inum)
      continue;

    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, target);
    if (file != nullptr) {
      // Touch attributes, which can require further catalog traversal.
      int acnt = tsk_fs_file_attr_getsize(file);
      for (int a = 0; a < acnt; ++a) {
        (void)tsk_fs_file_attr_get_idx(file, a);
      }
      tsk_fs_file_close(file);
    }

    // Also drive a dir-meta open on the candidate (hits hfs_dir_open_meta
    // -> hfs_cat_traverse directly).
    TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, target);
    if (d2 != nullptr)
      tsk_fs_dir_close(d2);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary anchor: open as HFS explicitly (same bytes->image mapping as the
  // reference harness, but forcing the HFS opener so we land in hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse without relying on autodetect).
  TSK_FS_INFO *fs_hfs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs_hfs != nullptr) {
    explore_fs(fs_hfs, data, size);
    fs_hfs->close(fs_hfs);
  }

  // Sibling path: autodetect open (mirrors the reference harness when FSTYPE
  // is DETECT) — exercises the same openers, including HFS, via a different
  // entry decision in tsk_fs_open_img_decrypt.
  TSK_FS_INFO *fs_auto =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs_auto != nullptr) {
    explore_fs(fs_auto, data, size);
    fs_auto->close(fs_auto);
  }

  img->close(img);
  return 0;
}