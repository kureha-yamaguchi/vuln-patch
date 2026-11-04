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

// Root-cause probe for the heap-buffer-overflow in hfs_cat_traverse
// (tsk/fs/hfs.c:839).  The faulting read happens while walking the HFS+
// catalog B-tree: hfs_cat_traverse() allocates a buffer of `nodesize`
// (catalog_header.nodesize) bytes, reads one node into it, and then indexes
// into that buffer using record offsets/key lengths derived from fields
// *inside* the node.  When those in-node values (num_rec, per-record offsets,
// key lengths) are inconsistent with the allocated nodesize, the code reads
// past the end of the single `node` allocation.
//
// The root cause: hfs_cat_traverse trusts attacker-controlled B-tree node
// contents to stay within the node buffer.  Any path that drives the HFS+
// opener to walk the catalog btree (hfs_find_highest_inum during hfs_open,
// and later hfs_dir_open_meta / hfs_cat_get_record_offset during directory
// and path resolution) can trip the same assumption.
//
// Strategy:
//   * ANCHOR: feed (data, size) to the image exactly as the reference harness
//     does (mem_open + tsk_fs_open_img), so the recorded PoC remains valid.
//     hfs_open() itself calls hfs_find_highest_inum() -> hfs_cat_traverse(),
//     which is the exact crashing call chain, so merely opening reaches it.
//   * EXPLORE: if the fs opens, drive the SAME parsed HFS+ state through the
//     *other* callers of hfs_cat_traverse that the reference harness touches
//     only indirectly: hfs_dir_open_meta (via tsk_fs_dir_open_meta) and
//     path2inum (via hfs_cat_get_record_offset), as well as explicit
//     directory walks over a range of inode numbers.  These exercise catalog
//     B-tree traversal along code paths the first-open traversal may not.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 512)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: open explicitly as HFS. This is the direct route into
  // tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum ->
  // hfs_cat_traverse, matching the recorded crash stack precisely.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  // Fallback to generic autodetection if the explicit HFS type did not take;
  // this keeps the harness useful for mutated inputs that drift away from a
  // clean HFS signature while still potentially re-entering hfs_open during
  // the detection sweep.
  if (fs == nullptr) {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  }

  if (fs != nullptr) {
    // EXPLORE 1: open the root directory's metadata. This routes through
    // hfs_dir_open_meta -> hfs_cat_traverse / hfs_cat_get_record_offset,
    // a catalog-btree walk distinct from the highest-inum scan done at open.
    {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        // Bound iteration so we always terminate even on hostile inputs.
        if (n > 4096)
          n = 4096;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    }

    // EXPLORE 2: resolve a path. tsk_fs_path2inum drives catalog lookups
    // through hfs_cat_get_record_offset -> hfs_cat_traverse, another sibling
    // entry into the same traversal code with attacker-shaped node contents.
    {
      // Build a NUL-terminated path fragment from the tail of the input so
      // mutations can steer the lookup key. Keep it short and simple.
      char path[64];
      size_t take = size > 32 ? 32 : size;
      size_t j = 0;
      path[j++] = '/';
      for (size_t i = 0; i < take && j + 1 < sizeof(path); ++i) {
        uint8_t c = data[i];
        // Restrict to filename-ish bytes; '/' allowed to walk subdirs.
        if (c == '/' || (c >= 0x20 && c < 0x7f))
          path[j++] = (char)c;
      }
      path[j] = '\0';

      TSK_INUM_T result = 0;
      tsk_fs_path2inum(fs, path, &result, nullptr);
    }

    // EXPLORE 3: open a few metadata entries directly, including boundary
    // inode numbers derived from hfs_find_highest_inum's result area. Each
    // open can trigger catalog btree traversal for that CNID.
    {
      TSK_INUM_T candidates[6];
      candidates[0] = fs->root_inum;
      candidates[1] = fs->first_inum;
      candidates[2] = fs->last_inum;
      candidates[3] = fs->root_inum + 1;
      // Pull two attacker-controlled inode numbers from the input.
      TSK_INUM_T a = 0, b = 0;
      for (size_t i = 0; i < 8 && i < size; ++i) {
        a = (a << 8) | data[i];
        b = (b << 8) | data[(size - 1) - i];
      }
      candidates[4] = a;
      candidates[5] = b;

      for (size_t k = 0; k < sizeof(candidates) / sizeof(candidates[0]); ++k) {
        TSK_INUM_T inum = candidates[k];
        // Keep requests within the declared inode range to avoid trivial
        // rejection, but still allow boundary probing.
        if (inum < fs->first_inum)
          continue;
        if (inum > fs->last_inum)
          continue;
        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
    }

    // EXPLORE 4: the original reference behaviour — a full recursive fls walk,
    // which repeatedly re-enters catalog traversal for every directory.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}