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

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): hfs_cat_traverse allocates a node
// buffer of size `nodesize` (hfs->catalog_header.nodesize, attacker
// controlled via the on-disk catalog header), reads a node into it, and then
// walks records whose offsets live at the TAIL of the node
// (node[nodesize - (rec+1)*2]) and whose payloads live at arbitrary offsets
// INSIDE the node. The code trusts num_rec and the per-record offsets against
// `nodesize`, but the actual buffer it dereferences (`node`) is only
// `nodesize` bytes AND the record/key lengths read out of the node are never
// validated to stay inside `node` before the key bytes are touched. Any path
// that reaches hfs_cat_traverse with a malformed catalog B-tree node can read
// past the end of the heap `node` buffer.
//
// The ALREADY-FOUND crash walks:
//   tsk_fs_open_img -> hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
// i.e. the auto-detect / "find highest inum" index-node descent.
//
// This harness instead reaches hfs_cat_traverse through a DIFFERENT entry
// path with the SAME input shape: after opening the HFS filesystem, it drives
// directory / catalog lookups (tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
// hfs_cat_get_record_offset -> hfs_cat_traverse) and metadata opens
// (tsk_fs_file_open_meta) across a range of inode numbers. These descend the
// catalog B-tree for a *key search* rather than the highest-inum scan, so the
// innermost fault, when it recurs, is reached along a stack the earlier
// harness never walked. It also exercises hfs_dir_open_meta,
// hfs_cat_get_record_offset, path2inum, attribute walking and dir iteration,
// all of which are uncovered today.
//
// To keep the recorded PoC a valid seed we map (data, size) to the image
// exactly as the reference harness does: mem_open(data, size), open with the
// HFS detect type at offset 0.
//
// We also add a metamorphic oracle around the catalog descent: the inum range
// the filesystem advertises (first_inum..last_inum, last derived from
// hfs_find_highest_inum) must be internally consistent. If last_inum <
// first_inum the library computed a bogus bound (a classic symptom of a
// catalog header whose nodesize/rootNode fields were trusted without being
// reconciled with the actual B-tree extent) -- no sanitizer flags that.

#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_HFS_DETECT
#endif

static void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T addr, int depth) {
  if (depth > 2)
    return;

  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
  if (dir == nullptr)
    return;

  size_t n = tsk_fs_dir_getsize(dir);
  if (n > 256)
    n = 256;  // bound work per input

  for (size_t i = 0; i < n; ++i) {
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr)
      continue;

    // Walk this file's attributes -- drives the catalog attribute path.
    if (f->meta != nullptr) {
      int acount = tsk_fs_file_attr_getsize(f);
      if (acount > 0) {
        if (acount > 32)
          acount = 32;
        for (int a = 0; a < acount; ++a) {
          const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(f, a);
          (void)attr;
        }
      }

      // Recurse into subdirectories to drive more catalog descents, which
      // means more hfs_cat_get_record_offset -> hfs_cat_traverse calls on
      // key searches rather than the highest-inum scan.
      if (f->name != nullptr &&
          f->meta->type == TSK_FS_META_TYPE_DIR &&
          f->meta->addr != addr) {
        TSK_INUM_T child = f->meta->addr;
        tsk_fs_file_close(f);
        explore_dir(fs, child, depth + 1);
        continue;
      }
    }

    tsk_fs_file_close(f);
  }

  tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) Carve input exactly like the reference harness: the whole buffer IS
  //    the image. This keeps the recorded PoC a valid seed.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // 2) Open the HFS filesystem. This necessarily runs hfs_open, which calls
  //    hfs_find_highest_inum -> hfs_cat_traverse (the original path). On a
  //    FIXED build this returns a valid fs and the rest of the harness runs;
  //    on a vulnerable build the PoC still crashes here first (expected for
  //    the seed), but mutations that get past open exercise the new paths.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // 3) Metamorphic / consistency oracle on the advertised inum range.
  //    hfs_find_highest_inum populated last_inum; first_inum and root_inum
  //    are set from the catalog. For ANY correct implementation the valid
  //    inode range must be non-empty and root/first must sit inside it.
  {
    TSK_INUM_T first = fs->first_inum;
    TSK_INUM_T last = fs->last_inum;
    TSK_INUM_T root = fs->root_inum;

    if (last < first) {
      fprintf(stderr,
              "[oracle:hfs-inum-range] last_inum (%" PRIuINUM
              ") < first_inum (%" PRIuINUM ")\n",
              last, first);
      std::abort();
    }
    if (root != 0 && (root < first || root > last)) {
      fprintf(stderr,
              "[oracle:hfs-root-inum] root_inum (%" PRIuINUM
              ") outside [%" PRIuINUM ", %" PRIuINUM "]\n",
              root, first, last);
      std::abort();
    }
  }

  // 4) EXPLORE: drive the catalog B-tree through the *key-search* entry path
  //    (dir_open_meta / file_open_meta), which descends via
  //    hfs_cat_get_record_offset -> hfs_cat_traverse -- a different stack
  //    into the same root-cause region than the highest-inum scan.

  // 4a) Path-based lookup: exercises tsk_fs_path2inum -> hfs catalog descent.
  {
    TSK_INUM_T result = 0;
    (void)tsk_fs_path2inum(fs, "/", &result, nullptr);
  }

  // 4b) Open metadata for a spread of inode numbers around the advertised
  //     range, each of which performs a fresh catalog B-tree key search.
  {
    TSK_INUM_T candidates[8];
    size_t ncand = 0;
    candidates[ncand++] = fs->root_inum;
    candidates[ncand++] = fs->first_inum;
    candidates[ncand++] = fs->last_inum;
    if (fs->last_inum > fs->first_inum)
      candidates[ncand++] = fs->first_inum +
                            (fs->last_inum - fs->first_inum) / 2;
    // A couple of attacker-biased inode numbers taken from the input tail,
    // so mutations can steer which catalog nodes get descended.
    if (size >= 8) {
      TSK_INUM_T a = 0, b = 0;
      memcpy(&a, data + size - 8, 4);
      memcpy(&b, data + size - 4, 4);
      candidates[ncand++] = a;
      candidates[ncand++] = b;
    }

    for (size_t i = 0; i < ncand; ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, candidates[i]);
      if (f != nullptr) {
        int acount = tsk_fs_file_attr_getsize(f);
        if (acount > 32)
          acount = 32;
        for (int a = 0; a < acount; ++a)
          (void)tsk_fs_file_attr_get_idx(f, a);
        tsk_fs_file_close(f);
      }
    }
  }

  // 4c) Recursive directory descent -> many hfs_dir_open_meta /
  //     hfs_cat_get_record_offset -> hfs_cat_traverse key searches.
  explore_dir(fs, fs->root_inum, 0);

  fs->close(fs);
  img->close(img);
  return 0;
}