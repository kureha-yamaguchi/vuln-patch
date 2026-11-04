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

// Variant-analysis harness for the hfs_cat_traverse heap-buffer-overflow.
//
// Root cause: hfs_cat_traverse() allocates a node buffer sized by the
// catalog header's nodesize field, then reads records whose offsets are
// taken from inside that node.  The record-offset / key-length logic trusts
// on-disk fields (num_rec, record offsets, key length) and reads bytes out
// of the fixed-size `node` buffer without bounding them against the actual
// buffer end.  The original PoC reached this via hfs_find_highest_inum()
// during hfs_open().
//
// This harness does NOT re-walk the original call path (hfs_open ->
// hfs_find_highest_inum).  Instead, once the HFS volume is open, it drives
// the SAME parsed on-disk state through a DIFFERENT entry point into
// hfs_cat_traverse: directory traversal via tsk_fs_dir_open_meta /
// hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse, and
// name->inum resolution via tsk_fs_path2inum, which also walks the catalog
// B-tree.  These reach the same vulnerable buffer-handling code along a
// different stack than the one this set already covered.
//
// It also adds a metamorphic oracle around tsk_fs_path2inum: the lookup of
// the root path "/" must resolve to fs->root_inum for any correct HFS
// implementation; if it resolves to something else (while reporting
// success) the catalog traversal produced an inconsistent result and we
// flag it where no sanitizer would.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Walk a directory recursively through hfs_dir_open_meta, which routes into
// hfs_cat_get_record_offset -> hfs_cat_traverse.  Bounded depth/fanout so
// we don't spin forever on self-referential corrupt catalogs.
static void walk_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth) {
  if (depth > 6)
    return;

  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
  if (dir == nullptr)
    return;

  size_t n = tsk_fs_dir_getsize(dir);
  if (n > 256)
    n = 256;

  for (size_t i = 0; i < n; ++i) {
    TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
    if (f == nullptr)
      continue;

    if (f->name != nullptr && f->name->meta_addr != 0 &&
        f->name->meta_addr != inum &&
        (f->name->flags & TSK_FS_NAME_FLAG_ALLOC) &&
        f->name->type == TSK_FS_NAME_TYPE_DIR) {
      // Avoid the "." and ".." self/parent cycle.
      const char *nm = f->name->name;
      if (!(nm != nullptr &&
            (strcmp(nm, ".") == 0 || strcmp(nm, "..") == 0))) {
        walk_dir(fs, f->name->meta_addr, depth + 1);
      }
    }
    tsk_fs_file_close(f);
  }

  tsk_fs_dir_close(dir);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->API mapping intact so the recorded
  // PoC remains a valid seed: the whole buffer is the raw disk image.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open specifically as HFS (the region under analysis).  Using the
  // explicit HFS type rather than DETECT keeps us on hfs_open and avoids
  // spending the budget probing other filesystem openers.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // ---- Sibling entry point #1: directory metadata traversal.
  // hfs_dir_open_meta -> hfs_cat_get_record_offset -> hfs_cat_traverse.
  // This reaches the same node-buffer handling code along a different stack
  // than hfs_find_highest_inum did.
  walk_dir(fs, fs->root_inum, 0);

  // ---- Sibling entry point #2: path -> inum resolution.
  // tsk_fs_path2inum also drives the catalog B-tree walk.
  {
    TSK_INUM_T result = 0;
    int8_t rc = tsk_fs_path2inum(fs, "/", &result, nullptr);

    // Metamorphic / consistency oracle: resolving the root path must yield
    // the root inode for any correct implementation.  rc == 0 means "found".
    if (rc == 0 && result != fs->root_inum) {
      fprintf(stderr,
              "[oracle:hfs_root_path2inum] path2inum(\"/\") resolved to "
              "%" PRIuINUM " but fs->root_inum is %" PRIuINUM "\n",
              result, fs->root_inum);
      std::abort();
    }
  }

  // ---- Sibling entry point #3: a deeper/arbitrary path, fuzz-controlled.
  // Carve a path string from the input tail so mutations explore different
  // key lengths / record offsets flowing through hfs_cat_get_record_offset.
  if (size > 1) {
    size_t plen = size;
    if (plen > 512)
      plen = 512;
    char *path = (char *)malloc(plen + 2);
    if (path != nullptr) {
      path[0] = '/';
      size_t j = 1;
      for (size_t i = 0; i < plen && j < plen + 1; ++i) {
        unsigned char c = data[i];
        // Keep it a plausible path: printable, no embedded NUL.
        if (c == 0)
          c = '_';
        path[j++] = (char)c;
      }
      path[j] = '\0';

      TSK_INUM_T result2 = 0;
      tsk_fs_path2inum(fs, path, &result2, nullptr);
      free(path);
    }
  }

  // ---- Sibling entry point #4: open the resolved metadata directly, which
  // for directories also exercises hfs_dir_open_meta on a fuzz-chosen inum.
  if (size >= 4) {
    TSK_INUM_T target =
        (TSK_INUM_T)data[0] | ((TSK_INUM_T)data[1] << 8) |
        ((TSK_INUM_T)data[2] << 16) | ((TSK_INUM_T)data[3] << 24);
    if (target >= fs->first_inum && target <= fs->last_inum) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, target);
      if (f != nullptr)
        tsk_fs_file_close(f);
    }
  }

  fs->close(fs);
  img->close(img);
  return 0;
}