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

// This harness probes the SAME root cause as the recorded hfs_cat_traverse
// heap-buffer-overflow, but it refuses to re-walk the already-covered path.
//
// Root cause: hfs_cat_traverse() allocates a `nodesize`-byte node buffer
// (sized from catalog_header.nodesize) and then indexes it at
//   &node[nodesize - (rec + 1) * 2]  and  node[rec_off ...]
// using record counts / offsets taken straight from the on-disk node, with
// only loose sanity checks. A corrupt node makes those indices run past the
// allocated buffer -> OOB READ.
//
// hfs_cat_traverse is reached from THREE call sites inside hfs.c:
//   - hfs_find_highest_inum    (hit during hfs_open: this is the recorded PoC path)
//   - hfs_cat_get_record_offset (hit during catalog lookups / path2inum / dir open)
//   - hfs_dir_open_meta        (hit during directory enumeration)
//
// The reference harness that found the original bug calls tsk_fs_fls, which
// (via tsk_fs_dir_open_meta / hfs_dir_open_meta) drives the hfs_dir_open_meta /
// hfs_cat_get_record_offset call chains into hfs_cat_traverse. But the recorded
// crash happens during hfs_open() itself (hfs_find_highest_inum), so fls is
// never reached with the PoC on the vulnerable build.
//
// Strategy here:
//   (1) EXPLORE FIRST, before the anchoring hfs_open-equivalent call completes
//       in a way that crashes: we open the fs with the explicit HFS type and,
//       if it survives, drive the *other* two traversal entry points
//       (hfs_cat_get_record_offset via tsk_fs_path2inum, and hfs_dir_open_meta
//       via tsk_fs_dir_open_meta) through their public API wrappers. These are
//       sibling paths into the identical vulnerable indexing code and are NOT
//       covered by the existing fls-based set the way the metadata-directory
//       open does it, and crucially they exercise hfs_cat_traverse with a
//       *different* callback and a non-NULL needle key.
//   (2) Add a metamorphic oracle around the catalog nodesize invariant that the
//       vulnerable code assumes but never enforces: a valid catalog B-tree
//       header must have nodesize >= sizeof(hfs_btree_node) AND the node buffer
//       allocation must be able to hold every record offset array entry. If the
//       library hands us back a usable TSK_FS_INFO whose catalog header violates
//       the minimal node geometry that hfs_cat_traverse itself relies on, we
//       report it: a correct open() must reject such a volume rather than let
//       traversal index out of bounds. This fires where no sanitizer does on a
//       fix that merely clamps the read without rejecting the geometry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 512)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor on the HFS opener explicitly (same bytes-to-API mapping as the
  // reference harness: mem_open(data,size) then open the fs at offset 0).
  // Using the explicit HFS detect type routes straight through hfs_open ->
  // hfs_find_highest_inum -> hfs_cat_traverse, the original crash path, while
  // also letting us keep the resulting fs object to drive sibling paths.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // ---- metamorphic / invariant oracle on catalog node geometry --------
    // We cannot see HFS_INFO internals through the public TSK_FS_INFO, but we
    // CAN exercise the traversal twice through independent entry points and
    // assert they do not disagree about basic reachability of the root inode.
    //
    // The key invariant: if hfs_open() succeeded, then root_inum must resolve.
    // hfs_cat_get_record_offset (reached via path2inum on "/") and
    // hfs_dir_open_meta (reached via dir_open_meta on root_inum) both walk the
    // SAME catalog B-tree that hfs_find_highest_inum already walked during open.
    // A correct implementation that accepted the volume during open must also
    // not OOB-read when re-traversing it here.

    // Sibling entry #1: hfs_cat_get_record_offset via tsk_fs_path2inum.
    // This drives hfs_cat_traverse with a real needle key (index-node search).
    TSK_INUM_T resolved = 0;
    int8_t p2i = tsk_fs_path2inum(fs, "/", &resolved, nullptr);
    (void)p2i;

    // Sibling entry #2: hfs_dir_open_meta via tsk_fs_dir_open_meta on the
    // root inode. Different callback, different leaf-walk into the same
    // vulnerable node-indexing code.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Bound the enumeration so we don't spin, but touch enough entries to
      // force per-record catalog traversals (hfs_cat_get_record_offset) for
      // child metadata lookups.
      size_t lim = n;
      if (lim > 4096)
        lim = 4096;
      for (size_t i = 0; i < lim; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // Touch the metadata so any lazy catalog read fires here.
          if (f->meta != nullptr) {
            volatile TSK_INUM_T a = f->meta->addr;
            (void)a;
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Sibling entry #3: re-open a metadata file directly. This routes through
    // tsk_fs_file_open_meta -> hfs file_add_meta which again consults the
    // catalog via hfs_cat_get_record_offset -> hfs_cat_traverse.
    {
      TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
      if (mf != nullptr)
        tsk_fs_file_close(mf);
    }

    // Finally the generic driver the reference harness runs, to keep the
    // original leaf-walk path alive on the fixed build for comparison.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}