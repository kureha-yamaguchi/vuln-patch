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
//
// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// Root cause (from the crash report): hfs_cat_traverse() allocates a node
// buffer of size `nodesize` (= catalog_header.nodesize, attacker controlled)
// at hfs.c:731, then walks B-tree records whose offsets are read from WITHIN
// that buffer (node[nodesize - (rec+1)*2], and rec_off into node[...]). The
// per-record offsets, the key lengths, and the record counts are all taken
// from untrusted on-disk bytes and are only loosely sanity-checked
// (rec_off > nodesize, not >=; keylen not bounded against remaining space).
// The READ of size 1 at the fault is an index/leaf record walk running off
// the end of the `nodesize` allocation.
//
// The original PoC reaches this via tsk_fs_open_img(..., HFS) ->
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// To add NEW evidence we do NOT re-walk that exact stack as the primary
// probe. Instead we:
//   (1) open the HFS image via the detection path (TSK_FS_TYPE_DETECT),
//       which runs *every* fs opener and therefore exercises hfs_open along a
//       different caller context than the fixed-type path;
//   (2) if (and only if) an fs successfully opens, drive the SAME parsed
//       catalog B-tree through the *other* entry point into hfs_cat_traverse:
//       directory enumeration (tsk_fs_dir_open_meta -> hfs_dir_open_meta ->
//       hfs_cat_get_record_offset -> hfs_cat_traverse). This is the
//       "called by: hfs_cat_get_record_offset, hfs_dir_open_meta" edge, a
//       distinct route into the vulnerable function with a different innermost
//       stack than hfs_find_highest_inum.
//   (3) add tagged metamorphic/consistency oracles around directory listing
//       that fire where no sanitizer does (e.g. inconsistent reported sizes,
//       out-of-range child inums that would later index the catalog).
//
// The bytes-to-API mapping matches the reference harness exactly: the raw
// (data,size) buffer becomes the memory image via mem_open(), with no length
// prefix and no re-encoding, so the recorded PoC remains a valid seed.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

namespace {

// Walk a directory recursively but bounded, exercising the HFS catalog
// B-tree traversal through the directory entry path. We run our own bounded
// walk (rather than tsk_fs_fls) so we can interpose consistency oracles and
// cap the amount of recursion/work regardless of the fuzzed image.
void explore_dir(TSK_FS_INFO *fs, TSK_INUM_T inum, int depth,
                 unsigned long *budget) {
  if (depth > 6)
    return;
  if (*budget == 0)
    return;
  (*budget)--;

  // tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_get_record_offset
  //   -> hfs_cat_traverse : the OTHER way into the vulnerable function.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
  if (dir == nullptr)
    return;

  size_t n = tsk_fs_dir_getsize(dir);

  for (size_t i = 0; i < n; ++i) {
    if (*budget == 0)
      break;

    TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
    if (file == nullptr)
      continue;

    // Oracle: a directory entry's child inum must lie within the file
    // system's declared metadata range. If the catalog traversal produced
    // an entry whose addr is outside [first_inum, last_inum], the index /
    // record-offset handling in hfs_cat_traverse yielded garbage that
    // slipped past validation -- a silent sibling of the overflow.
    if (file->name != nullptr) {
      TSK_INUM_T child = file->name->meta_addr;
      if (child != 0 &&
          (child < fs->first_inum || child > fs->last_inum)) {
        fprintf(stderr,
                "[oracle:hfs-child-inum-oob] dir entry inum %" PRIuINUM
                " outside fs range [%" PRIuINUM ", %" PRIuINUM "]\n",
                child, fs->first_inum, fs->last_inum);
        std::abort();
      }

      // Recurse into subdirectories (skip "." and ".." to avoid loops).
      if (file->name->type == TSK_FS_NAME_TYPE_DIR &&
          file->name->name != nullptr &&
          strcmp(file->name->name, ".") != 0 &&
          strcmp(file->name->name, "..") != 0 &&
          child != 0 && child != inum &&
          child >= fs->first_inum && child <= fs->last_inum) {
        explore_dir(fs, child, depth + 1, budget);
      }
    }

    tsk_fs_file_close(file);
  }

  tsk_fs_dir_close(dir);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: the whole buffer is
  // the raw disk image. This keeps the recorded PoC a valid seed.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Entry path #1: autodetection. This runs hfs_open (and every other
  // opener) as part of the FS_OPENERS loop -- a DIFFERENT caller context for
  // hfs_open/hfs_find_highest_inum/hfs_cat_traverse than the fixed-type path
  // the original PoC used. Autodetect also opens each fs twice-worth of
  // parsing and tears successes down, stressing hfs_close on partially
  // constructed state.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  // Entry path #2 fallback: if autodetect gave up (ambiguous / none), try to
  // force the HFS opener directly so we still reach the catalog traversal.
  if (fs == nullptr) {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  }

  if (fs != nullptr) {
    // Sanity oracle on the opened fs: an inum range that is inverted or
    // whose root is outside the declared range means hfs_open accepted a
    // volume header / catalog whose bounds are self-contradictory -- the
    // same class of unvalidated on-disk sizing that feeds the overflow.
    if (fs->last_inum < fs->first_inum) {
      fprintf(stderr,
              "[oracle:hfs-inum-range-inverted] last_inum %" PRIuINUM
              " < first_inum %" PRIuINUM "\n",
              fs->last_inum, fs->first_inum);
      std::abort();
    }
    if (fs->root_inum != 0 &&
        (fs->root_inum < fs->first_inum || fs->root_inum > fs->last_inum)) {
      fprintf(stderr,
              "[oracle:hfs-root-inum-oob] root_inum %" PRIuINUM
              " outside [%" PRIuINUM ", %" PRIuINUM "]\n",
              fs->root_inum, fs->first_inum, fs->last_inum);
      std::abort();
    }

    // Drive the SAME parsed catalog B-tree through the directory-enumeration
    // route into hfs_cat_traverse (distinct innermost stack from the
    // hfs_find_highest_inum route the original crash took).
    unsigned long budget = 4096;
    explore_dir(fs, fs->root_inum, 0, &budget);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}