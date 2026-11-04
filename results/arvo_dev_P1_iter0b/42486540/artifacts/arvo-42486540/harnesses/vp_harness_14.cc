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
// ROOT CAUSE (as seen in the crash report): hfs_cat_traverse() allocates a
// buffer of `nodesize` bytes (catalog_header.nodesize) and then walks B-tree
// index/leaf records by reading 2-byte record offsets from the *tail* of that
// buffer and dereferencing into it.  The record offsets, record count and the
// node-descriptor fields all come from attacker-controlled on-disk structures;
// nothing cross-checks the record offsets against the actual allocated size
// before dereferencing.  The named crash enters via hfs_find_highest_inum()
// during hfs_open().
//
// The reference target reaches hfs_cat_traverse ONLY through hfs_find_highest_inum
// during tsk_fs_open_img().  That is the path already walked by this set.
// To add NEW evidence we keep the SAME input-to-API mapping (mem_open(data,size)
// then open HFS), but then drive the SAME parsed filesystem state through a
// DIFFERENT entry into hfs_cat_traverse: the *directory* traversal path
//   tsk_fs_dir_open_meta -> hfs_dir_open_meta -> hfs_cat_get_record_offset
//                        -> hfs_cat_traverse
// and the file-metadata path (tsk_fs_file_open_meta), neither of which the
// reference fls harness exercises with the open-time inum.  A fault reached
// through hfs_dir_open_meta / hfs_cat_get_record_offset is a sibling: same
// root cause (unchecked B-tree record offsets into the nodesize buffer), but
// a different innermost call stack than the hfs_find_highest_inum path.
//
// We also add a tagged oracle: if the catalog B-tree can be opened at all, the
// root directory inum must be addressable (open_meta over it must not read
// outside what the FS reports), and an index/leaf traversal that succeeds for
// the root inum should also succeed (or fail cleanly) for the FS-reported
// first/last inum.  A hard inconsistency there is reported as [oracle:...].

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: the raw buffer is the
  // disk image.  This keeps the recorded PoC a valid seed.
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Force the HFS opener directly (TSK_FS_TYPE_HFS_DETECT), so we drive the
  // same hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse region that the
  // crash report names, but without the full autodetect fan-out.  The PoC was
  // shaped for HFS, so this is the anchored path.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // At this point hfs_open already ran hfs_find_highest_inum -> hfs_cat_traverse
  // (the original crash path).  If we survived, the catalog B-tree parsed well
  // enough to finish open.  Now EXPLORE the OTHER entries into the same region.

  const TSK_INUM_T root   = fs->root_inum;
  const TSK_INUM_T first  = fs->first_inum;
  const TSK_INUM_T last   = fs->last_inum;

  // ---- Oracle: inum range sanity -----------------------------------------
  // Any correct FS open must report first_inum <= root_inum <= last_inum.
  // hfs_find_highest_inum computes last_inum via the very B-tree walk that
  // overflows; a fix that merely clamps the overflow but mis-sets last_inum
  // would be caught here where no sanitizer looks.
  if (!(first <= last)) {
    fprintf(stderr,
            "[oracle:hfs-inum-range] first_inum(%" PRIuINUM
            ") > last_inum(%" PRIuINUM ")\n",
            first, last);
    std::abort();
  }
  if (root != 0 && !(first <= root && root <= last)) {
    fprintf(stderr,
            "[oracle:hfs-root-inum] root_inum(%" PRIuINUM
            ") outside [first(%" PRIuINUM "), last(%" PRIuINUM ")]\n",
            root, first, last);
    std::abort();
  }

  // ---- Sibling entry 1: directory traversal via catalog B-tree -----------
  // tsk_fs_dir_open_meta(root) -> hfs_dir_open_meta -> hfs_cat_get_record_offset
  //   -> hfs_cat_traverse.  Different innermost stack than hfs_find_highest_inum,
  //   same unchecked-record-offset root cause.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Touch a bounded number of entries; getting each entry re-enters the
      // catalog metadata machinery.
      size_t limit = n < 64 ? n : 64;
      for (size_t i = 0; i < limit; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
  }

  // ---- Sibling entry 2: direct metadata lookup for FS-reported inums ------
  // tsk_fs_file_open_meta drives hfs_inode_lookup -> hfs_cat_get_record_offset
  //   -> hfs_cat_traverse for a specific CNID.  Exercise the boundary inums
  //   that hfs_find_highest_inum derived, plus a few fuzzer-chosen ones so
  //   mutation can steer the B-tree record offsets.
  {
    TSK_INUM_T probes[6];
    unsigned np = 0;
    probes[np++] = root;
    probes[np++] = first;
    probes[np++] = last;
    // Derive up to three extra inums from the input tail so mutations vary
    // which catalog records are hit.
    if (size >= 8) {
      TSK_INUM_T a = 0, b = 0, c = 0;
      for (int k = 0; k < 4; ++k) {
        a = (a << 8) | data[(size - 1) - k];
        b = (b << 8) | data[(size / 2 + k) % size];
        c = (c << 8) | data[(k * 7) % size];
      }
      // Clamp into reported range to stay within "plausible" lookups while
      // still driving the record-offset walk.
      if (last >= first && (last - first) > 0) {
        probes[np++] = first + (a % (last - first + 1));
        probes[np++] = first + (b % (last - first + 1));
        probes[np++] = first + (c % (last - first + 1));
      }
    }

    for (unsigned i = 0; i < np; ++i) {
      TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, probes[i]);
      if (f != nullptr) {
        // Walking attributes re-enters the catalog/extents B-tree readers.
        int na = tsk_fs_file_attr_getsize(f);
        int alim = na < 16 ? na : 16;
        for (int ai = 0; ai < alim; ++ai) {
          (void) tsk_fs_file_attr_get_idx(f, ai);
        }
        tsk_fs_file_close(f);
      }
    }
  }

  // ---- Sibling entry 3: recursive directory walk (fls-like, but re-entered)
  // A recursive walk re-enters hfs_dir_open_meta for every subdirectory,
  // multiplying the number of distinct catalog-node reads from varied cur_node
  // values -- a broad sweep over the same unchecked offset logic.
  {
    tsk_fs_dir_walk(fs, root, TSK_FS_DIR_WALK_FLAG_RECURSE,
                    /*action=*/nullptr, /*ptr=*/nullptr);
  }

  fs->close(fs);
  img->close(img);
  return 0;
}