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

// Root-cause analysis harness for hfs_cat_traverse heap-buffer-overflow.
//
// The crash lives in hfs_cat_traverse (tsk/fs/hfs.c:839): it mallocs a buffer
// of 'nodesize' bytes (taken from catalog_header.nodesize at line 731) and then
// indexes into it with offsets derived from untrusted on-disk B-tree records
// (node[nodesize - (rec+1)*2], node[rec_off + ...], etc.) without fully
// validating those offsets against the actual buffer size. A corrupted HFS+
// catalog header / B-tree index node makes the reads walk off the malloc'd
// region.
//
// hfs_cat_traverse is reached from hfs_open -> hfs_find_highest_inum during
// filesystem open, and ALSO from hfs_dir_open_meta / hfs_cat_get_record_offset
// during directory/metadata lookups. The reference fls harness only drives the
// generic tsk_fs_open_img + tsk_fs_fls path. Here we:
//   (1) anchor on the exact PoC byte mapping: mem_open(data,size) + open as HFS
//       (this alone re-enters hfs_open -> hfs_find_highest_inum ->
//        hfs_cat_traverse, the recorded crash path);
//   (2) explore sibling call paths into hfs_cat_traverse that the fls harness
//       never exercises: direct directory-meta opens, per-inode metadata opens,
//       path2inum lookups and attribute walks -- all of which funnel into
//       hfs_cat_traverse / hfs_cat_get_record_offset with the SAME
//       unvalidated-nodesize assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: identical bytes-to-API mapping as the reference harness.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Carve one control byte from the TAIL of the input so that the leading
  // bytes (which shape the HFS superblock / catalog header the PoC relies on)
  // stay intact for the fuzzer's seeded PoC.
  uint8_t mode = (size > 0) ? data[size - 1] : 0;

  // Primary crash path: open as HFS. This drives
  //   hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
  // exactly as in the original crash report.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  // If the HFS-specific detect didn't take, also give the generic autodetect
  // path a chance (matches how the PoC might be routed through other openers),
  // but only when we didn't already get an HFS handle.
  if (fs == nullptr) {
    fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  }

  if (fs != nullptr) {
    // Sibling path 1: directory metadata open on the root directory.
    // hfs_dir_open_meta -> hfs_cat_traverse (via hfs_cat_get_record_offset),
    // a call the fls harness reaches only indirectly through recursion but which
    // we exercise directly, and also for arbitrary inum values below.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Cap iteration so we don't time out on huge/corrupt dirs.
      if (n > 4096) n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
        if (df != nullptr) {
          // Walk attributes -> may re-enter the catalog B-tree code.
          int na = tsk_fs_file_attr_getsize(df);
          if (na < 0) na = 0;
          if (na > 64) na = 64;
          for (int a = 0; a < na; ++a) {
            (void) tsk_fs_file_attr_get_idx(df, a);
          }
          tsk_fs_file_close(df);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Sibling path 2: per-inode metadata open across a range derived from the
    // fuzzed control byte. hfs's file_add_meta pulls from the catalog B-tree,
    // hitting hfs_cat_get_record_offset -> hfs_cat_traverse with CNID-driven
    // key lookups -- the SAME nodesize-sized buffer, indexed with on-disk
    // record offsets.
    {
      TSK_INUM_T base = fs->first_inum;
      // Spread probes using the control byte so mutation can reach many CNIDs.
      TSK_INUM_T span = (TSK_INUM_T)(mode) + 1;
      for (TSK_INUM_T k = 0; k < 16; ++k) {
        TSK_INUM_T inum = base + k * span;
        if (inum < fs->first_inum || inum > fs->last_inum)
          continue;
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, inum);
        if (mf != nullptr) {
          tsk_fs_file_close(mf);
        }
      }
    }

    // Sibling path 3: path-based lookup, another entry that resolves names
    // through the catalog B-tree (hfs_dir_open_meta chain).
    {
      TSK_INUM_T result = 0;
      (void) tsk_fs_path2inum(fs, "/", &result, nullptr);
    }

    // Sibling path 4: the generic recursive walk the reference harness did,
    // kept so the PoC's known-good traversal still exercises hfs_cat_traverse
    // repeatedly (re-entrant use of the same corrupted catalog).
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}