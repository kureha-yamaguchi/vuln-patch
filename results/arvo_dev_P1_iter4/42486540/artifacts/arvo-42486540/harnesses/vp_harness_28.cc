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

// H6: tsk_fs_open_img_decrypt autodetect loop.
//
// Anchor: feed the PoC bytes to mem_open/tsk_fs_open_img exactly as the
// reference harness does, but drive autodetection (TSK_FS_TYPE_DETECT) which
// blindly funnels every superficially-HFS image into hfs_open ->
// hfs_find_highest_inum -> hfs_cat_traverse, the crash site.
//
// Explore: after the anchored open, if a filesystem was detected we drive the
// same parsed state through additional catalog-traversal entry points
// (directory enumeration, metadata open, path lookup) that the fls reference
// harness drives differently -- opening new routes into the same region on the
// fixed build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: identical byte-to-API mapping as the reference harness, but via
  // the autodetect dispatcher so the HFS opener runs during autodetection.
  // On the vulnerable build this reaches hfs_cat_traverse and crashes here,
  // exactly as the recorded PoC does, before any exploration runs.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE #1: directory enumeration over the autodetected FS. This drives
    // the parsed catalog state through tsk_fs_dir_open_meta ->
    // hfs_dir_open_meta -> hfs_cat_traverse, a distinct consumer of the same
    // unvalidated record-offset / nodesize arithmetic (H3 overlap, reached
    // here via the autodetect gate instead of a fixed FSTYPE).
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Cap work so the fuzzer stays fast.
      if (n > 4096) n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
        if (df != nullptr) {
          // Touch metadata/attrs to force further catalog reads.
          if (df->meta != nullptr) {
            int na = tsk_fs_file_attr_getsize(df);
            if (na > 0) {
              int cap = na > 8 ? 8 : na;
              for (int a = 0; a < cap; ++a) {
                (void) tsk_fs_file_attr_get_idx(df, a);
              }
            }
          }
          tsk_fs_file_close(df);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // EXPLORE #2: metadata open of the root inode -- another path that walks
    // catalog nodes via the same traversal primitives.
    TSK_FS_FILE *rf = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (rf != nullptr) {
      tsk_fs_file_close(rf);
    }

    // EXPLORE #3: path lookup -- reaches hfs_cat_get_record_offset ->
    // hfs_cat_traverse, the other caller named in the root-cause statement
    // (H2), using the same record-offset arithmetic on a different code path.
    TSK_INUM_T result_inum = 0;
    (void) tsk_fs_path2inum(fs, "/", &result_inum, nullptr);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}