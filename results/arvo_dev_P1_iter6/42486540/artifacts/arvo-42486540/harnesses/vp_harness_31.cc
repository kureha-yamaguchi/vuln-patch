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

// H3: Drive the PoC bytes straight through the anchor path
//   tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open ->
//   hfs_find_highest_inum -> hfs_cat_traverse
// using TSK_FS_TYPE_DETECT so autodetect reaches hfs_open with the
// same raw buffer the reference harness feeds.  This keeps the exact
// bytes-to-API mapping of the reference harness (mem_open(data,size),
// then tsk_fs_open_img(img, 0, ...)).  The new route is the directory
// enumeration / metadata walk driven AFTER the open succeeds, exercising
// hfs_dir_open_meta and the inum fallback arithmetic from
// hfs_find_highest_inum through public directory-walk entry points not
// used by the reference harness's tsk_fs_fls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  // Autodetect mode so hfs_open is reached (tsk_fs_open_img_decrypt
  // iterates every opener with test=1 on the same raw buffer), driving
  // hfs_find_highest_inum -> hfs_cat_traverse on the unvalidated
  // catalog B-tree header carried entirely in the fuzz bytes.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // EXPLORE: new route into the region through directory enumeration.
    // tsk_fs_dir_open_meta -> hfs_dir_open_meta re-enters
    // hfs_cat_traverse via a different traversal entry point that trusts
    // the same catalog header fields.  Walk a few inums around the root
    // and the highest-inum fallback so the B-tree walk is driven with
    // attacker-controlled node arithmetic.
    TSK_INUM_T root = fs->root_inum;
    TSK_INUM_T first = fs->first_inum;
    TSK_INUM_T last = fs->last_inum;

    const TSK_INUM_T targets[] = { root, first, last };
    for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); ++t) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, targets[t]);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        if (n > 4096)
          n = 4096;
        for (size_t i = 0; i < n; ++i) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
          if (f != nullptr) {
            tsk_fs_file_close(f);
          }
        }
        tsk_fs_dir_close(dir);
      }
    }

    // Also drive the metadata-open path directly across the inum range,
    // exercising hfs_file_add_meta / catalog record-offset lookups
    // (hfs_cat_get_record_offset -> hfs_cat_traverse) on the same
    // unvalidated header.
    {
      TSK_INUM_T lo = first;
      TSK_INUM_T hi = last;
      if (hi < lo) {
        TSK_INUM_T tmp = lo; lo = hi; hi = tmp;
      }
      // Cap iteration so each input stays fast.
      TSK_INUM_T span = hi - lo;
      if (span > 64)
        span = 64;
      for (TSK_INUM_T k = 0; k <= span; ++k) {
        TSK_FS_FILE *mf = tsk_fs_file_open_meta(fs, nullptr, lo + k);
        if (mf != nullptr) {
          tsk_fs_file_close(mf);
        }
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}