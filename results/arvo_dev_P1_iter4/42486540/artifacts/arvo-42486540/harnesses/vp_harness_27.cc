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
// Anchor: feed the raw fuzz bytes to tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT)
// exactly as the reference harness does (mem_open(data,size) then
// tsk_fs_open_img), so the recorded PoC still drives the autodetect dispatch
// through hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// Explore: after the autodetect open, drive the SAME parsed filesystem state
// deeper through tsk_fs_dir_open_meta (-> hfs_dir_open_meta, an uncovered
// route-in that itself calls hfs_cat_traverse with its own callback), walking
// enumerated entries and their attributes. This opens the directory-walk
// catalog traversal path that the plain fls route does not harden the same way.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // 1) Same byte-to-API mapping as the reference harness: raw bytes -> image.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // 2) Autodetect dispatch (H6): the HFS opener runs during autodetection and
  //    reaches hfs_cat_traverse. This is the exact anchored call for the PoC.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // 3) Explore: drive the opened fs state through the directory-walk catalog
    //    traversal route (hfs_dir_open_meta via tsk_fs_dir_open_meta), which the
    //    plain fls path in the reference harness does not exercise this way.
    TSK_INUM_T root = fs->root_inum;

    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, root);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Keep per-input work bounded so the fuzzer stays fast.
      if (n > 4096)
        n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *file = tsk_fs_dir_get(dir, i);
        if (file == nullptr)
          continue;
        // Touch attributes of each entry to force further catalog reads.
        int acnt = tsk_fs_file_attr_getsize(file);
        if (acnt > 64)
          acnt = 64;
        for (int a = 0; a < acnt; ++a) {
          (void)tsk_fs_file_attr_get_idx(file, a);
        }
        tsk_fs_file_close(file);
      }
      tsk_fs_dir_close(dir);
    }

    // 4) Also exercise metadata open directly, another consumer path.
    TSK_FS_FILE *meta = tsk_fs_file_open_meta(fs, nullptr, root);
    if (meta != nullptr)
      tsk_fs_file_close(meta);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}