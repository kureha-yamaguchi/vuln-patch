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

// Direct route to the crash region: open the fuzzed bytes as an HFS+ image.
//
// Root cause under study: hfs_cat_traverse() reads B-tree catalog nodes into a
// buffer of size catalog_header.nodesize (allocated at hfs.c:731) and then
// walks the record offset table / records at the tail of that buffer (hfs.c:839)
// trusting on-disk fields (num_rec, record offsets, key lengths) without
// bounding them against the actual buffer / attribute size -> OOB READ.
//
// hfs_open() calls hfs_find_highest_inum() -> hfs_cat_traverse() during open.
// So simply opening a crafted HFS+ image drives execution straight into the
// faulting frame. We force the HFS file-system type so we take the hfs_open
// path directly (not the generic autodetect loop), which is the most direct
// route into the patched region and keeps the recorded PoC a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Take the HFS path explicitly so that hfs_open() runs regardless of whether
  // the magic comparisons let autodetect pick HFS. hfs_open() internally calls
  // hfs_find_highest_inum() which calls hfs_cat_traverse() during open.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs != nullptr) {
    // Drive a little deeper too: opening the root directory re-enters the
    // catalog B-tree traversal machinery (hfs_dir_open_meta ->
    // hfs_cat_get_record_offset -> hfs_cat_traverse), which shares the exact
    // same unbounded-node-walk root cause along a different call path.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr)
      tsk_fs_dir_close(dir);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}