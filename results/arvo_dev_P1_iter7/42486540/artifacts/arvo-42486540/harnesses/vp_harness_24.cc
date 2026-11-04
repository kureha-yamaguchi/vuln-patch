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

// H7 route: open the same (data,size) image through tsk_pool_open_img, a
// name-sibling opener that constructs APFSPoolCompat from untrusted container
// bytes, before anchoring back to the HFS catalog-traversal path via
// tsk_fs_open_img that drives the recorded PoC to its known site.
//
// The PoC byte-to-API mapping is preserved EXACTLY: (data, size) is handed to
// mem_open() and the resulting TSK_IMG_INFO is passed straight to
// tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT), identical to the reference
// harness. The extra pool route is a genuine new call path that runs on the
// fixed build (where the HFS crash is gone) and lets the fuzzer explore the
// APFS pool container dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // ---- NEW ROUTE (H7): drive the same bytes through tsk_pool_open_img ----
  // The pool opener builds a vector over imgs/offsets and constructs
  // APFSPoolCompat from the untrusted container bytes; it trusts on-disk
  // structure sizes/counts the HFS fix never propagated to.  We run this
  // BEFORE the anchored HFS call so that on the fixed build the whole harness
  // executes and the fuzzer gets to mutate into the APFS pool dialect.
  {
    TSK_IMG_INFO *const imgs[1] = { img };
    const TSK_OFF_T offsets[1] = { 0 };

    // TSK_POOL_TYPE_DETECT exercises the APFSPoolCompat construction path.
    const TSK_POOL_INFO *pool =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);
    if (pool != nullptr && pool->close != nullptr) {
      pool->close(pool);
    }

    // Also drive the explicit APFS type path, which reports errors instead of
    // swallowing them, giving the fuzzer a second doorway into the pool code.
    const TSK_POOL_INFO *pool2 =
        tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_APFS);
    if (pool2 != nullptr && pool2->close != nullptr) {
      pool2->close(pool2);
    }
  }

  // ---- ANCHOR: identical byte-to-API mapping as the reference harness ----
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum, TSK_FS_DIR_WALK_FLAG_RECURSE,
               nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}