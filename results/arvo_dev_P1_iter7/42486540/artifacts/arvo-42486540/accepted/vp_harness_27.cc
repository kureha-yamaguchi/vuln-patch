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

// FSTYPE is provided by the project build for the HFS target; fall back to the
// autodetect dispatch so the recorded PoC still drives hfs_open the same way.
#ifndef FSTYPE
#define FSTYPE TSK_FS_TYPE_DETECT
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR ----------------------------------------------------------
  // Keep the reference harness's byte-to-API mapping EXACTLY: the full
  // (data, size) buffer is handed to mem_open and then tsk_fs_open_img at
  // offset 0 with the same FS type.  On the vulnerable build the recorded
  // PoC crashes inside hfs_cat_traverse the moment it reaches hfs_open via
  // the autodetect dispatch below, exactly as in the reference target.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, FSTYPE);
  if (fs != nullptr) {
    // Drive the opened filesystem the way the reference harness does so the
    // PoC bytes exercise the same catalog-traversal paths.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);
    fs->close(fs);
  }

  // ---- EXPLORE (H7: tsk_pool_open_img) ---------------------------------
  // New route no accepted harness takes: feed the SAME image bytes into the
  // pool-detection path.  tsk_pool_open_img builds a vector over imgs/offsets
  // and constructs APFSPoolCompat straight from the untrusted container
  // bytes, trusting on-disk structure sizes/counts without bounds checks --
  // the same "trust the on-disk record size" assumption the HFS fix did not
  // propagate.  We carve a candidate pool offset from the leading bytes so
  // libFuzzer can vary which block the container is parsed from, but we do
  // NOT clamp it to a "safe" value.
  {
    TSK_OFF_T pool_off = 0;
    if (size >= 8) {
      // Use the first 8 bytes (the same region the PoC fills with structure
      // sizes/counts) to pick a pool offset.  Mask to keep it within the
      // image so mem_read can serve the superblock, letting the APFS parser
      // actually proceed into its untrusted-count logic.
      uint64_t raw = 0;
      for (int i = 0; i < 8; ++i)
        raw = (raw << 8) | data[i];
      if (size > 0)
        pool_off = (TSK_OFF_T)(raw % size);
      pool_off &= ~((TSK_OFF_T)0x1ff); // block-align (512)
    }

    TSK_IMG_INFO *pool_img = mem_open(data, size);
    if (pool_img != nullptr) {
      TSK_IMG_INFO *imgs[1] = {pool_img};
      TSK_OFF_T offsets[1] = {pool_off};

      const TSK_POOL_INFO *pool =
          tsk_pool_open_img(1, imgs, offsets, TSK_POOL_TYPE_DETECT);
      if (pool != nullptr && pool->close != nullptr) {
        pool->close(pool);
      }

      pool_img->close(pool_img);
    }
  }

  img->close(img);
  return 0;
}